#![allow(clippy::too_many_lines)]

use crowprims_sessions::Harness;
use crowprims_testkit::FixtureHome;
use crowprims_transcripts::{
    read_transcript_page, PageMode, TranscriptError, TranscriptItem, TranscriptLimits,
    TranscriptPage, TranscriptPageRequest, TranscriptRoot, TranscriptStatus, TranscriptWarningCode,
    MAX_SAFE_SEQ,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

static HOOK_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct ClearHookOnDrop;

impl Drop for ClearHookOnDrop {
    fn drop(&mut self) {
        crowprims_transcripts::set_test_post_admit_hook(None);
        crowprims_transcripts::set_test_pre_sqlite_open_hook(None);
    }
}

fn build_page_validator() -> jsonschema::Validator {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims");
    let session_schema: Value =
        serde_json::from_slice(&fs::read(base.join("v0/session-record.schema.json")).unwrap())
            .unwrap();
    let page_schema: Value = serde_json::from_slice(
        &fs::read(base.join("transcripts/v0/session-transcript-page.schema.json")).unwrap(),
    )
    .unwrap();
    jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(session_schema).unwrap(),
        )
        .build(&page_schema)
        .unwrap()
}

fn assert_valid_page(validator: &jsonschema::Validator, page: &TranscriptPage) -> Value {
    let val = serde_json::to_value(page).unwrap();
    assert!(
        validator.is_valid(&val),
        "TranscriptPage failed JSON Schema 2020-12 validation: {val}"
    );
    let mut prev_seq: Option<u64> = None;
    for item in &page.items {
        let s = item.seq();
        assert!(s <= MAX_SAFE_SEQ, "seq {s} exceeds MAX_SAFE_INTEGER");
        if let Some(prev) = prev_seq {
            assert!(
                prev < s,
                "seq must be strictly increasing: {prev} is not < {s}"
            );
        }
        prev_seq = Some(s);
    }
    if let Some(cursor) = &page.next_cursor {
        assert!(!cursor.contains('/'), "cursor leaked '/': {cursor}");
        assert!(!cursor.contains('\\'), "cursor leaked '\\': {cursor}");
    }
    val
}

fn encode_proto_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn build_grok_root_proto(hashes_hex: &[String]) -> Vec<u8> {
    let mut buf = Vec::new();
    for h in hashes_hex {
        assert_eq!(h.len(), 64);
        // field 1, wire_type 2 => tag = (1 << 3) | 2 = 10
        encode_proto_varint(10, &mut buf);
        encode_proto_varint(32, &mut buf);
        for i in (0..64).step_by(2) {
            let b = u8::from_str_radix(&h[i..i + 2], 16).unwrap();
            buf.push(b);
        }
    }
    // Append realistic non-turn metadata fields (varint field 3, fixed32 field 5, fixed64 field 8).
    encode_proto_varint(3 << 3, &mut buf);
    encode_proto_varint(42, &mut buf);
    encode_proto_varint((5 << 3) | 5, &mut buf);
    buf.extend_from_slice(&[1, 2, 3, 4]);
    encode_proto_varint((8 << 3) | 1, &mut buf);
    buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    buf
}

#[test]
fn agy_allowlist_pagination_canary_isolation_and_missing_transcript_unavailable() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    let agy_dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_dir).unwrap();

    let sid = "00000000-0000-4000-8000-000000000101";
    let empty_sid = "00000000-0000-4000-8000-000000000102";
    let sub_sid = "00000000-0000-4000-8000-000000000103";

    let summaries_db = agy_dir.join("conversation_summaries.db");
    {
        let conn = Connection::open(&summaries_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                workspace_uris TEXT,
                last_modified_time TEXT,
                nesting_depth INTEGER,
                parent_conversation_id TEXT
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, 0, '')",
            params![
                sid,
                " \x1b[32mAgy\x1b[0m\u{202E}\nSession ",
                "[\"file:///work/agy-proj\"]",
                "2026-12-21T15:00:00Z"
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, 0, NULL)",
            params![
                empty_sid,
                "Zero Step Session",
                "[\"/work/agy-empty\"]",
                "2026-12-21T15:01:00Z"
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![
                sub_sid,
                "Subagent Session",
                "[\"/work/agy-proj\"]",
                "2026-12-21T15:02:00Z",
                sid
            ],
        )
        .unwrap();
    }

    let logs_dir = agy_dir
        .join("brain")
        .join(sid)
        .join(".system_generated/logs");
    fs::create_dir_all(&logs_dir).unwrap();
    let transcript_jsonl = logs_dir.join("transcript.jsonl");
    let lines = [
        json!({
            "type": "USER_INPUT",
            "created_at": "2026-12-21T15:00:01Z",
            "content": "Inspect deployment status"
        })
        .to_string(),
        json!({
            "type": "SYSTEM_MESSAGE",
            "created_at": "2026-12-21T15:00:02Z",
            "content": "CANARY_AGY_SYSTEM_SCAFFOLDING_SECRET"
        })
        .to_string(),
        json!({
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-21T15:00:03Z",
            "model": "gemini-carbon",
            "thinking": "Checking health endpoint",
            "content": "Running status probe.",
            "tool_calls": [{"name": "run_probe", "id": "tc-1", "args": {"target": "prod"}}],
            "truncated_fields": ["tool_calls"]
        })
        .to_string(),
        json!({
            "type": "GENERIC",
            "created_at": "2026-12-21T15:00:04Z",
            "status": "OK",
            "content": "all healthy"
        })
        .to_string(),
    ];
    fs::write(&transcript_jsonl, format!("{}\n", lines.join("\n"))).unwrap();

    // Plant forbidden files with canaries (and symlinks on Unix so any attempt to
    // open or stat-enforce them would fail or leak).
    let conv_dir = agy_dir.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();
    let secret_target = home
        .write("outside_secret.txt", b"CANARY_AGY_SECRET_TRAP")
        .unwrap();
    let full_jsonl = logs_dir.join("transcript_full.jsonl");
    let conv_db = conv_dir.join(format!("{sid}.db"));
    fs::write(
        agy_dir.join("antigravity-oauth-token-unified"),
        b"CANARY_OAUTH_TOKEN",
    )
    .unwrap();
    fs::create_dir_all(agy_dir.join("daemon")).unwrap();
    fs::write(agy_dir.join("daemon/cli_1.json"), b"CANARY_DAEMON_TOKEN").unwrap();
    fs::write(agy_dir.join("history.jsonl"), b"CANARY_HISTORY").unwrap();
    fs::write(agy_dir.join("settings.json"), b"CANARY_SETTINGS").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&secret_target, &full_jsonl).unwrap();
        std::os::unix::fs::symlink(&secret_target, &conv_db).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = secret_target;
        fs::write(&full_jsonl, b"CANARY_TRANSCRIPT_FULL_LEAK").unwrap();
        fs::write(&conv_db, b"CANARY_CONV_DB_LEAK").unwrap();
    }

    // Subagent conversation must not be exposed as a top-level session.
    let sub_logs = agy_dir
        .join("brain")
        .join(sub_sid)
        .join(".system_generated/logs");
    fs::create_dir_all(&sub_logs).unwrap();
    fs::write(
        sub_logs.join("transcript.jsonl"),
        "{\"type\":\"USER_INPUT\",\"content\":\"sub\"}\n",
    )
    .unwrap();
    assert!(matches!(
        read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Agy,
            sub_sid
        )),
        Err(TranscriptError::SessionNotFound { .. })
    ));

    // Missing transcript.jsonl (0-step session) resolves to transcript_unavailable.
    let unavail = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Agy,
        empty_sid,
    ))
    .unwrap();
    assert_valid_page(&validator, &unavail);
    assert_eq!(
        unavail.transcript_status,
        TranscriptStatus::TranscriptUnavailable
    );
    assert!(unavail.items.is_empty());

    // Paginate 2 items at a time, then follow an appended line via After.
    let mut req = TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    req.limits.max_items = 2;
    let p1 = read_transcript_page(&req).unwrap();
    let v1 = assert_valid_page(&validator, &p1);
    assert_eq!(p1.title.as_deref(), Some("Agy Session"));
    assert_eq!(p1.items.len(), 2);
    assert!(p1.has_more);
    assert!(p1.page_truncated);
    assert!(!v1.to_string().contains("CANARY_"));

    req.mode = PageMode::After {
        cursor: p1.next_cursor.clone().unwrap(),
    };
    let p2 = read_transcript_page(&req).unwrap();
    let v2 = assert_valid_page(&validator, &p2);
    assert_eq!(p2.items.len(), 2);
    assert!(p2.has_more);
    assert!(!v2.to_string().contains("CANARY_"));

    req.mode = PageMode::After {
        cursor: p2.next_cursor.clone().unwrap(),
    };
    let p3 = read_transcript_page(&req).unwrap();
    let v3 = assert_valid_page(&validator, &p3);
    assert_eq!(p3.items.len(), 2);
    assert!(!p3.has_more);
    assert!(!v3.to_string().contains("CANARY_"));
    // Verify truncated_fields propagated onto the tool_call item and tool_name onto ToolResult.
    assert!(p2.items.iter().chain(&p3.items).any(|it| matches!(
        it,
        TranscriptItem::ToolCall {
            tool_name,
            content_truncated: true,
            ..
        } if tool_name == "run_probe"
    )));
    assert!(p3.items.iter().any(|it| matches!(
        it,
        TranscriptItem::ToolResult {
            tool_name: Some(name),
            is_error: Some(false),
            ..
        } if name == "run_probe"
    )));

    // Append a live follow-up line and poll with p3.next_cursor.
    let mut appended = fs::read_to_string(&transcript_jsonl).unwrap();
    appended.push_str(
        &json!({
            "type": "USER_INPUT",
            "created_at": "2026-12-21T15:00:05Z",
            "content": "Thanks!"
        })
        .to_string(),
    );
    appended.push('\n');
    fs::write(&transcript_jsonl, appended).unwrap();

    req.mode = PageMode::After {
        cursor: p3.next_cursor.clone().unwrap(),
    };
    let p4 = read_transcript_page(&req).unwrap();
    assert_valid_page(&validator, &p4);
    assert_eq!(p4.items.len(), 1);
    assert!(p4.items[0].seq() > p3.items.last().unwrap().seq());
}

#[test]
fn opencode_v2_and_v1_sql_isolation_canaries_stale_cursor_and_static_sql_audit() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    let oc_dir = home.path().join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let db_path = oc_dir.join("opencode.db");

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                seq INTEGER NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session_part (
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                type TEXT NOT NULL,
                call_id TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE credential (id TEXT PRIMARY KEY, secret TEXT);
            CREATE TABLE env_secret (id TEXT PRIMARY KEY, secret TEXT);
            CREATE TABLE account (id TEXT PRIMARY KEY, token TEXT);
            CREATE TABLE control_account (id TEXT PRIMARY KEY, token TEXT);
            INSERT INTO credential VALUES ('c1', 'CANARY_OPENCODE_CREDENTIAL');
            INSERT INTO env_secret VALUES ('e1', 'CANARY_OPENCODE_ENV_SECRET');
            INSERT INTO account VALUES ('a1', 'CANARY_OPENCODE_ACCOUNT');
            INSERT INTO control_account VALUES ('ca1', 'CANARY_OPENCODE_CONTROL_ACCOUNT');",
        )
        .unwrap();

        // Seed v2 session
        conn.execute(
            "INSERT INTO session_v2 VALUES ('ses_v2_1', '/work/oc', 'OpenCode V2', '1.2.0', 'gpt-5', 1766320000000, 1766320060000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m0', 'ses_v2_1', 'system', 0, 1766320000000, 1766320000000, ?1)",
            params![json!({"text": "CANARY_OPENCODE_V2_SYSTEM_PROMPT"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m1', 'ses_v2_1', 'user', 1, 1766320001000, 1766320001000, ?1)",
            params![json!({"text": "Run unit tests"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m2', 'ses_v2_1', 'assistant', 2, 1766320002000, 1766320002000, ?1)",
            params![json!({
                "model": "gpt-5",
                "content": [
                    {"type": "reasoning", "text": "Selecting test package"},
                    {"type": "text", "text": "Executing cargo test."},
                    {"type": "tool", "id": "call-1", "name": "bash", "state": {"status": "completed", "input": {"cmd": "cargo test"}, "output": "ok"}}
                ]
            }).to_string()],
        )
        .unwrap();

        // Seed v1 session
        conn.execute(
            "INSERT INTO session VALUES ('ses_v1_1', '/work/oc1', 'OpenCode V1', '0.9.0', 'sonnet', 1766310000000, 1766310060000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('v1m_sys', 'ses_v1_1', 100, 100, ?1)",
            params![json!({"role": "system"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('v1p_sys', 'v1m_sys', 'ses_v1_1', 100, 100, ?1)",
            params![json!({"type": "text", "text": "CANARY_OPENCODE_V1_SYSTEM"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('v1m1', 'ses_v1_1', 200, 200, ?1)",
            params![json!({"role": "user"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('v1p1', 'v1m1', 'ses_v1_1', 200, 200, ?1)",
            params![json!({"type": "text", "text": "Hello v1"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('v1m2', 'ses_v1_1', 300, 300, ?1)",
            params![json!({"role": "assistant", "modelID": "sonnet-4"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('v1p2', 'v1m2', 'ses_v1_1', 300, 300, ?1)",
            params![json!({"type": "text", "text": "Reply v1"}).to_string()],
        )
        .unwrap();
    }

    // Read v2 session forward, tail, and around; ensure zero canaries appear.
    let v2_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::OpenCode,
        "ses_v2_1",
    ))
    .unwrap();
    let v2_json = assert_valid_page(&validator, &v2_page).to_string();
    assert!(!v2_json.contains("CANARY_"));
    assert_eq!(v2_page.items.len(), 5); // user + reasoning + assistant + tool_call + tool_result

    let canonical_db_path = fs::canonicalize(&db_path).unwrap();
    let mut tail_req = TranscriptPageRequest::from_source_root(
        canonical_db_path.clone(),
        Harness::OpenCode,
        "ses_v2_1",
    );
    tail_req.mode = PageMode::Tail { last_n: 2 };
    let v2_tail = read_transcript_page(&tail_req).unwrap();
    assert_valid_page(&validator, &v2_tail);
    assert_eq!(v2_tail.items.len(), 2);
    assert!(v2_tail.has_more);

    let target_seq = v2_page.items[2].seq();
    tail_req.mode = PageMode::Around { target_seq };
    tail_req.limits.max_items = 3;
    let v2_around = read_transcript_page(&tail_req).unwrap();
    assert_valid_page(&validator, &v2_around);
    assert_eq!(v2_around.target_seq_matched, Some(true));
    assert_eq!(v2_around.items.len(), 3);

    // Mutate anchored v2 row id -> stale_cursor.
    let saved_cursor = v2_page.next_cursor.clone().unwrap();
    {
        let conn = Connection::open(&canonical_db_path).unwrap();
        conn.execute("DELETE FROM session_message WHERE id = 'm2'", [])
            .unwrap();
    }
    let mut after_req = TranscriptPageRequest::from_source_root(
        canonical_db_path.clone(),
        Harness::OpenCode,
        "ses_v2_1",
    );
    after_req.mode = PageMode::After {
        cursor: saved_cursor,
    };
    let stale_v2 = read_transcript_page(&after_req).unwrap();
    assert_valid_page(&validator, &stale_v2);
    assert_eq!(stale_v2.transcript_status, TranscriptStatus::StaleCursor);

    // Read v1 session & test backdated out-of-order insert shifting msg_ordinal -> stale_cursor.
    let v1_page = read_transcript_page(&TranscriptPageRequest::from_source_root(
        canonical_db_path.clone(),
        Harness::OpenCode,
        "ses_v1_1",
    ))
    .unwrap();
    let v1_json = assert_valid_page(&validator, &v1_page).to_string();
    assert!(!v1_json.contains("CANARY_"));
    assert_eq!(v1_page.items.len(), 2);
    let v1_cursor = v1_page.next_cursor.unwrap();
    {
        let conn = Connection::open(&canonical_db_path).unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('v1m_early', 'ses_v1_1', 50, 50, '{\"role\":\"user\"}')",
            [],
        )
        .unwrap();
    }
    let mut v1_after =
        TranscriptPageRequest::from_source_root(canonical_db_path, Harness::OpenCode, "ses_v1_1");
    v1_after.mode = PageMode::After { cursor: v1_cursor };
    let stale_v1 = read_transcript_page(&v1_after).unwrap();
    assert_valid_page(&validator, &stale_v1);
    assert_eq!(stale_v1.transcript_status, TranscriptStatus::StaleCursor);

    // Static SQL audit across all source files in crates/crowprims-transcripts/src/.
    let src_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    audit_source_sql_strings(&src_root);
}

fn audit_source_sql_strings(dir: &Path) {
    let forbidden_tokens = [
        "credential",
        "env_secret",
        "control_account",
        "FROM account",
        "INTO account",
        "'account'",
        "\"account\"",
        "conversations_fts",
        "transcript_full.jsonl",
        "data.sqlite",
        "system_prompt.txt",
        "prompt_context.json",
        "tool_definitions.json",
    ];
    for entry in walkdir::WalkDir::new(dir) {
        let entry = entry.unwrap();
        if !entry.file_type().is_file() {
            continue;
        }
        let text = fs::read_to_string(entry.path()).unwrap();
        for (lineno, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            for bad in forbidden_tokens {
                assert!(
                    !line.contains(bad),
                    "forbidden identifier '{bad}' found in {}:{}: {line}",
                    entry.path().display(),
                    lineno + 1
                );
            }
            if line.contains("sqlite_master") {
                assert!(
                    line.contains("name =") || line.contains("name IN ("),
                    "unrestricted sqlite_master query in {}:{}: {line}",
                    entry.path().display(),
                    lineno + 1
                );
            }
        }
    }
}

#[test]
fn grok_sqlite_and_legacy_allowlists_wire_fail_closed_and_canary_isolation() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    let ah_dir = home.path().join(".grok/agent-host");
    let sid = "grok-2x-session-1";
    let sdir = ah_dir.join("sessions").join(sid);
    fs::create_dir_all(&sdir).unwrap();

    // Plant forbidden agent-host/data.sqlite as a symlink (on Unix) or canary trap.
    let trap = home
        .write("grok_daemon_trap.txt", b"CANARY_GROK_DATA_SQLITE")
        .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&trap, ah_dir.join("data.sqlite")).unwrap();
    #[cfg(not(unix))]
    let _ = trap;

    let h0 = "00".repeat(32);
    let h1 = "11".repeat(32);
    let h2 = "22".repeat(32);
    let h3 = "33".repeat(32);
    let root_hex = "aa".repeat(32);
    let unref_hex = "ff".repeat(32);
    let root_proto = build_grok_root_proto(&[h0.clone(), h1.clone(), h2.clone(), h3.clone()]);

    let session_db = sdir.join("session.sqlite");
    {
        let conn = Connection::open(&session_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
            params![json!({
                "sessionId": sid,
                "manifestVersion": 1,
                "createdAtMs": 1_766_320_000_000_i64,
                "latestRootBlobIdHex": root_hex
            })
            .to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:listingProjection', ?1)",
            params![json!({
                "title": "Grok 2.x Build",
                "updatedAtMs": 1_766_320_050_000_i64
            })
            .to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:turnModel', ?1)",
            params![json!({"modelId": "grok-4.7"}).to_string()],
        )
        .unwrap();
        // Unreferenced ItemTable canary keys must never be queried.
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:checkpoints:0:dead', 'CANARY_GROK_CHECKPOINT')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:1', 'CANARY_GROK_EXECCONFIG')",
            [],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![format!("agentKv:blob:{root_hex}"), root_proto],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h0}"),
                json!({"role": "system", "content": "CANARY_GROK_SYSTEM_PROMPT"}).to_string()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h1}"),
                json!({"role": "user", "content": [{"type": "text", "text": "Fix the build"}]})
                    .to_string()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h2}"),
                json!({
                    "role": "assistant",
                    "content": [
                        {"type": "reasoning", "signature": "enc_sig_only"},
                        {"type": "text", "text": "Checking Cargo.toml"},
                        {"type": "tool-call", "toolName": "read_file", "toolCallId": "tc1", "args": {"path": "Cargo.toml"}}
                    ]
                })
                .to_string()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h3}"),
                json!({
                    "role": "tool",
                    "content": [{"type": "tool-result", "toolName": "read_file", "toolCallId": "tc1", "result": "[workspace]"}]
                })
                .to_string()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{unref_hex}"),
                "CANARY_GROK_UNREFERENCED_BLOB"
            ],
        )
        .unwrap();
    }

    let page = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Grok,
        sid,
    ))
    .unwrap();
    let page_json = assert_valid_page(&validator, &page).to_string();
    assert!(!page_json.contains("CANARY_"));
    assert_eq!(page.title.as_deref(), Some("Grok 2.x Build"));
    assert_eq!(page.items.len(), 5);
    // Verify signature-only reasoning emitted summary_text=None, redacted=true.
    assert!(matches!(
        &page.items[1],
        TranscriptItem::Reasoning {
            summary_text: None,
            redacted: true,
            content_truncated: false,
            ..
        }
    ));

    // Rewind root blob to a different child hash -> stale_cursor on After.
    let saved_cursor = page.next_cursor.unwrap();
    {
        let conn = Connection::open(&session_db).unwrap();
        let rewound_proto = build_grok_root_proto(&[h0, h1]);
        conn.execute(
            "UPDATE cursorDiskKV SET value = ?1 WHERE key = ?2",
            params![rewound_proto, format!("agentKv:blob:{root_hex}")],
        )
        .unwrap();
    }
    let mut after_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Grok, sid);
    after_req.mode = PageMode::After {
        cursor: saved_cursor,
    };
    let stale = read_transcript_page(&after_req).unwrap();
    assert_valid_page(&validator, &stale);
    assert_eq!(stale.transcript_status, TranscriptStatus::StaleCursor);

    // Corrupt wire field 1 length (16 bytes instead of 32) -> fail closed to transcript_unavailable.
    {
        let conn = Connection::open(&session_db).unwrap();
        let mut bad_proto = Vec::new();
        encode_proto_varint(10, &mut bad_proto);
        encode_proto_varint(16, &mut bad_proto);
        bad_proto.extend_from_slice(&[0_u8; 16]);
        conn.execute(
            "UPDATE cursorDiskKV SET value = ?1 WHERE key = ?2",
            params![bad_proto, format!("agentKv:blob:{root_hex}")],
        )
        .unwrap();
    }
    let unavail = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Grok,
        sid,
    ))
    .unwrap();
    assert_valid_page(&validator, &unavail);
    assert_eq!(
        unavail.transcript_status,
        TranscriptStatus::TranscriptUnavailable
    );

    // Grok 1.x legacy session directory: forbidden sibling traps + directory without chat_history.jsonl.
    let leg_dir = home.path().join(".grok/sessions/%2Fwork%2Flegacy/leg-1");
    fs::create_dir_all(&leg_dir).unwrap();
    fs::write(
        leg_dir.join("summary.json"),
        json!({"generated_title": "Legacy Grok"}).to_string(),
    )
    .unwrap();
    fs::write(
        leg_dir.join("chat_history.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"type": "system", "content": "CANARY_GROK1_SYSTEM"}),
            json!({"type": "user", "content": "Legacy prompt"})
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        let trap2 = home.write("grok1_trap.txt", b"CANARY_GROK1_TRAP").unwrap();
        std::os::unix::fs::symlink(&trap2, leg_dir.join("system_prompt.txt")).unwrap();
        std::os::unix::fs::symlink(&trap2, leg_dir.join("prompt_context.json")).unwrap();
        std::os::unix::fs::symlink(&trap2, leg_dir.join("tool_definitions.json")).unwrap();
    }
    let leg_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Grok,
        "leg-1",
    ))
    .unwrap();
    let leg_json = assert_valid_page(&validator, &leg_page).to_string();
    assert!(!leg_json.contains("CANARY_"));
    assert_eq!(leg_page.items.len(), 1);

    let empty_leg = home
        .path()
        .join(".grok/sessions/%2Fwork%2Flegacy/leg-empty");
    fs::create_dir_all(&empty_leg).unwrap();
    fs::write(empty_leg.join("summary.json"), "{}").unwrap();
    let empty_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Grok,
        "leg-empty",
    ))
    .unwrap();
    assert_valid_page(&validator, &empty_page);
    assert_eq!(
        empty_page.transcript_status,
        TranscriptStatus::TranscriptUnavailable
    );
}

#[test]
fn claude_subagent_exclusion_and_codex_session_meta_id_verification() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();

    // Claude valid top-level session vs subagents/ excluded session.
    let claude_proj = home.path().join(".claude/projects/-work-demo");
    fs::create_dir_all(claude_proj.join("subagents")).unwrap();
    fs::write(
        claude_proj.join("subagents/sub-1.jsonl"),
        "{\"type\":\"user\",\"message\":{\"content\":\"subagent\"}}\n",
    )
    .unwrap();
    fs::write(
        claude_proj.join("claude-1.jsonl"),
        format!(
            "{}\n{}\n{}\n{}\n",
            json!({"type": "ai-title", "aiTitle": "Claude\u{202E} Review"}),
            json!({"type": "system", "message": {"content": "CANARY_CLAUDE_SYSTEM"}}),
            json!({"type": "user", "cwd": "/work/demo", "version": "1.0.20", "timestamp": "2026-12-21T10:00:00Z", "message": {"content": "Hello Claude"}}),
            json!({"type": "assistant", "timestamp": "2026-12-21T10:00:01Z", "message": {"model": "claude-sonnet", "content": [
                {"type": "redacted_thinking", "data": "opaque"},
                {"type": "text", "text": "Hi!"},
                {"type": "tool_use", "id": "tu-1", "name": "Read", "input": {"file": "README.md"}}
            ]}})
        ),
    )
    .unwrap();

    assert!(matches!(
        read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::ClaudeCode,
            "sub-1"
        )),
        Err(TranscriptError::SessionNotFound { .. })
    ));

    let cpage = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "claude-1",
    ))
    .unwrap();
    let cjson = assert_valid_page(&validator, &cpage).to_string();
    assert!(!cjson.contains("CANARY_"));
    assert_eq!(cpage.title.as_deref(), Some("Claude Review"));
    assert_eq!(cpage.items.len(), 4);

    // Codex rollout file: mismatched session_meta.payload.id must be refused.
    let codex_day = home.path().join(".codex/sessions/2026/12/21");
    fs::create_dir_all(&codex_day).unwrap();
    fs::write(
        codex_day.join("rollout-2026-12-21T10-00-00-spoofed-id.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"type": "session_meta", "payload": {"id": "other-id", "cwd": "/work"}}),
            json!({"type": "response_item", "payload": {"type": "message", "role": "user", "content": "spoof"}})
        ),
    )
    .unwrap();
    assert!(matches!(
        read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Codex,
            "spoofed-id"
        )),
        Err(TranscriptError::SessionNotFound { .. })
    ));

    fs::write(
        codex_day.join("rollout-2026-12-21T10-01-00-codex-ok.jsonl"),
        format!(
            "{}\n{}\n{}\n{}\n{}\n",
            json!({"type": "session_meta", "payload": {"id": "codex-ok", "cwd": "/work/codex", "cli_version": "0.151.0", "timestamp": "2026-12-21T10:01:00Z"}}),
            json!({"type": "response_item", "payload": {"type": "message", "role": "developer", "content": "CANARY_CODEX_DEV_PROMPT"}}),
            json!({"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Audit crate"}]}}),
            json!({"type": "response_item", "payload": {"type": "reasoning", "summary": [], "encrypted_content": "enc_blob"}}),
            json!({"type": "event_msg", "payload": {"type": "turn_aborted", "reason": "user_interrupt"}})
        ),
    )
    .unwrap();
    let xpage = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Codex,
        "codex-ok",
    ))
    .unwrap();
    let xjson = assert_valid_page(&validator, &xpage).to_string();
    assert!(!xjson.contains("CANARY_"));
    assert_eq!(xpage.items.len(), 3);
}

#[test]
fn over_4096_subitems_truncates_without_wrap_and_cursor_forgery_and_tail_bounds_hold() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    let claude_proj = home.path().join(".claude/projects/-work-bounds");
    fs::create_dir_all(&claude_proj).unwrap();

    // Line 1 has 4,105 blocks (> 4,096); Line 2 has 1 user block.
    let mut blocks = Vec::with_capacity(4105);
    for i in 0..4105 {
        blocks.push(json!({"type": "text", "text": format!("b{i}")}));
    }
    let line1 = json!({
        "type": "assistant",
        "message": {"model": "m", "content": blocks}
    })
    .to_string();
    let line2 = json!({
        "type": "user",
        "message": {"content": "after\u{1F600}emoji"}
    })
    .to_string();
    let file_path = claude_proj.join("many-blocks.jsonl");
    fs::write(&file_path, format!("{line1}\n{line2}\n")).unwrap();

    let mut req = TranscriptPageRequest {
        root: TranscriptRoot::Home(home.path().to_path_buf()),
        harness: Harness::ClaudeCode,
        session_id: "many-blocks".to_owned(),
        mode: PageMode::Forward { after_cursor: None },
        limits: TranscriptLimits {
            max_items: 500,
            max_item_text_bytes: 8, // cuts right before 4-byte emoji in "after😀emoji"
            ..TranscriptLimits::default()
        },
    };

    let mut all_seqs = Vec::new();
    let mut saw_line_trunc_warning = false;
    let mut last_item: Option<TranscriptItem> = None;
    loop {
        let page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &page);
        if page
            .warnings
            .iter()
            .any(|w| w.code == TranscriptWarningCode::LineItemsTruncated)
        {
            saw_line_trunc_warning = true;
            assert!(page.page_truncated);
        }
        for it in &page.items {
            all_seqs.push(it.seq());
            last_item = Some(it.clone());
        }
        if !page.has_more {
            break;
        }
        req.mode = PageMode::After {
            cursor: page.next_cursor.unwrap(),
        };
    }
    // Total emitted must be 4096 (capped from 4105) + 1 (line 2) = 4097, strictly increasing!
    assert_eq!(all_seqs.len(), 4097);
    assert!(saw_line_trunc_warning);
    for pair in all_seqs.windows(2) {
        assert!(pair[0] < pair[1], "{} must be < {}", pair[0], pair[1]);
    }
    // Verify multi-byte UTF-8 truncation cut cleanly before the 4-byte emoji ("after" = 5 bytes).
    assert!(matches!(
        last_item,
        Some(TranscriptItem::User {
            ref text,
            content_truncated: true,
            ..
        }) if text == "after"
    ));

    // Cursor forgery, cross-session, cross-driver, and out-of-range target_seq rejections.
    let first_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "many-blocks",
    ))
    .unwrap();
    let valid_cursor = first_page.next_cursor.unwrap();

    // Forged cursor string -> InvalidCursor
    let mut bad_req = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "many-blocks",
    );
    bad_req.mode = PageMode::After {
        cursor: "v0.not-valid-base64!".to_owned(),
    };
    assert!(matches!(
        read_transcript_page(&bad_req),
        Err(TranscriptError::InvalidCursor(_))
    ));

    // Cross-session cursor -> InvalidCursor before seeking
    let mut cross_sess = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "other-session",
    );
    cross_sess.mode = PageMode::After {
        cursor: valid_cursor.clone(),
    };
    assert!(matches!(
        read_transcript_page(&cross_sess),
        Err(TranscriptError::InvalidCursor(_))
    ));

    // Cross-harness cursor -> InvalidCursor before seeking
    let mut cross_harness =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Codex, "many-blocks");
    cross_harness.mode = PageMode::After {
        cursor: valid_cursor.clone(),
    };
    assert!(matches!(
        read_transcript_page(&cross_harness),
        Err(TranscriptError::InvalidCursor(_))
    ));

    // target_seq > MAX_SAFE_SEQ -> InvalidRequest
    let mut over_target = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "many-blocks",
    );
    over_target.mode = PageMode::Around {
        target_seq: MAX_SAFE_SEQ + 1,
    };
    assert!(matches!(
        read_transcript_page(&over_target),
        Err(TranscriptError::InvalidRequest(_))
    ));

    // Mid-line / rewritten file -> StaleCursor on After
    fs::write(
        &file_path,
        "{\"type\":\"user\",\"message\":{\"content\":\"rewritten\"}}\n",
    )
    .unwrap();
    let mut stale_req = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "many-blocks",
    );
    stale_req.mode = PageMode::After {
        cursor: valid_cursor,
    };
    let stale_page = read_transcript_page(&stale_req).unwrap();
    assert_valid_page(&validator, &stale_page);
    assert_eq!(stale_page.transcript_status, TranscriptStatus::StaleCursor);

    // Multi-chunk (> 180 KiB) JSONL Tail backward-scan bound test.
    let mut big = String::new();
    for i in 0..400 {
        let pad = "x".repeat(450);
        big.push_str(
            &json!({"type": "user", "message": {"content": format!("msg-{i:04}-{pad}")}})
                .to_string(),
        );
        big.push('\n');
    }
    assert!(big.len() > 180_000);
    let tail_file = claude_proj.join("big-tail.jsonl");
    fs::write(&tail_file, big).unwrap();

    // 1) Collect last 5 items under a 20 KiB backward scan budget: succeeds without scanning BOF.
    let mut t5 = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "big-tail",
    );
    t5.mode = PageMode::Tail { last_n: 5 };
    t5.limits.max_source_scan_bytes = 20_480;
    let tail5_page = read_transcript_page(&t5).unwrap();
    assert_valid_page(&validator, &tail5_page);
    assert_eq!(tail5_page.items.len(), 5);
    assert!(tail5_page.has_more);
    assert!(!tail5_page.page_truncated);
    assert!(matches!(
        &tail5_page.items[4],
        TranscriptItem::User { text, .. } if text.starts_with("msg-0399-")
    ));

    // 2) Request last 200 items under a 4 KiB backward scan budget: clips cleanly at a true
    // line boundary (`page_truncated == true`, `has_more == true`, zero malformed warnings!).
    let mut t200 = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::ClaudeCode,
        "big-tail",
    );
    t200.mode = PageMode::Tail { last_n: 200 };
    t200.limits.max_items = 200;
    t200.limits.max_source_scan_bytes = 4096;
    let tail_clipped = read_transcript_page(&t200).unwrap();
    assert_valid_page(&validator, &tail_clipped);
    assert!(tail_clipped.items.len() < 200 && !tail_clipped.items.is_empty());
    assert!(tail_clipped.page_truncated);
    assert!(tail_clipped.has_more);
    assert!(
        tail_clipped.warnings.is_empty(),
        "Tail backward scan must align to newline without parsing partial leading line: {:?}",
        tail_clipped.warnings
    );

    // Mid-line JSONL cursor test (valid digests at mid-line byte offset -> StaleCursor).
    {
        use sha2::{Digest, Sha256};
        let raw_bytes = fs::read(&tail_file).unwrap();
        let mid_offset: usize = 15; // strictly inside line 1 (preceding byte is not '\n')
        assert_ne!(raw_bytes[mid_offset - 1], b'\n');
        let head_len = raw_bytes.len().min(256);
        let head_hex = format!("{:x}", Sha256::digest(&raw_bytes[..head_len]));
        let win_hex = format!("{:x}", Sha256::digest(&raw_bytes[..mid_offset]));
        let sid_hex = format!("{:x}", Sha256::digest(b"big-tail"));
        let payload = json!({
            "v": 0,
            "driver": "claude-code-jsonl-v1",
            "session_id_sha256": sid_hex,
            "seq": 0,
            "sub_item_ordinal": 0,
            "anchor": {
                "k": "jsonl",
                "line_offset": 0,
                "next_line_offset": mid_offset,
                "resume_same_line": false,
                "header_len": head_len,
                "header_sha256": head_hex,
                "window_len": mid_offset,
                "window_sha256": win_hex
            }
        })
        .to_string();
        let b64 = encode_test_b64url(payload.as_bytes());
        let mut mid_req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::ClaudeCode,
            "big-tail",
        );
        mid_req.mode = PageMode::After {
            cursor: format!("v0.{b64}"),
        };
        let mid_page = read_transcript_page(&mid_req).unwrap();
        assert_valid_page(&validator, &mid_page);
        assert_eq!(mid_page.transcript_status, TranscriptStatus::StaleCursor);
    }

    // Symlinked transcript leaf refusal test on Unix.
    #[cfg(unix)]
    {
        let target = home.write("real_target.jsonl", b"{}\n").unwrap();
        std::os::unix::fs::symlink(&target, claude_proj.join("linked-sess.jsonl")).unwrap();
        let link_err = read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::ClaudeCode,
            "linked-sess",
        ))
        .unwrap_err();
        assert!(matches!(link_err, TranscriptError::UnsafeSource { .. }));
    }
}

fn encode_test_b64url(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(char::from(ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[(n & 0x3F) as usize]));
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(char::from(ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((n >> 12) & 0x3F) as usize]));
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(char::from(ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((n >> 6) & 0x3F) as usize]));
    }
    out
}

#[test]
fn agy_nesting_depth_opencode_part_isolation_jsonl_around_grok_wire_and_ancestor_swap() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();

    // --- Agy REAL / non-zero non-integer nesting_depth rejected ---
    let agy_dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_dir).unwrap();
    let summaries_db = agy_dir.join("conversation_summaries.db");
    {
        let conn = Connection::open(&summaries_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                workspace_uris TEXT,
                last_modified_time TEXT,
                nesting_depth REAL,
                parent_conversation_id TEXT
            );
            INSERT INTO conversation_summaries VALUES ('real-depth-sid', 'Bad Depth', '[]', '2026-12-21T15:00:00Z', 1.5, '');",
        )
        .unwrap();
    }
    let bad_logs = agy_dir.join("brain/real-depth-sid/.system_generated/logs");
    fs::create_dir_all(&bad_logs).unwrap();
    fs::write(
        bad_logs.join("transcript.jsonl"),
        "{\"type\":\"USER_INPUT\",\"content\":\"hi\"}\n",
    )
    .unwrap();
    assert!(matches!(
        read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Agy,
            "real-depth-sid"
        )),
        Err(TranscriptError::SessionNotFound { .. })
    ));

    // --- OpenCode part isolation, incomplete parts, v1 newest Tail, duplicate v2 seq ---
    let oc_dir = home.path().join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let oc_db = oc_dir.join("opencode.db");
    {
        let conn = Connection::open(&oc_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE session_message (id TEXT, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, type TEXT, call_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);",
        )
        .unwrap();

        // User message with system part canary + multi-part budget stop before later message
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-part', '/work', 'Part', '1.0', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('u1', 'oc-part', 'user', 1, 1000, 1000, '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('u1', 'oc-part', 0, 'system', NULL, 1000, 1000, ?1)",
            params![json!({"type": "system", "text": "CANARY_EXCL_SYSTEM_PART"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('u1', 'oc-part', 1, 'text', NULL, 1000, 1000, ?1)",
            params![json!({"type": "text", "text": "Clean user part"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('a2', 'oc-part', 'assistant', 2, 1001, 1001, '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('a2', 'oc-part', 0, 'text', NULL, 1001, 1001, ?1)",
            params![json!({"type": "text", "text": "part-a"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('a2', 'oc-part', 1, 'text', NULL, 1001, 1001, ?1)",
            params![json!({"type": "text", "text": "x".repeat(2500)}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('u3', 'oc-part', 'user', 3, 1002, 1002, ?1)",
            params![json!({"text": "later tiny message"}).to_string()],
        )
        .unwrap();

        // Duplicate v2 seq values
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-dup-seq', '/work', 'Dup', '1.0', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('d1', 'oc-dup-seq', 'user', 7, 1000, 1000, '{\"text\":\"one\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('d2', 'oc-dup-seq', 'user', 7, 1001, 1001, '{\"text\":\"two\"}')",
            [],
        )
        .unwrap();

        // OpenCode v1 20 messages under tight Tail scan budget
        conn.execute(
            "INSERT INTO session VALUES ('oc-v1-tail', '/work', 'V1Tail', '0.9', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        for idx in 0..20 {
            let mid = format!("m{idx:02}");
            let pid = format!("p{idx:02}");
            let filler = "p".repeat(250);
            conn.execute(
                "INSERT INTO message VALUES (?1, 'oc-v1-tail', ?2, ?2, '{\"role\":\"user\"}')",
                params![mid, 1000 + idx],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO part VALUES (?1, ?2, 'oc-v1-tail', ?3, ?3, ?4)",
                params![
                    pid,
                    mid,
                    1000 + idx,
                    json!({"type": "text", "text": format!("v1-item-{idx:02}-{filler}")})
                        .to_string()
                ],
            )
            .unwrap();
        }
    }

    // Verify system part excluded, and tight 1500-byte scan stops cleanly at u1
    // without skipping unfinished a2 to emit u3!
    let mut part_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, "oc-part");
    part_req.limits.max_source_scan_bytes = 1500;
    let part_page = read_transcript_page(&part_req).unwrap();
    let part_json = assert_valid_page(&validator, &part_page).to_string();
    assert!(!part_json.contains("CANARY_EXCL_SYSTEM_PART"));
    assert_eq!(part_page.items.len(), 1);
    assert!(part_page.page_truncated && part_page.has_more);
    assert!(matches!(
        &part_page.items[0],
        TranscriptItem::User { text, .. } if text == "Clean user part"
    ));

    // Verify duplicate v2 seq fails closed to transcript_unavailable across modes.
    for mode in [
        PageMode::Forward { after_cursor: None },
        PageMode::Tail { last_n: 5 },
        PageMode::Around {
            target_seq: 7 << 12,
        },
    ] {
        let mut dup_req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::OpenCode,
            "oc-dup-seq",
        );
        dup_req.mode = mode;
        let dup_page = read_transcript_page(&dup_req).unwrap();
        assert_valid_page(&validator, &dup_page);
        assert_eq!(
            dup_page.transcript_status,
            TranscriptStatus::TranscriptUnavailable
        );
    }

    // Verify v1 Tail(1) with 1200-byte scan budget returns newest m19 (seq = 19 << 12)!
    let mut v1_tail_req = TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::OpenCode,
        "oc-v1-tail",
    );
    v1_tail_req.mode = PageMode::Tail { last_n: 1 };
    v1_tail_req.limits.max_source_scan_bytes = 1200;
    let v1_tail_page = read_transcript_page(&v1_tail_req).unwrap();
    assert_valid_page(&validator, &v1_tail_page);
    assert_eq!(v1_tail_page.items.len(), 1);
    assert_eq!(v1_tail_page.items[0].seq(), 19 << 12);
    assert!(matches!(
        &v1_tail_page.items[0],
        TranscriptItem::User { text, .. } if text.starts_with("v1-item-19-")
    ));

    // --- Around target-first byte budget & JSONL trailing non-emitting lines ---
    let claude_proj = home.path().join(".claude/projects/-work-tail");
    fs::create_dir_all(&claude_proj).unwrap();
    let l1 = json!({"type": "user", "message": {"content": "1".repeat(100)}}).to_string();
    let l2 = json!({"type": "user", "message": {"content": "2".repeat(100)}}).to_string();
    let l3 = json!({"type": "user", "message": {"content": "3".repeat(100)}}).to_string();
    let l_sys = json!({"type": "system", "message": {"content": "trailing system"}}).to_string();
    fs::write(
        claude_proj.join("tail.jsonl"),
        format!("{l1}\n{l2}\n{l3}\n{l_sys}\n\n"),
    )
    .unwrap();

    // max_items = 3 with trailing system + blank line reports has_more=false, page_truncated=false!
    let mut tail_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::ClaudeCode, "tail");
    tail_req.limits.max_items = 3;
    let tail_page = read_transcript_page(&tail_req).unwrap();
    assert_valid_page(&validator, &tail_page);
    assert_eq!(tail_page.items.len(), 3);
    assert!(!tail_page.has_more);
    assert!(!tail_page.page_truncated);

    // Around targeting the 2nd item under max_page_bytes=512 retains the 2nd item!
    let second_seq = tail_page.items[1].seq();
    let mut around_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::ClaudeCode, "tail");
    around_req.mode = PageMode::Around {
        target_seq: second_seq,
    };
    around_req.limits.max_items = 3;
    around_req.limits.max_page_bytes = 512;
    let around_page = read_transcript_page(&around_req).unwrap();
    assert_valid_page(&validator, &around_page);
    assert_eq!(around_page.target_seq_matched, Some(true));
    assert!(around_page.items.iter().any(|it| it.seq() == second_seq));

    // --- Grok field-1 non-wire-type-2 rejection & zero-overread child budget stop ---
    let ah_dir = home.path().join(".grok/agent-host/sessions/grok-wire");
    fs::create_dir_all(&ah_dir).unwrap();
    let grok_db = ah_dir.join("session.sqlite");
    let h1 = "44".repeat(32);
    let h2 = "55".repeat(32);
    let root_hex = "bb".repeat(32);
    {
        let conn = Connection::open(&grok_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
            params![json!({
                "sessionId": "grok-wire",
                "manifestVersion": 1,
                "latestRootBlobIdHex": root_hex
            })
            .to_string()],
        )
        .unwrap();
        // First check: two valid child blobs, second is 3000 bytes, scan budget is 1024 bytes.
        let good_root = build_grok_root_proto(&[h1.clone(), h2.clone()]);
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![format!("agentKv:blob:{root_hex}"), good_root],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h1}"),
                json!({"role": "user", "content": "small"}).to_string()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h2}"),
                json!({"role": "assistant", "content": [{"type": "text", "text": "z".repeat(3000)}]}).to_string()
            ],
        )
        .unwrap();
    }
    let mut budget_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Grok, "grok-wire");
    budget_req.limits.max_source_scan_bytes = 1024;
    let budget_page = read_transcript_page(&budget_req).unwrap();
    assert_valid_page(&validator, &budget_page);
    assert_eq!(budget_page.transcript_status, TranscriptStatus::Available);
    assert_eq!(budget_page.items.len(), 1);
    assert!(budget_page.page_truncated && budget_page.has_more);

    // Append a wire-type-0 occurrence of field 1 ((1 << 3) | 0 = 8) after valid field 1 -> fail closed!
    {
        let conn = Connection::open(&grok_db).unwrap();
        let mut mixed_root = build_grok_root_proto(&[h1]);
        encode_proto_varint(8, &mut mixed_root); // field 1, wire_type 0
        encode_proto_varint(99, &mut mixed_root);
        conn.execute(
            "UPDATE cursorDiskKV SET value = ?1 WHERE key = ?2",
            params![mixed_root, format!("agentKv:blob:{root_hex}")],
        )
        .unwrap();
    }
    let wire_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Grok,
        "grok-wire",
    ))
    .unwrap();
    assert_valid_page(&validator, &wire_page);
    assert_eq!(
        wire_page.transcript_status,
        TranscriptStatus::TranscriptUnavailable
    );

    // --- Concurrent ancestor directory replacement after admission is refused ---
    #[cfg(unix)]
    {
        let _hook_lock = HOOK_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _guard = ClearHookOnDrop;

        let swap_home = FixtureHome::new().unwrap();
        let real_proj = swap_home.path().join(".claude/projects/-work-swap");
        let decoy_dir = swap_home.path().join("decoy-swap");
        fs::create_dir_all(&real_proj).unwrap();
        fs::create_dir_all(&decoy_dir).unwrap();
        fs::write(
            real_proj.join("race-1.jsonl"),
            "{\"type\":\"user\",\"message\":{\"content\":\"legit\"}}\n",
        )
        .unwrap();
        fs::write(
            decoy_dir.join("race-1.jsonl"),
            "{\"type\":\"user\",\"message\":{\"content\":\"CANARY_SWAPPED_ANCESTOR\"}}\n",
        )
        .unwrap();

        let expected_leaf = real_proj.join("race-1.jsonl");
        let real_proj_for_hook = real_proj.clone();
        let decoy_for_hook = decoy_dir.clone();
        let backup_proj = swap_home.path().join(".claude/projects/-work-swap-moved");
        let fired = AtomicBool::new(false);
        crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |leaf| {
            if leaf == expected_leaf && !fired.swap(true, Ordering::SeqCst) {
                fs::rename(&real_proj_for_hook, &backup_proj).unwrap();
                // Replace with a real distinct directory (not even a symlink!) to prove
                // directory handle identity pinning catches directory swaps too!
                fs::rename(&decoy_for_hook, &real_proj_for_hook).unwrap();
            }
        })));

        let race_err = read_transcript_page(&TranscriptPageRequest::from_home(
            swap_home.path().to_path_buf(),
            Harness::ClaudeCode,
            "race-1",
        ))
        .unwrap_err();
        assert!(
            matches!(race_err, TranscriptError::SourceChangedDuringRead { .. }),
            "expected SourceChangedDuringRead on concurrent ancestor directory replacement, got {race_err:?}"
        );
    }
}

#[test]
fn codex_single_open_sqlite_ancestor_swap_grok_root_budget_and_cursor_continuation() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();

    // --- Codex rollout file is opened ONCE and verified + paginated on the same handle ---
    {
        let _hook_lock = HOOK_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _guard = ClearHookOnDrop;

        let codex_day = home.path().join(".codex/sessions/2026/12/21");
        fs::create_dir_all(&codex_day).unwrap();
        let rollout = codex_day.join("rollout-2026-12-21T12-00-00-once-sid.jsonl");
        fs::write(
            &rollout,
            format!(
                "{}\n{}\n",
                json!({"type": "session_meta", "payload": {"id": "once-sid", "cwd": "/work"}}),
                json!({"type": "response_item", "payload": {"type": "message", "role": "user", "content": "verified-single-handle"}})
            ),
        )
        .unwrap();

        let opens = Arc::new(AtomicUsize::new(0));
        let opens_clone = Arc::clone(&opens);
        let rollout_for_hook = rollout.clone();
        crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |leaf| {
            if leaf == rollout_for_hook {
                let prev = opens_clone.fetch_add(1, Ordering::SeqCst);
                if prev >= 1 {
                    // Any second open would see decoy content if two-step open existed.
                    fs::write(
                        &rollout_for_hook,
                        format!(
                            "{}\n{}\n",
                            json!({"type": "session_meta", "payload": {"id": "once-sid", "cwd": "/work"}}),
                            json!({"type": "response_item", "payload": {"type": "message", "role": "user", "content": "CANARY_DUAL_SECOND_OPEN"}})
                        ),
                    )
                    .unwrap();
                }
            }
        })));

        let page = read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Codex,
            "once-sid",
        ))
        .unwrap();
        let pjson = assert_valid_page(&validator, &page).to_string();
        assert_eq!(
            opens.load(Ordering::SeqCst),
            1,
            "Codex rollout leaf must be opened exactly once for both session_meta verification and pagination"
        );
        assert!(!pjson.contains("CANARY_DUAL_SECOND_OPEN"));
        assert!(pjson.contains("verified-single-handle"));
    }

    // --- Concurrent ancestor swap on SQLite session directory is refused ---
    #[cfg(unix)]
    {
        let _hook_lock = HOOK_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _guard = ClearHookOnDrop;

        let sql_home = FixtureHome::new().unwrap();
        let real_sdir = sql_home.path().join(".grok/agent-host/sessions/sql-race");
        let decoy_sdir = sql_home.path().join("decoy-sql-race");
        fs::create_dir_all(&real_sdir).unwrap();
        fs::create_dir_all(&decoy_sdir).unwrap();
        for (dir, msg) in [(&real_sdir, "legit-sql"), (&decoy_sdir, "CANARY_SQL_SWAP")] {
            let db = dir.join("session.sqlite");
            let conn = Connection::open(&db).unwrap();
            let h = "12".repeat(32);
            let r = "ab".repeat(32);
            conn.execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({"sessionId": "sql-race", "manifestVersion": 1, "latestRootBlobIdHex": r}).to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{r}"),
                    build_grok_root_proto(std::slice::from_ref(&h))
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h}"),
                    json!({"role": "user", "content": msg}).to_string()
                ],
            )
            .unwrap();
        }
        let expected_sql_leaf = real_sdir.join("session.sqlite");
        let real_for_hook = real_sdir.clone();
        let decoy_for_hook = decoy_sdir.clone();
        let moved_sdir = sql_home
            .path()
            .join(".grok/agent-host/sessions/sql-race-moved");
        let fired = AtomicBool::new(false);
        crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |leaf| {
            if leaf == expected_sql_leaf && !fired.swap(true, Ordering::SeqCst) {
                fs::rename(&real_for_hook, &moved_sdir).unwrap();
                fs::rename(&decoy_for_hook, &real_for_hook).unwrap();
            }
        })));
        let err = read_transcript_page(&TranscriptPageRequest::from_home(
            sql_home.path().to_path_buf(),
            Harness::Grok,
            "sql-race",
        ))
        .unwrap_err();
        assert!(
            matches!(err, TranscriptError::SourceChangedDuringRead { .. }),
            "expected SourceChangedDuringRead on SQLite ancestor directory replacement, got {err:?}"
        );
    }

    // --- Grok root blob > max_source_scan_bytes & combined root+child budget ---
    {
        let sdir = home.path().join(".grok/agent-host/sessions/grok-huge-root");
        fs::create_dir_all(&sdir).unwrap();
        let db = sdir.join("session.sqlite");
        let root_hex = "cc".repeat(32);
        let mut many_hashes = Vec::new();
        for i in 0..40_u8 {
            many_hashes.push(format!("{i:02x}").repeat(32));
        }
        // 40 * 34 + 17 = 1377 bytes > 1024 bytes!
        let big_root = build_grok_root_proto(&many_hashes);
        assert!(big_root.len() > 1024);
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({
                    "sessionId": "grok-huge-root",
                    "manifestVersion": 1,
                    "latestRootBlobIdHex": root_hex
                })
                .to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![format!("agentKv:blob:{root_hex}"), big_root],
            )
            .unwrap();
        }
        let mut req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Grok,
            "grok-huge-root",
        );
        req.limits.max_source_scan_bytes = 1024;
        let p = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p);
        assert_eq!(p.transcript_status, TranscriptStatus::Available);
        assert!(p.items.is_empty());
        assert!(p.page_truncated && p.has_more);

        // Also test combined root (~697B for 20 hashes) + child (500B) = 1197B > 1024B stops before child 0!
        let twenty_hashes = many_hashes[..20].to_vec();
        let med_root = build_grok_root_proto(&twenty_hashes);
        assert!(med_root.len() < 1024 && med_root.len() + 500 > 1024);
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE cursorDiskKV SET value = ?1 WHERE key = ?2",
                params![med_root, format!("agentKv:blob:{root_hex}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{}", twenty_hashes[0]),
                    json!({"role": "user", "content": "x".repeat(500)}).to_string()
                ],
            )
            .unwrap();
        }
        let p_combined = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p_combined);
        assert!(
            p_combined.items.is_empty() && p_combined.page_truncated && p_combined.has_more,
            "root consumption must reduce remaining child scan budget"
        );
    }

    // --- Grok root prefix mutation (retaining anchored child at same index) -> StaleCursor; live append -> Available ---
    {
        let sdir = home.path().join(".grok/agent-host/sessions/grok-pref");
        fs::create_dir_all(&sdir).unwrap();
        let db = sdir.join("session.sqlite");
        let h0 = "a0".repeat(32);
        let h0_alt = "a9".repeat(32);
        let h1 = "b1".repeat(32);
        let h2 = "c2".repeat(32);
        let r1 = "d1".repeat(32);
        let r_appended = "d2".repeat(32);
        let r_mutated_prefix = "d3".repeat(32);
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({"sessionId": "grok-pref", "manifestVersion": 1, "latestRootBlobIdHex": r1}).to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{r1}"),
                    build_grok_root_proto(&[h0.clone(), h1.clone()])
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{r_appended}"),
                    build_grok_root_proto(&[h0.clone(), h1.clone(), h2.clone()])
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{r_mutated_prefix}"),
                    build_grok_root_proto(&[h0_alt.clone(), h1.clone(), h2.clone()])
                ],
            )
            .unwrap();
            for (h, txt) in [
                (&h0, "turn-0"),
                (&h0_alt, "turn-0-rewritten"),
                (&h1, "turn-1"),
                (&h2, "turn-2-appended"),
            ] {
                conn.execute(
                    "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                    params![
                        format!("agentKv:blob:{h}"),
                        json!({"role": "user", "content": txt}).to_string()
                    ],
                )
                .unwrap();
            }
        }
        let p1 = read_transcript_page(&TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Grok,
            "grok-pref",
        ))
        .unwrap();
        assert_valid_page(&validator, &p1);
        assert_eq!(p1.items.len(), 2);
        let cursor = p1.next_cursor.unwrap();

        // 1) Legitimate live append (`[h0, h1]` -> `[h0, h1, h2]`) succeeds and emits `turn-2-appended`.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE ItemTable SET value = ?1 WHERE key = 'agentHost:sessionManifest'",
                params![json!({"sessionId": "grok-pref", "manifestVersion": 1, "latestRootBlobIdHex": r_appended}).to_string()],
            )
            .unwrap();
        }
        let mut after_req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Grok, "grok-pref");
        after_req.mode = PageMode::After {
            cursor: cursor.clone(),
        };
        let p_appended = read_transcript_page(&after_req).unwrap();
        assert_valid_page(&validator, &p_appended);
        assert_eq!(p_appended.transcript_status, TranscriptStatus::Available);
        assert_eq!(p_appended.items.len(), 1);
        assert!(matches!(
            &p_appended.items[0],
            TranscriptItem::User { text, .. } if text == "turn-2-appended"
        ));

        // 2) Mutate earlier prefix (`[h0_alt, h1, h2]` — keeping `h1` at `turn_index == 1`!) -> StaleCursor!
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE ItemTable SET value = ?1 WHERE key = 'agentHost:sessionManifest'",
                params![json!({"sessionId": "grok-pref", "manifestVersion": 1, "latestRootBlobIdHex": r_mutated_prefix}).to_string()],
            )
            .unwrap();
        }
        let p_stale = read_transcript_page(&after_req).unwrap();
        assert_valid_page(&validator, &p_stale);
        assert_eq!(p_stale.transcript_status, TranscriptStatus::StaleCursor);
    }

    // --- SQLite row-metadata overhead, centered Around scan, and cursor continuation across Grok 2.x, OpenCode v2, and OpenCode v1 ---
    let oc_dir = home.path().join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let oc_db = oc_dir.join("opencode.db");
    {
        let conn = Connection::open(&oc_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE session_message (id TEXT, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, type TEXT, call_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);",
        )
        .unwrap();

        // Message with 80 zero-byte parts under max_source_scan_bytes = 1024 must stop on row metadata overhead!
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-meta', '/work', 'Meta', '1.0', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m1', 'oc-meta', 'user', 1, 1000, 1000, '{\"text\":\"first\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m2', 'oc-meta', 'assistant', 2, 1001, 1001, '{}')",
            [],
        )
        .unwrap();
        for ord in 0..80 {
            conn.execute(
                "INSERT INTO session_part VALUES ('m2', 'oc-meta', ?1, 'idle', NULL, 1001, 1001, '')",
                params![ord],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO session_message VALUES ('m3', 'oc-meta', 'user', 3, 1002, 1002, '{\"text\":\"CANARY_PAST_ZERO_PARTS\"}')",
            [],
        )
        .unwrap();

        // 20-turn sessions (~400B each) in OpenCode v2 and OpenCode v1
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-v2-around', '/work', 'V2Around', '1.0', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session VALUES ('oc-v1-around', '/work', 'V1Around', '0.9', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        for idx in 0..20_i64 {
            let body = format!("turn-{idx:02}-{}", "w".repeat(360));
            conn.execute(
                "INSERT INTO session_message VALUES (?1, 'oc-v2-around', 'user', ?2, ?3, ?3, ?4)",
                params![
                    format!("v2a-{idx}"),
                    idx,
                    1000 + idx,
                    json!({"text": body}).to_string()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message VALUES (?1, 'oc-v1-around', ?2, ?2, '{\"role\":\"user\"}')",
                params![format!("v1a-{idx:02}"), 1000 + idx],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO part VALUES (?1, ?2, 'oc-v1-around', ?3, ?3, ?4)",
                params![
                    format!("v1ap-{idx:02}"),
                    format!("v1a-{idx:02}"),
                    1000 + idx,
                    json!({"type": "text", "text": body}).to_string()
                ],
            )
            .unwrap();
        }

        // Two ~700-byte records under max_source_scan_bytes = 1024 in OpenCode v2 and OpenCode v1
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-v2-cont', '/work', 'V2Cont', '1.0', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session VALUES ('oc-v1-cont', '/work', 'V1Cont', '0.9', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        for idx in 0..2_i64 {
            let payload_text = format!("rec-{idx}-{}", "p".repeat(650));
            conn.execute(
                "INSERT INTO session_message VALUES (?1, 'oc-v2-cont', 'user', ?2, ?3, ?3, ?4)",
                params![
                    format!("cntv2-{idx}"),
                    idx,
                    1000 + idx,
                    json!({"text": payload_text}).to_string()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message VALUES (?1, 'oc-v1-cont', ?2, ?2, '{\"role\":\"user\"}')",
                params![format!("cntv1-{idx}"), 1000 + idx],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO part VALUES (?1, ?2, 'oc-v1-cont', ?3, ?3, ?4)",
                params![
                    format!("cntv1p-{idx}"),
                    format!("cntv1-{idx}"),
                    1000 + idx,
                    json!({"type": "text", "text": payload_text}).to_string()
                ],
            )
            .unwrap();
        }
    }

    // Verify zero-byte part metadata budget stops cleanly without reaching m3!
    let mut meta_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, "oc-meta");
    meta_req.limits.max_source_scan_bytes = 1024;
    let meta_page = read_transcript_page(&meta_req).unwrap();
    let meta_json = assert_valid_page(&validator, &meta_page).to_string();
    assert_eq!(meta_page.items.len(), 1);
    assert!(meta_page.page_truncated && meta_page.has_more);
    assert!(!meta_json.contains("CANARY_PAST_ZERO_PARTS"));

    // Seed Grok 2.x fixtures for centered Around (20 turns) and continuation (two ~700B turns under 1024B budget).
    {
        let sdir14 = home.path().join(".grok/agent-host/sessions/grok-around");
        fs::create_dir_all(&sdir14).unwrap();
        let conn = Connection::open(sdir14.join("session.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
        )
        .unwrap();
        let root_hex = "ee".repeat(32);
        let mut hashes = Vec::new();
        for idx in 0..20_u8 {
            let h = format!("{:02x}", 0x20 + idx).repeat(32);
            let body = format!("turn-{idx:02}-{}", "w".repeat(360));
            conn.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h}"),
                    json!({"role": "user", "content": body}).to_string()
                ],
            )
            .unwrap();
            hashes.push(h);
        }
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
            params![json!({"sessionId": "grok-around", "manifestVersion": 1, "latestRootBlobIdHex": root_hex}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{root_hex}"),
                build_grok_root_proto(&hashes)
            ],
        )
        .unwrap();

        let sdir15 = home.path().join(".grok/agent-host/sessions/grok-cont");
        fs::create_dir_all(&sdir15).unwrap();
        let conn15 = Connection::open(sdir15.join("session.sqlite")).unwrap();
        conn15
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
        let r15 = "ef".repeat(32);
        let gh0 = "70".repeat(32);
        let gh1 = "71".repeat(32);
        conn15
            .execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({"sessionId": "grok-cont", "manifestVersion": 1, "latestRootBlobIdHex": r15}).to_string()],
            )
            .unwrap();
        conn15
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{r15}"),
                    build_grok_root_proto(&[gh0.clone(), gh1.clone()])
                ],
            )
            .unwrap();
        for (idx, h) in [(0, &gh0), (1, &gh1)] {
            let txt = format!("rec-{idx}-{}", "p".repeat(650));
            conn15
                .execute(
                    "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                    params![
                        format!("agentKv:blob:{h}"),
                        json!({"role": "user", "content": txt}).to_string()
                    ],
                )
                .unwrap();
        }
    }

    // Verify centered Around scan across Grok 2.x, OpenCode v2, and OpenCode v1:
    // Tight 2048-byte scan budget (too small to scan turns 0..17) centers directly on turn 18!
    for (harness, sid) in [
        (Harness::Grok, "grok-around"),
        (Harness::OpenCode, "oc-v2-around"),
        (Harness::OpenCode, "oc-v1-around"),
    ] {
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), harness, sid.to_owned());
        let target_seq = 18_u64 << 12;
        req.mode = PageMode::Around { target_seq };
        req.limits.max_items = 3;
        req.limits.max_source_scan_bytes = 2048;
        let page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &page);
        assert_eq!(
            page.target_seq_matched,
            Some(true),
            "Around must locate target_seq on {harness:?}/{sid} under tight scan budget"
        );
        assert!(
            page.items.iter().any(|it| it.seq() == target_seq),
            "Around items must contain target_seq on {harness:?}/{sid}"
        );
    }

    // Verify completed-turn cursor continuation across Grok 2.x, OpenCode v2, and OpenCode v1:
    // Two ~700-byte records under max_source_scan_bytes = 1024 must emit rec-0 on page 1
    // and advance to emit rec-1 on page 2 without stalling on re-reading rec-0!
    for (harness, sid) in [
        (Harness::Grok, "grok-cont"),
        (Harness::OpenCode, "oc-v2-cont"),
        (Harness::OpenCode, "oc-v1-cont"),
    ] {
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), harness, sid.to_owned());
        req.limits.max_source_scan_bytes = 1024;
        let p1 = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p1);
        assert_eq!(p1.items.len(), 1, "page 1 failed on {harness:?}/{sid}");
        assert!(p1.has_more && p1.page_truncated);
        assert!(matches!(
            &p1.items[0],
            TranscriptItem::User { text, .. } if text.starts_with("rec-0-")
        ));

        req.mode = PageMode::After {
            cursor: p1.next_cursor.unwrap(),
        };
        let p2 = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p2);
        assert_eq!(
            p2.items.len(),
            1,
            "page 2 continuation stalled on {harness:?}/{sid}"
        );
        assert!(!p2.has_more);
        assert!(matches!(
            &p2.items[0],
            TranscriptItem::User { text, .. } if text.starts_with("rec-1-")
        ));
    }
}

#[test]
fn live_wal_fd_reuse_ancestor_swap_and_unified_remaining_scan_budgets() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();

    // --- Live-WAL SQLite reads (active writer holding -wal + -shm)
    // with low-fd reuse right before read_transcript_page must succeed cleanly! ---
    {
        let sdir = home.path().join(".grok/agent-host/sessions/grok-live-wal");
        fs::create_dir_all(&sdir).unwrap();
        let db = sdir.join("session.sqlite");
        let writer = Connection::open(&db).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
        let h0 = "81".repeat(32);
        let r0 = "91".repeat(32);
        writer
            .execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({
                    "sessionId": "grok-live-wal",
                    "manifestVersion": 1,
                    "latestRootBlobIdHex": r0
                })
                .to_string()],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{r0}"),
                    build_grok_root_proto(std::slice::from_ref(&h0))
                ],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h0}"),
                    json!({"role": "user", "content": "live-wal-turn"}).to_string()
                ],
            )
            .unwrap();
        // Confirm `-wal` sidecar actually exists on disk while `writer` stays open!
        assert!(sdir.join("session.sqlite-wal").exists());

        // Exercise low descriptor-number reuse immediately before calling read_transcript_page.
        let scratch = home.write("fd_reuse_probe.txt", b"probe").unwrap();
        for _ in 0..4 {
            let tmp_f = fs::File::open(&scratch).unwrap();
            drop(tmp_f);
            let page = read_transcript_page(&TranscriptPageRequest::from_home(
                home.path().to_path_buf(),
                Harness::Grok,
                "grok-live-wal",
            ))
            .unwrap();
            assert_valid_page(&validator, &page);
            assert_eq!(page.items.len(), 1);
            assert!(matches!(
                &page.items[0],
                TranscriptItem::User { text, .. } if text == "live-wal-turn"
            ));
        }

        // --- Concurrent ancestor swap on a live-WAL SQLite store must also fail closed ---
        #[cfg(unix)]
        {
            let _hook_lock = HOOK_TEST_MUTEX
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _guard = ClearHookOnDrop;

            let wal_home = FixtureHome::new().unwrap();
            let real_dir = wal_home
                .path()
                .join(".grok/agent-host/sessions/wal-race-sid");
            let decoy_dir = wal_home.path().join("decoy-wal-race");
            fs::create_dir_all(&real_dir).unwrap();
            fs::create_dir_all(&decoy_dir).unwrap();
            let mut open_writers = Vec::new();
            for (d, msg) in [(&real_dir, "real-wal"), (&decoy_dir, "CANARY_DECOY_WAL")] {
                let w = Connection::open(d.join("session.sqlite")).unwrap();
                w.execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA wal_autocheckpoint = 0;
                     CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                     CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
                )
                .unwrap();
                w.execute(
                    "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                    params![json!({
                        "sessionId": "wal-race-sid",
                        "manifestVersion": 1,
                        "latestRootBlobIdHex": r0
                    })
                    .to_string()],
                )
                .unwrap();
                w.execute(
                    "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                    params![
                        format!("agentKv:blob:{r0}"),
                        build_grok_root_proto(std::slice::from_ref(&h0))
                    ],
                )
                .unwrap();
                w.execute(
                    "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                    params![
                        format!("agentKv:blob:{h0}"),
                        json!({"role": "user", "content": msg}).to_string()
                    ],
                )
                .unwrap();
                assert!(d.join("session.sqlite-wal").exists());
                open_writers.push(w);
            }
            let expected_leaf = real_dir.join("session.sqlite");
            let real_for_hook = real_dir.clone();
            let decoy_for_hook = decoy_dir.clone();
            let moved_dir = wal_home
                .path()
                .join(".grok/agent-host/sessions/wal-race-moved");
            let fired = AtomicBool::new(false);
            crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |leaf| {
                if leaf == expected_leaf && !fired.swap(true, Ordering::SeqCst) {
                    fs::rename(&real_for_hook, &moved_dir).unwrap();
                    fs::rename(&decoy_for_hook, &real_for_hook).unwrap();
                }
            })));
            let err = read_transcript_page(&TranscriptPageRequest::from_home(
                wal_home.path().to_path_buf(),
                Harness::Grok,
                "wal-race-sid",
            ))
            .unwrap_err();
            assert!(
                matches!(err, TranscriptError::SourceChangedDuringRead { .. }),
                "expected SourceChangedDuringRead on live-WAL ancestor directory replacement, got {err:?}"
            );
            drop(open_writers);
        }
        drop(writer);
    }

    // --- Unified remaining_scan budget across Codex, Claude, Grok 1.x, and Around ---
    {
        // 1) Codex: ~120B session_meta + ~550B turn 1 + ~550B turn 2 under 1024B budget
        //    must verify session_meta, emit turn 1 (reusing prefetched bytes without double-charging),
        //    and stop cleanly before turn 2 (`items.len() == 1`, `page_truncated && has_more`).
        let codex_day = home.path().join(".codex/sessions/2026/12/22");
        fs::create_dir_all(&codex_day).unwrap();
        let meta_line = json!({
            "type": "session_meta",
            "payload": {"id": "codex-scan", "cwd": "/work", "cli_version": "0.151.0"}
        })
        .to_string();
        let turn1 = json!({
            "type": "response_item",
            "payload": {"type": "message", "role": "user", "content": format!("c1-{}", "a".repeat(480))}
        })
        .to_string();
        let turn2 = json!({
            "type": "response_item",
            "payload": {"type": "message", "role": "assistant", "content": format!("c2-{}", "b".repeat(480))}
        })
        .to_string();
        fs::write(
            codex_day.join("rollout-2026-12-22T01-00-00-codex-scan.jsonl"),
            format!("{meta_line}\n{turn1}\n{turn2}\n"),
        )
        .unwrap();

        let mut creq = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Codex,
            "codex-scan",
        );
        creq.limits.max_source_scan_bytes = 1024;
        let cp1 = read_transcript_page(&creq).unwrap();
        assert_valid_page(&validator, &cp1);
        assert_eq!(cp1.items.len(), 1);
        assert!(cp1.page_truncated && cp1.has_more);

        // Oversized line-1 session_meta (> 1024B) under 1024B budget must NOT over-read or admit!
        let huge_meta = json!({
            "type": "session_meta",
            "payload": {"id": "codex-huge-meta", "cwd": format!("/{}", "d".repeat(2000))}
        })
        .to_string();
        fs::write(
            codex_day.join("rollout-2026-12-22T01-01-00-codex-huge-meta.jsonl"),
            format!("{huge_meta}\n{turn1}\n"),
        )
        .unwrap();
        let mut huge_req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::Codex,
            "codex-huge-meta",
        );
        huge_req.limits.max_source_scan_bytes = 1024;
        assert!(matches!(
            read_transcript_page(&huge_req),
            Err(TranscriptError::SessionNotFound { .. })
        ));

        // 2) Claude: ai-title (~50B) + ~600B turn 1 + ~600B turn 2 under 1024B budget
        //    Forward emits turn 1, After emits turn 2, Tail(1) emits turn 2 with title intact,
        //    and Around on a 10-line file centers on line 7 in a single pass under 1024B budget!
        let claude_proj = home.path().join(".claude/projects/-work-scan");
        fs::create_dir_all(&claude_proj).unwrap();
        let ct_title = json!({"type": "ai-title", "aiTitle": "Claude Scan"}).to_string();
        let claude_line1 =
            json!({"type": "user", "message": {"content": format!("u1-{}", "x".repeat(500))}})
                .to_string();
        let claude_line2 =
            json!({"type": "assistant", "message": {"content": format!("a2-{}", "y".repeat(440))}})
                .to_string();
        fs::write(
            claude_proj.join("claude-scan.jsonl"),
            format!("{ct_title}\n{claude_line1}\n{claude_line2}\n"),
        )
        .unwrap();

        let mut cl_req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::ClaudeCode,
            "claude-scan",
        );
        cl_req.limits.max_source_scan_bytes = 1024;
        let cl_p1 = read_transcript_page(&cl_req).unwrap();
        assert_valid_page(&validator, &cl_p1);
        assert_eq!(cl_p1.title.as_deref(), Some("Claude Scan"));
        assert_eq!(cl_p1.items.len(), 1);
        assert!(cl_p1.page_truncated && cl_p1.has_more);

        cl_req.mode = PageMode::After {
            cursor: cl_p1.next_cursor.unwrap(),
        };
        let cl_p2 = read_transcript_page(&cl_req).unwrap();
        assert_valid_page(&validator, &cl_p2);
        assert_eq!(cl_p2.items.len(), 1);
        assert!(!cl_p2.has_more);

        cl_req.mode = PageMode::Tail { last_n: 1 };
        let cl_tail = read_transcript_page(&cl_req).unwrap();
        assert_valid_page(&validator, &cl_tail);
        assert_eq!(cl_tail.title.as_deref(), Some("Claude Scan"));
        assert_eq!(cl_tail.items.len(), 1);
        assert!(matches!(
            &cl_tail.items[0],
            TranscriptItem::Assistant { text, .. } if text.starts_with("a2-")
        ));

        // Multi-line JSONL Around single-pass alignment under 1024B budget
        let mut around_content = String::new();
        let mut line7_offset = 0_u64;
        for idx in 0..12 {
            if idx == 7 {
                line7_offset = around_content.len() as u64;
            }
            let row = json!({
                "type": "user",
                "message": {"content": format!("ar-{idx:02}-{}", "m".repeat(180))}
            })
            .to_string();
            around_content.push_str(&row);
            around_content.push('\n');
        }
        fs::write(claude_proj.join("claude-around.jsonl"), around_content).unwrap();
        let target_seq = line7_offset << 12;
        let mut ar_req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::ClaudeCode,
            "claude-around",
        );
        ar_req.mode = PageMode::Around { target_seq };
        ar_req.limits.max_items = 2;
        ar_req.limits.max_source_scan_bytes = 1024;
        let ar_page = read_transcript_page(&ar_req).unwrap();
        assert_valid_page(&validator, &ar_page);
        assert_eq!(ar_page.target_seq_matched, Some(true));
        assert!(ar_page.items.iter().any(|it| it.seq() == target_seq));
    }
}

#[test]
fn around_completes_target_record_across_chunk_boundary_all_shared_jsonl_drivers() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();

    // Helper: serialize a JSON record padded to EXACTLY 591 bytes (590 JSON bytes + '\n'),
    // exercising a 1024-byte scan budget with a 256-byte header, repeated 591-byte records,
    // target offset 3546 = 6 * 591, and trailing newline at offset 4136.
    let pad_line_to_591 = |make_json: &dyn Fn(&str) -> String| -> String {
        let base = make_json("");
        assert!(
            base.len() < 590,
            "base line exceeded 590 bytes: {}",
            base.len()
        );
        let pad_len = 590 - base.len();
        let line = make_json(&"z".repeat(pad_len));
        assert_eq!(
            line.len(),
            590,
            "padded JSON must be 590 bytes (+1 newline = 591)"
        );
        format!("{line}\n")
    };

    // 1) Agy (`agy-sqlite-v1`) — 10 x 591-byte records, record #6 starts at offset 3546!
    let agy_sid = "00000000-0000-4000-8000-000000000420";
    {
        let agy_dir = home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&agy_dir).unwrap();
        let conn = Connection::open(agy_dir.join("conversation_summaries.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                workspace_uris TEXT,
                last_modified_time TEXT,
                nesting_depth INTEGER,
                parent_conversation_id TEXT
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, 'Agy Targ', '[\"/work\"]', '2026-12-22T00:00:00Z', 0, '')",
            params![agy_sid],
        )
        .unwrap();

        let logs_dir = agy_dir
            .join("brain")
            .join(agy_sid)
            .join(".system_generated/logs");
        fs::create_dir_all(&logs_dir).unwrap();
        let mut body = String::new();
        for idx in 0..10_usize {
            let line = pad_line_to_591(&|pad| {
                json!({
                    "type": "USER_INPUT",
                    "content": format!("agy-{idx:02}-{pad}")
                })
                .to_string()
            });
            body.push_str(&line);
        }
        assert_eq!(body.len(), 5910);
        fs::write(logs_dir.join("transcript.jsonl"), body).unwrap();
    }

    // 2) Claude Code (`claude-code-jsonl-v1`) — 10 x 591-byte records, record #6 at offset 3546!
    let claude_sid = "claude-targ-exact";
    {
        let claude_proj = home.path().join(".claude/projects/-work-targ");
        fs::create_dir_all(&claude_proj).unwrap();
        let mut body = String::new();
        for idx in 0..10_usize {
            let line = pad_line_to_591(&|pad| {
                json!({
                    "type": "user",
                    "message": {"content": format!("claude-{idx:02}-{pad}")}
                })
                .to_string()
            });
            body.push_str(&line);
        }
        assert_eq!(body.len(), 5910);
        fs::write(claude_proj.join(format!("{claude_sid}.jsonl")), body).unwrap();
    }

    // 3) Grok 1.x legacy (`grok-jsonl-v1`) — 10 x 591-byte records, record #6 at offset 3546!
    let grok_leg_sid = "grok-leg-targ";
    {
        let leg_dir = home
            .path()
            .join(".grok/sessions/%2Fwork%2Ftarg")
            .join(grok_leg_sid);
        fs::create_dir_all(&leg_dir).unwrap();
        let mut body = String::new();
        for idx in 0..10_usize {
            let line = pad_line_to_591(&|pad| {
                json!({
                    "role": "user",
                    "content": format!("grok1x-{idx:02}-{pad}")
                })
                .to_string()
            });
            body.push_str(&line);
        }
        assert_eq!(body.len(), 5910);
        fs::write(leg_dir.join("chat_history.jsonl"), body).unwrap();
    }

    // 4) Codex (`codex-jsonl-v1`) — compact line-1 `session_meta` (<= 200B, within first 256B
    //    header block) followed by 10 x 591-byte records, targeting record #6!
    let codex_sid = "codex-targ-exact";
    let mut codex_rec6_offset = 0_u64;
    {
        let codex_day = home.path().join(".codex/sessions/2026/12/22");
        fs::create_dir_all(&codex_day).unwrap();
        let meta = json!({
            "type": "session_meta",
            "payload": {"id": codex_sid, "cwd": "/work", "cli_version": "0.151.0"}
        })
        .to_string();
        let mut body = format!("{meta}\n");
        assert!(body.len() <= 200);
        for idx in 0..10_usize {
            if idx == 6 {
                codex_rec6_offset = body.len() as u64;
            }
            let line = pad_line_to_591(&|pad| {
                json!({
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": format!("codex-{idx:02}-{pad}")
                    }
                })
                .to_string()
            });
            body.push_str(&line);
        }
        fs::write(
            codex_day.join(format!("rollout-2026-12-22T02-00-00-{codex_sid}.jsonl")),
            body,
        )
        .unwrap();
    }

    // Verify exact 1024-byte budget Around targeting offset 3546 (or codex_rec6_offset)
    // completes and matches the 591-byte target record across all 4 shared JSONL drivers!
    for (harness, sid, target_offset, expected_prefix) in [
        (Harness::Agy, agy_sid, 3546_u64, "agy-06-"),
        (Harness::ClaudeCode, claude_sid, 3546_u64, "claude-06-"),
        (Harness::Grok, grok_leg_sid, 3546_u64, "grok1x-06-"),
        (Harness::Codex, codex_sid, codex_rec6_offset, "codex-06-"),
    ] {
        let target_seq = target_offset << 12;
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), harness, sid.to_owned());
        req.mode = PageMode::Around { target_seq };
        req.limits.max_items = 3;
        req.limits.max_source_scan_bytes = 1024;

        let page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &page);
        assert_eq!(
            page.target_seq_matched,
            Some(true),
            "Around failed to complete 591-byte target record under 1024B budget on {harness:?}/{sid}"
        );
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].seq(), target_seq);
        assert!(matches!(
            &page.items[0],
            TranscriptItem::User { text, .. } if text.starts_with(expected_prefix)
        ));

        // Also verify outward context expansion when budget allows neighbors (2500B < 5910B file):
        // returns [record 5, record 6, record 7] centered on record 6 in ascending seq order!
        req.limits.max_source_scan_bytes = 2500;
        let wider = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &wider);
        assert_eq!(wider.target_seq_matched, Some(true));
        assert_eq!(
            wider.items.len(),
            3,
            "expected centered 3-item window on {harness:?}/{sid} under 2500B budget"
        );
        assert_eq!(wider.items[1].seq(), target_seq);
    }
}

#[test]
fn opencode_message_id_validation_both_generations_all_modes() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    let oc_dir = home.path().join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let db_path = oc_dir.join("opencode.db");

    // Exact 256-byte valid IDs (boundary), 257-byte invalid ID, 600-byte invalid ID
    // whose 512-byte prefix collides with decoy parts, and control-character ID.
    let valid_id_a = format!("va256-{}", "a".repeat(250));
    let valid_id_b = format!("vb256-{}", "b".repeat(250));
    let valid_id_c = format!("vc256-{}", "c".repeat(250));
    assert_eq!(valid_id_a.len(), 256);
    assert_eq!(valid_id_b.len(), 256);
    assert_eq!(valid_id_c.len(), 256);

    let invalid_257 = "m".repeat(257);
    let prefix_512 = "p".repeat(512);
    let invalid_600 = format!("{prefix_512}{}", "q".repeat(88));
    let invalid_ctrl = "msg-\x07-ctrl";

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                seq INTEGER NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session_part (
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                type TEXT NOT NULL,
                call_id TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-v2-msid', '/work', 'V2MSID', '1.0', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session VALUES ('oc-v1-msid', '/work', 'V1MSID', '0.9', 'm', 1000, 1000, '')",
            [],
        )
        .unwrap();

        // Seed v2 rows: valid_a (seq 0), invalid_257 (seq 1), invalid_600 (seq 2, with decoy part on prefix_512!),
        // invalid_ctrl (seq 3), valid_b (seq 4), valid_c (seq 5).
        for (seq, id, text) in [
            (0_i64, valid_id_a.as_str(), "v2-msg-a"),
            (1, invalid_257.as_str(), "CANARY_V2_257"),
            (2, invalid_600.as_str(), ""),
            (3, invalid_ctrl, "CANARY_V2_CTRL"),
            (4, valid_id_b.as_str(), "v2-msg-b"),
            (5, valid_id_c.as_str(), "v2-msg-c"),
        ] {
            conn.execute(
                "INSERT INTO session_message VALUES (?1, 'oc-v2-msid', 'user', ?2, ?3, ?3, ?4)",
                params![id, seq, 1000 + seq, json!({"text": text}).to_string()],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO session_part VALUES (?1, 'oc-v2-msid', 0, 'text', NULL, 1002, 1002, ?2)",
            params![
                prefix_512,
                json!({"type": "text", "text": "CANARY_V2_TRUNCATED_PART_PREFIX"}).to_string()
            ],
        )
        .unwrap();

        // Seed v1 rows in timestamp order: valid_a (1000), invalid_257 (1001), invalid_600 (1002, with decoy part on prefix_512!),
        // invalid_ctrl (1003), valid_b (1004), valid_c (1005).
        for (idx, (id, text)) in [
            (valid_id_a.as_str(), "v1-msg-a"),
            (invalid_257.as_str(), "CANARY_V1_257"),
            (invalid_600.as_str(), "CANARY_V1_600"),
            (invalid_ctrl, "CANARY_V1_CTRL"),
            (valid_id_b.as_str(), "v1-msg-b"),
            (valid_id_c.as_str(), "v1-msg-c"),
        ]
        .into_iter()
        .enumerate()
        {
            let ts = 1000 + i64::try_from(idx).unwrap();
            conn.execute(
                "INSERT INTO message VALUES (?1, 'oc-v1-msid', ?2, ?2, '{\"role\":\"user\"}')",
                params![id, ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO part VALUES (?1, ?2, 'oc-v1-msid', ?3, ?3, ?4)",
                params![
                    format!("p1-{idx}"),
                    id,
                    ts,
                    json!({"type": "text", "text": text}).to_string()
                ],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO part VALUES ('p1-prefix-trap', ?1, 'oc-v1-msid', 1002, 1002, ?2)",
            params![
                prefix_512,
                json!({"type": "text", "text": "CANARY_V1_TRUNCATED_PART_PREFIX"}).to_string()
            ],
        )
        .unwrap();
    }

    for (sid, prefix) in [("oc-v2-msid", "v2-msg-"), ("oc-v1-msid", "v1-msg-")] {
        // 1) Forward (max_items = 1 -> emits msg-a with 256B ID, skips 3 invalid IDs with warnings,
        //    and returned cursor decodes & continues cleanly via After -> msg-b -> msg-c!)
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        req.limits.max_items = 1;
        let p1 = read_transcript_page(&req).unwrap();
        let j1 = assert_valid_page(&validator, &p1).to_string();
        assert!(!j1.contains("CANARY_"));
        assert_eq!(p1.items.len(), 1);
        assert!(matches!(
            &p1.items[0],
            TranscriptItem::User { text, .. } if text == &format!("{prefix}a")
        ));

        req.mode = PageMode::After {
            cursor: p1.next_cursor.clone().unwrap(),
        };
        let p2 = read_transcript_page(&req).unwrap();
        let j2 = assert_valid_page(&validator, &p2).to_string();
        assert!(!j2.contains("CANARY_"));
        assert_eq!(p2.items.len(), 1);
        assert!(p2
            .warnings
            .iter()
            .any(|w| w.code == TranscriptWarningCode::MalformedItemSkipped));
        assert!(matches!(
            &p2.items[0],
            TranscriptItem::User { text, .. } if text == &format!("{prefix}b")
        ));
        let b_seq = p2.items[0].seq();

        req.mode = PageMode::After {
            cursor: p2.next_cursor.clone().unwrap(),
        };
        let p3 = read_transcript_page(&req).unwrap();
        let j3 = assert_valid_page(&validator, &p3).to_string();
        assert!(!j3.contains("CANARY_"));
        assert_eq!(p3.items.len(), 1);
        assert!(!p3.has_more);
        assert!(matches!(
            &p3.items[0],
            TranscriptItem::User { text, .. } if text == &format!("{prefix}c")
        ));

        // 2) Tail (last_n = 2 -> emits [msg-b, msg-c], cursor decodes cleanly via After)
        let mut tail_req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        tail_req.mode = PageMode::Tail { last_n: 2 };
        let tail_page = read_transcript_page(&tail_req).unwrap();
        let jt = assert_valid_page(&validator, &tail_page).to_string();
        assert!(!jt.contains("CANARY_"));
        assert_eq!(tail_page.items.len(), 2);
        tail_req.mode = PageMode::After {
            cursor: tail_page.next_cursor.unwrap(),
        };
        let after_tail = read_transcript_page(&tail_req).unwrap();
        assert_valid_page(&validator, &after_tail);
        assert!(after_tail.items.is_empty());

        // 3) Around (centered on msg-b, max_items = 2 -> cursor decodes & advances cleanly to msg-c via After)
        let mut around_req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        around_req.mode = PageMode::Around { target_seq: b_seq };
        around_req.limits.max_items = 2;
        let around_page = read_transcript_page(&around_req).unwrap();
        let ja = assert_valid_page(&validator, &around_page).to_string();
        assert!(!ja.contains("CANARY_"));
        assert_eq!(around_page.target_seq_matched, Some(true));
        around_req.mode = PageMode::After {
            cursor: around_page.next_cursor.unwrap(),
        };
        let after_around = read_transcript_page(&around_req).unwrap();
        let jaa = assert_valid_page(&validator, &after_around).to_string();
        assert!(!jaa.contains("CANARY_"));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn opencode_around_has_more_and_multi_part_centering() {
    let validator = build_page_validator();
    let home = tempfile::tempdir().unwrap();
    let oc_dir = home.path().join(".local").join("share").join("opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let db_path = oc_dir.join("opencode.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                seq INTEGER NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session_part (
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                type TEXT NOT NULL,
                call_id TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );",
        )
        .unwrap();

        // 1) Multi-part sessions followed by a newer user turn (`oc-v2-arnd`, `oc-v1-arnd`):
        //    Message 0 emits seq 0 and seq 1 (assistant reasoning + text);
        //    Message 1 emits seq 4096 (user text).
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-v2-arnd', '/work', 'V2ARND', '1.0', 'm', 1000, 1002, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m2-0', 'oc-v2-arnd', 'assistant', 0, 1000, 1000, '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('m2-0', 'oc-v2-arnd', 0, 'reasoning', NULL, 1000, 1000, ?1)",
            [json!({"type": "reasoning", "text": "step-0"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('m2-0', 'oc-v2-arnd', 1, 'text', NULL, 1000, 1000, ?1)",
            [json!({"type": "text", "text": "reply-1"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m2-1', 'oc-v2-arnd', 'user', 1, 1001, 1001, ?1)",
            [json!({"text": "later-4096"}).to_string()],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO session VALUES ('oc-v1-arnd', '/work', 'V1ARND', '0.9', 'm', 1000, 1002, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('m1-0', 'oc-v1-arnd', 1000, 1000, '{\"role\":\"assistant\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('p1-0a', 'm1-0', 'oc-v1-arnd', 1000, 1000, ?1)",
            [json!({"type": "reasoning", "text": "step-0"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('p1-0b', 'm1-0', 'oc-v1-arnd', 1001, 1001, ?1)",
            [json!({"type": "text", "text": "reply-1"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('m1-1', 'oc-v1-arnd', 1002, 1002, '{\"role\":\"user\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('p1-1a', 'm1-1', 'oc-v1-arnd', 1002, 1002, ?1)",
            [json!({"type": "text", "text": "later-4096"}).to_string()],
        )
        .unwrap();

        // 2) Trailing non-emitting `system` sessions (`oc-v2-arnd-sys`, `oc-v1-arnd-sys`):
        //    Message 0 emits seq 0 and seq 1; Message 1 is `system` (0 emitted items).
        conn.execute(
            "INSERT INTO session_v2 VALUES ('oc-v2-arnd-sys', '/work', 'V2SYS', '1.0', 'm', 1000, 1002, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('ms2-0', 'oc-v2-arnd-sys', 'assistant', 0, 1000, 1000, '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('ms2-0', 'oc-v2-arnd-sys', 0, 'reasoning', NULL, 1000, 1000, ?1)",
            [json!({"type": "reasoning", "text": "step-0"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_part VALUES ('ms2-0', 'oc-v2-arnd-sys', 1, 'text', NULL, 1000, 1000, ?1)",
            [json!({"type": "text", "text": "reply-1"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('ms2-1', 'oc-v2-arnd-sys', 'system', 1, 1001, 1001, '{\"text\":\"sys\"}')",
            [],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO session VALUES ('oc-v1-arnd-sys', '/work', 'V1SYS', '0.9', 'm', 1000, 1002, '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('ms1-0', 'oc-v1-arnd-sys', 1000, 1000, '{\"role\":\"assistant\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('ps1-0a', 'ms1-0', 'oc-v1-arnd-sys', 1000, 1000, ?1)",
            [json!({"type": "reasoning", "text": "step-0"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO part VALUES ('ps1-0b', 'ms1-0', 'oc-v1-arnd-sys', 1001, 1001, ?1)",
            [json!({"type": "text", "text": "reply-1"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message VALUES ('ms1-1', 'oc-v1-arnd-sys', 1002, 1002, '{\"role\":\"system\"}')",
            [],
        )
        .unwrap();
    }

    // Verify Around `has_more` and `next_cursor` across both v2 and v1:
    for sid in ["oc-v2-arnd", "oc-v1-arnd"] {
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        req.mode = PageMode::Around { target_seq: 1 };
        req.limits.max_items = 1;

        let around = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &around);
        assert_eq!(around.items.len(), 1);
        assert_eq!(around.items[0].seq(), 1);
        assert_eq!(around.target_seq_matched, Some(true));
        assert!(
            around.has_more,
            "expected has_more=true on {sid} when seq=4096 follows target_seq=1"
        );
        assert!(around.page_truncated);

        // Following `next_cursor` via `After` yields the newer message (`seq = 4096`)!
        req.mode = PageMode::After {
            cursor: around.next_cursor.unwrap(),
        };
        let next_page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &next_page);
        assert_eq!(next_page.items.len(), 1);
        assert_eq!(next_page.items[0].seq(), 4096);
        assert!(!next_page.has_more);

        // Multi-part centering (`max_items = 3` around `target_seq = 1`) loads both messages `[0, 1, 4096]`:
        let mut wide_req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        wide_req.mode = PageMode::Around { target_seq: 1 };
        wide_req.limits.max_items = 3;
        let wide = read_transcript_page(&wide_req).unwrap();
        assert_valid_page(&validator, &wide);
        let seqs: Vec<u64> = wide.items.iter().map(TranscriptItem::seq).collect();
        assert_eq!(seqs, vec![0, 1, 4096]);
        assert!(!wide.has_more);
    }

    // Trailing non-emitting `system` message must NOT cause false `has_more = true`:
    for sid in ["oc-v2-arnd-sys", "oc-v1-arnd-sys"] {
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        req.mode = PageMode::Around { target_seq: 1 };
        req.limits.max_items = 1;

        let around = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &around);
        assert_eq!(around.items.len(), 1);
        assert_eq!(around.items[0].seq(), 1);
        assert!(
            !around.has_more,
            "trailing system message must not report has_more=true on {sid}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn chunk_boundary_multipart_around_all_shared_jsonl_drivers() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();

    let pad_line_to_512 = |build_json: &dyn Fn(&str) -> String| -> String {
        let base = build_json("");
        assert!(
            base.len() < 511,
            "base JSON record too long for 512B boundary: {}",
            base.len()
        );
        let pad_len = 511 - base.len();
        let full = format!("{}\n", build_json(&"p".repeat(pad_len)));
        assert_eq!(full.len(), 512);
        full
    };

    // 1) Claude Code (`claude-code-jsonl-v1`):
    //    512-byte first record emitting seq [0, 1, 2], 46-byte newer record at
    //    offset 512 (`seq = 512 << 12 = 2_097_152`), and trailing padding > 1024B.
    let claude_sid = "claude-bndry-exact";
    {
        let claude_proj = home.path().join(".claude/projects/-work-bndry");
        fs::create_dir_all(&claude_proj).unwrap();
        let first = pad_line_to_512(&|pad| {
            json!({
                "type": "user",
                "message": {
                    "content": [
                        {"type": "text", "text": "c0"},
                        {"type": "text", "text": "c1"},
                        {"type": "text", "text": format!("c2-{pad}")}
                    ]
                }
            })
            .to_string()
        });
        let second = "{\"type\":\"user\",\"message\":{\"content\":\"newer\"}}\n";
        assert_eq!(second.len(), 46);
        let third = format!(
            "{}\n",
            json!({"type": "user", "message": {"content": "z".repeat(600)}})
        );
        let body = format!("{first}{second}{third}");
        assert!(body.len() > 1024);
        fs::write(claude_proj.join(format!("{claude_sid}.jsonl")), body).unwrap();
    }

    // 2) Agy (`agy-sqlite-v1`): 512-byte `PLANNER_RESPONSE` first record emitting
    //    seq [0, 1, 2] (thinking + content + tool_call), newer record at offset 512
    //    (`seq = 2_097_152`), trailing padding > 1024B.
    let agy_sid = "01950000-0000-7000-8000-000000000025";
    {
        let agy_root = home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&agy_root).unwrap();
        let conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                workspace_uris TEXT,
                last_modified_time TEXT,
                nesting_depth INTEGER,
                parent_conversation_id TEXT
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, 'Agy Bndr', '[\"/work\"]', '2026-12-22T00:00:00Z', 0, '')",
            params![agy_sid],
        )
        .unwrap();
        let logs_dir = agy_root
            .join("brain")
            .join(agy_sid)
            .join(".system_generated/logs");
        fs::create_dir_all(&logs_dir).unwrap();
        let first = pad_line_to_512(&|pad| {
            json!({
                "type": "PLANNER_RESPONSE",
                "thinking": "a0",
                "content": "a1",
                "tool_calls": [{"name": "t", "id": "c1", "args": pad}]
            })
            .to_string()
        });
        let second = "{\"type\":\"USER_INPUT\",\"content\":\"agy-newer\"}\n";
        let third = format!(
            "{}\n",
            json!({"type": "USER_INPUT", "content": "z".repeat(600)})
        );
        let body = format!("{first}{second}{third}");
        assert!(body.len() > 1024);
        fs::write(logs_dir.join("transcript.jsonl"), body).unwrap();
    }

    // 3) Grok 1.x legacy (`grok-session-directory-v1`): 512-byte `assistant` first
    //    record emitting seq [0, 1, 2] (content + 2 tool_calls), newer record at
    //    offset 512 (`seq = 2_097_152`), trailing padding > 1024B.
    let grok_sid = "grok-leg-bndr";
    {
        let leg_dir = home
            .path()
            .join(".grok/sessions/%2Fwork%2Fbndr")
            .join(grok_sid);
        fs::create_dir_all(&leg_dir).unwrap();
        let first = pad_line_to_512(&|pad| {
            json!({
                "role": "assistant",
                "content": "g0",
                "tool_calls": [
                    {"name": "t1", "id": "1", "arguments": "x"},
                    {"name": "t2", "id": "2", "arguments": pad}
                ]
            })
            .to_string()
        });
        let second = "{\"role\":\"user\",\"content\":\"grok-newer\"}\n";
        let third = format!("{}\n", json!({"role": "user", "content": "z".repeat(600)}));
        let body = format!("{first}{second}{third}");
        assert!(body.len() > 1024);
        fs::write(leg_dir.join("chat_history.jsonl"), body).unwrap();
    }

    for (harness, sid) in [
        (Harness::ClaudeCode, claude_sid),
        (Harness::Agy, agy_sid),
        (Harness::Grok, grok_sid),
    ] {
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), harness, sid.to_owned());
        req.mode = PageMode::Around { target_seq: 2 };
        req.limits.max_items = 3;
        req.limits.max_source_scan_bytes = 1024;

        let page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &page);
        assert_eq!(page.target_seq_matched, Some(true));
        let seqs: Vec<u64> = page.items.iter().map(TranscriptItem::seq).collect();
        assert_eq!(
            seqs,
            vec![1, 2, 2_097_152],
            "Around failed centered multipart selection across 512B boundary on {harness:?}/{sid}"
        );
        assert!(page.has_more);
        assert!(page.page_truncated);
    }

    // 4) Codex (`codex-session-meta-v1`): line-1 `session_meta` + first record
    //    ending exactly at byte 512 (`target_offset > 0` with zero older items),
    //    followed by two 80-byte newer records and >1024B trailing padding under
    //    `max_items = 3`, `max_source_scan_bytes = 1024`: selects all 3 affordable
    //    records `[target, newer1, newer2]`!
    let codex_sid = "codex-chnk-boundary";
    let (codex_first_off, codex_second_off, codex_third_off) = {
        let codex_day = home.path().join(".codex/sessions/2026/12/22");
        fs::create_dir_all(&codex_day).unwrap();
        let meta = format!(
            "{}\n",
            json!({
                "type": "session_meta",
                "payload": {"id": codex_sid, "cwd": "/work", "cli_version": "0.151.0"}
            })
        );
        let first_off = meta.len() as u64;
        let build_first = |pad: &str| {
            json!({
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": format!("cx0-{pad}")}
            })
            .to_string()
        };
        let base_len = meta.len() + build_first("").len() + 1;
        assert!(base_len < 512);
        let first = format!("{}\n", build_first(&"p".repeat(512 - base_len)));
        assert_eq!(meta.len() + first.len(), 512);
        let second_off = 512_u64;
        let second = format!(
            "{}\n",
            json!({
                "type": "response_item",
                "payload": {"type": "message", "role": "assistant", "content": "cx1"}
            })
        );
        let third_off = second_off + (second.len() as u64);
        let third = format!(
            "{}\n",
            json!({
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": "cx2"}
            })
        );
        let fourth = format!(
            "{}\n",
            json!({
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": "z".repeat(600)}
            })
        );
        let body = format!("{meta}{first}{second}{third}{fourth}");
        assert!(body.len() > 1024);
        fs::write(
            codex_day.join(format!("rollout-2026-12-22T03-00-00-{codex_sid}.jsonl")),
            body,
        )
        .unwrap();
        (first_off, second_off, third_off)
    };

    let mut codex_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Codex, codex_sid);
    codex_req.mode = PageMode::Around {
        target_seq: codex_first_off << 12,
    };
    codex_req.limits.max_items = 3;
    codex_req.limits.max_source_scan_bytes = 1024;
    let codex_page = read_transcript_page(&codex_req).unwrap();
    assert_valid_page(&validator, &codex_page);
    let codex_seqs: Vec<u64> = codex_page.items.iter().map(TranscriptItem::seq).collect();
    assert_eq!(
        codex_seqs,
        vec![
            codex_first_off << 12,
            codex_second_off << 12,
            codex_third_off << 12
        ]
    );
    assert!(codex_page.has_more);
}

#[test]
#[allow(clippy::too_many_lines)]
fn opencode_worst_case_unicode_and_escaped_identifiers_cursor_bounds() {
    let validator = build_page_validator();
    let home = tempfile::tempdir().unwrap();
    let oc_dir = home.path().join(".local").join("share").join("opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let db_path = oc_dir.join("opencode.db");

    // 256 four-byte emoji scalars (`1,024` UTF-8 bytes) — maximum admitted `session_id`
    // under `MAX_SESSION_ID_CHARS = 256`:
    let v2_sid = "\u{1F980}".repeat(256);
    let mut v1_sid = "\u{1F680}".repeat(255);
    v1_sid.push('\u{1F980}');
    assert_eq!(v2_sid.chars().count(), 256);
    assert_eq!(v2_sid.len(), 1024);
    assert_eq!(v1_sid.chars().count(), 256);
    assert_eq!(v1_sid.len(), 1024);

    // 256 quotation marks (`\"` x 256 = `512` JSON-escaped bytes) and 256 backslashes
    // (`\\` x 256 = `512` JSON-escaped bytes) — worst-case admitted `message_id`s:
    let msg_quotes_256 = "\"".repeat(256);
    let msg_slashes_256 = "\\".repeat(256);
    let mut msg_mixed_256 = "\"".repeat(255);
    msg_mixed_256.push('\\');
    assert_eq!(msg_quotes_256.len(), 256);
    assert_eq!(msg_slashes_256.len(), 256);
    assert_eq!(msg_mixed_256.len(), 256);

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE session_message (
                id TEXT,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                seq INTEGER NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session_part (
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                type TEXT NOT NULL,
                call_id TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE session (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE message (
                id TEXT,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO session_v2 VALUES (?1, '/work', 'EmojiV2', '1.0', 'm', 1000, 1003, '')",
            params![&v2_sid],
        )
        .unwrap();
        for (seq, (mid, label)) in [
            (0_i64, (msg_quotes_256.as_str(), "v2-quotes")),
            (1_i64, (msg_slashes_256.as_str(), "v2-slashes")),
            (2_i64, (msg_mixed_256.as_str(), "v2-mixed")),
        ] {
            conn.execute(
                "INSERT INTO session_message VALUES (?1, ?2, 'user', ?3, ?4, ?4, '{}')",
                params![mid, &v2_sid, seq, 1000 + seq],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_part VALUES (?1, ?2, 0, 'text', NULL, ?3, ?3, ?4)",
                params![
                    mid,
                    &v2_sid,
                    1000 + seq,
                    json!({"type": "text", "text": label}).to_string()
                ],
            )
            .unwrap();
        }

        conn.execute(
            "INSERT INTO session VALUES (?1, '/work', 'EmojiV1', '0.9', 'm', 1000, 1003, '')",
            params![&v1_sid],
        )
        .unwrap();
        for (idx, (mid, label)) in [
            (0_i64, (msg_quotes_256.as_str(), "v1-quotes")),
            (1_i64, (msg_slashes_256.as_str(), "v1-slashes")),
            (2_i64, (msg_mixed_256.as_str(), "v1-mixed")),
        ] {
            let ts = 2000 + idx;
            conn.execute(
                "INSERT INTO message VALUES (?1, ?2, ?3, ?3, '{\"role\":\"user\"}')",
                params![mid, &v1_sid, ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO part VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
                params![
                    format!("p-esc-{idx}"),
                    mid,
                    &v1_sid,
                    ts,
                    json!({"type": "text", "text": label}).to_string()
                ],
            )
            .unwrap();
        }
    }

    for (sid, other_sid, prefix) in [
        (v2_sid.as_str(), v1_sid.as_str(), "v2-"),
        (v1_sid.as_str(), v2_sid.as_str(), "v1-"),
    ] {
        // 1) Forward -> Forward(after_cursor) -> After across all 3 worst-case messages:
        let mut req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        req.limits.max_items = 1;
        let p1 = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p1);
        assert_eq!(p1.items.len(), 1);
        assert!(matches!(
            &p1.items[0],
            TranscriptItem::User { text, .. } if text == &format!("{prefix}quotes")
        ));
        let c1 = p1.next_cursor.clone().unwrap();
        assert!(
            c1.len() <= crowprims_transcripts::MAX_CURSOR_CHARS,
            "cursor exceeded 2048 chars: {}",
            c1.len()
        );

        // Cross-session binding check on SHA-256 session_id binding:
        let mut wrong_session_req = TranscriptPageRequest::from_home(
            home.path().to_path_buf(),
            Harness::OpenCode,
            other_sid,
        );
        wrong_session_req.mode = PageMode::After { cursor: c1.clone() };
        assert!(matches!(
            read_transcript_page(&wrong_session_req),
            Err(crowprims_transcripts::TranscriptError::InvalidCursor(_))
        ));

        req.mode = PageMode::Forward {
            after_cursor: Some(c1),
        };
        let p2 = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p2);
        assert_eq!(p2.items.len(), 1);
        assert!(matches!(
            &p2.items[0],
            TranscriptItem::User { text, .. } if text == &format!("{prefix}slashes")
        ));
        let slashes_seq = p2.items[0].seq();
        let c2 = p2.next_cursor.clone().unwrap();
        assert!(c2.len() <= crowprims_transcripts::MAX_CURSOR_CHARS);

        req.mode = PageMode::After { cursor: c2 };
        let p3 = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &p3);
        assert_eq!(p3.items.len(), 1);
        assert!(!p3.has_more);
        assert!(matches!(
            &p3.items[0],
            TranscriptItem::User { text, .. } if text == &format!("{prefix}mixed")
        ));
        let c3 = p3.next_cursor.clone().unwrap();
        assert!(c3.len() <= crowprims_transcripts::MAX_CURSOR_CHARS);

        // 2) Tail -> After:
        let mut tail_req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        tail_req.mode = PageMode::Tail { last_n: 2 };
        let tail_page = read_transcript_page(&tail_req).unwrap();
        assert_valid_page(&validator, &tail_page);
        assert_eq!(tail_page.items.len(), 2);
        let tail_cursor = tail_page.next_cursor.unwrap();
        assert!(tail_cursor.len() <= crowprims_transcripts::MAX_CURSOR_CHARS);
        tail_req.mode = PageMode::After {
            cursor: tail_cursor,
        };
        let after_tail = read_transcript_page(&tail_req).unwrap();
        assert_valid_page(&validator, &after_tail);
        assert!(after_tail.items.is_empty());

        // 3) Around -> After (anchoring on message 0 with 256 quotes when max_items=1,
        //    and on message 1 with 256 backslashes when max_items=2):
        let mut around_req =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        around_req.mode = PageMode::Around {
            target_seq: p1.items[0].seq(),
        };
        around_req.limits.max_items = 1;
        let around_first_page = read_transcript_page(&around_req).unwrap();
        assert_valid_page(&validator, &around_first_page);
        assert_eq!(around_first_page.target_seq_matched, Some(true));
        let around_first_cursor = around_first_page.next_cursor.unwrap();
        assert!(around_first_cursor.len() <= crowprims_transcripts::MAX_CURSOR_CHARS);
        around_req.mode = PageMode::After {
            cursor: around_first_cursor,
        };
        around_req.limits.max_items = 2;
        let after_around_p1 = read_transcript_page(&around_req).unwrap();
        assert_valid_page(&validator, &after_around_p1);
        assert_eq!(after_around_p1.items.len(), 2);

        let mut around_mid =
            TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::OpenCode, sid);
        around_mid.mode = PageMode::Around {
            target_seq: slashes_seq,
        };
        around_mid.limits.max_items = 2;
        let around_mid_page = read_transcript_page(&around_mid).unwrap();
        assert_valid_page(&validator, &around_mid_page);
        let around_mid_cursor = around_mid_page.next_cursor.unwrap();
        assert!(around_mid_cursor.len() <= crowprims_transcripts::MAX_CURSOR_CHARS);
    }
}

#[test]
fn opencode_v1_missing_part_table_vs_empty_part_table_and_v2_tail_overhead() {
    let validator = build_page_validator();

    // 1) OpenCode v1 store with `session` + `message` rows, first WITH `part`
    //    present so we can mint a genuine v1 continuation cursor, then DROP `part`
    //    and verify all four pagination modes (`Forward`, `After`, `Tail`, `Around`)
    //    report `transcript_unavailable`:
    let missing_part_home = tempfile::tempdir().unwrap();
    let oc_dir_a = missing_part_home
        .path()
        .join(".local")
        .join("share")
        .join("opencode");
    fs::create_dir_all(&oc_dir_a).unwrap();
    let db_a = oc_dir_a.join("opencode.db");
    {
        let conn = Connection::open(&db_a).unwrap();
        conn.execute_batch(
            "CREATE TABLE session (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            INSERT INTO session VALUES ('oc-v1-nopart', '/work', 'NoPart', '0.9', 'm', 1000, 1002, '');
            INSERT INTO message VALUES ('m1', 'oc-v1-nopart', 1000, 1000, '{\"role\":\"user\"}');
            INSERT INTO part VALUES ('p1', 'm1', 'oc-v1-nopart', 1000, 1000, '{\"type\":\"text\",\"text\":\"hi\"}');",
        )
        .unwrap();
    }
    let seeded_page = read_transcript_page(&TranscriptPageRequest::from_home(
        missing_part_home.path().to_path_buf(),
        Harness::OpenCode,
        "oc-v1-nopart",
    ))
    .unwrap();
    let valid_v1_cursor = seeded_page.next_cursor.unwrap();
    {
        let conn = Connection::open(&db_a).unwrap();
        conn.execute_batch("DROP TABLE part;").unwrap();
    }

    for mode in [
        PageMode::Forward { after_cursor: None },
        PageMode::Forward {
            after_cursor: Some(valid_v1_cursor.clone()),
        },
        PageMode::After {
            cursor: valid_v1_cursor,
        },
        PageMode::Tail { last_n: 5 },
        PageMode::Around { target_seq: 0 },
    ] {
        let mut req = TranscriptPageRequest::from_home(
            missing_part_home.path().to_path_buf(),
            Harness::OpenCode,
            "oc-v1-nopart",
        );
        req.mode = mode;
        let page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &page);
        assert_eq!(
            page.transcript_status,
            TranscriptStatus::TranscriptUnavailable
        );
        assert!(page.items.is_empty());
        assert!(!page.has_more);
        assert!(page.next_cursor.is_none());
    }

    // 2) Contrast: OpenCode v1 store where `part` table IS present (even when empty
    //    for all messages in the session) returns `available` with zero items:
    let empty_part_home = tempfile::tempdir().unwrap();
    let oc_dir_b = empty_part_home
        .path()
        .join(".local")
        .join("share")
        .join("opencode");
    fs::create_dir_all(&oc_dir_b).unwrap();
    let db_b = oc_dir_b.join("opencode.db");
    {
        let conn = Connection::open(&db_b).unwrap();
        conn.execute_batch(
            "CREATE TABLE session (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            INSERT INTO session VALUES ('oc-v1-emptypart', '/work', 'EmptyPart', '0.9', 'm', 1000, 1002, '');
            INSERT INTO message VALUES ('m1', 'oc-v1-emptypart', 1000, 1000, '{\"role\":\"user\"}');",
        )
        .unwrap();
    }
    for mode in [
        PageMode::Forward { after_cursor: None },
        PageMode::Tail { last_n: 5 },
        PageMode::Around { target_seq: 0 },
    ] {
        let mut req = TranscriptPageRequest::from_home(
            empty_part_home.path().to_path_buf(),
            Harness::OpenCode,
            "oc-v1-emptypart",
        );
        req.mode = mode;
        let page = read_transcript_page(&req).unwrap();
        assert_valid_page(&validator, &page);
        assert_eq!(page.transcript_status, TranscriptStatus::Available);
        assert!(page.items.is_empty());
        assert!(!page.has_more);
        assert!(page.next_cursor.is_none());
    }

    // 3) OpenCode v2 `Tail` charges `MIN_SQLITE_ROW_OVERHEAD`
    //    for every above-range (`seq > MAX_PRIMARY_POS`) metadata row before skipping,
    //    so arbitrarily many above-range rows cannot bypass `max_source_scan_bytes`:
    let above_range_home = tempfile::tempdir().unwrap();
    let oc_dir_c = above_range_home
        .path()
        .join(".local")
        .join("share")
        .join("opencode");
    fs::create_dir_all(&oc_dir_c).unwrap();
    let db_c = oc_dir_c.join("opencode.db");
    {
        let conn = Connection::open(&db_c).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT,
                title TEXT,
                version TEXT,
                model TEXT,
                time_created INTEGER,
                time_updated INTEGER,
                parent_id TEXT
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                seq INTEGER NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            INSERT INTO session_v2 VALUES ('oc-v2-tail-cap', '/work', 'TailCap', '1.0', 'm', 1000, 1050, '');
            INSERT INTO session_message VALUES ('m-valid', 'oc-v2-tail-cap', 'user', 0, 1000, 1000, '{\"text\":\"reachable-when-budget-permits\"}');",
        )
        .unwrap();
        for idx in 1_u64..=40 {
            let over_seq = i64::try_from(crowprims_transcripts::MAX_PRIMARY_POS + idx).unwrap();
            conn.execute(
                "INSERT INTO session_message VALUES (?1, 'oc-v2-tail-cap', 'user', ?2, 1001, 1001, '{\"text\":\"over\"}')",
                params![format!("m-over-{idx:02}"), over_seq],
            )
            .unwrap();
        }
    }

    let mut tight_tail = TranscriptPageRequest::from_home(
        above_range_home.path().to_path_buf(),
        Harness::OpenCode,
        "oc-v2-tail-cap",
    );
    tight_tail.mode = PageMode::Tail { last_n: 5 };
    tight_tail.limits.max_source_scan_bytes = 1024;
    let tight_tail_page = read_transcript_page(&tight_tail).unwrap();
    assert_valid_page(&validator, &tight_tail_page);
    assert!(
        tight_tail_page.items.is_empty(),
        "40 above-range metadata rows must exhaust 1024B scan budget before reaching seq 0"
    );
    assert!(tight_tail_page.page_truncated);
    assert!(tight_tail_page.has_more);

    let mut ample_tail = tight_tail;
    ample_tail.limits.max_source_scan_bytes = 16384;
    let ample_tail_page = read_transcript_page(&ample_tail).unwrap();
    assert_valid_page(&validator, &ample_tail_page);
    assert_eq!(ample_tail_page.items.len(), 1);
    assert_eq!(ample_tail_page.items[0].seq(), 0);
    assert!(ample_tail_page.page_truncated);
}

#[test]
#[ignore = "subprocess helper invoked by zero_disk_writes_and_unchanged_nlink_and_two_process_live_wal_across_all_six_store_formats"]
fn child_public_reader_live_wal_helper() {
    use std::io::{BufRead, Write};

    let home = PathBuf::from(std::env::var("CROWPRIMS_CHILD_HOME").unwrap());
    let req = TranscriptPageRequest::from_home(home, Harness::Grok, "grok-2x-snap");
    let page = read_transcript_page(&req).expect("child read_transcript_page");
    assert_eq!(page.transcript_status, TranscriptStatus::Available);
    assert_eq!(page.items.len(), 1);
    println!("CHILD_PAGE_OK");
    std::io::stdout().flush().unwrap();

    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);

    let page2 = read_transcript_page(&req).expect("child second read_transcript_page");
    assert_eq!(page2.items.len(), 1);
    println!("CHILD_PAGE_DONE");
    std::io::stdout().flush().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn zero_disk_writes_and_unchanged_nlink_and_two_process_live_wal_across_all_six_store_formats() {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    #[cfg(unix)]
    fn file_nlink(meta: &fs::Metadata) -> u64 {
        use std::os::unix::fs::MetadataExt;
        meta.nlink()
    }
    #[cfg(not(unix))]
    fn file_nlink(_meta: &fs::Metadata) -> u64 {
        1
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (bool, bool, u64)> {
        let mut map = BTreeMap::new();
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            let entry = entry.unwrap();
            let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            map.insert(
                rel,
                (
                    meta.is_dir(),
                    meta.is_file(),
                    if meta.is_file() { file_nlink(&meta) } else { 0 },
                ),
            );
        }
        map
    }

    let validator = build_page_validator();
    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path().join("home");
    let temp_cand = sandbox.path().join("tmpdir");
    let xdg_cache = home.join(".cache");
    let backups = sandbox.path().join("backups");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&temp_cand).unwrap();
    fs::create_dir_all(&xdg_cache).unwrap();
    fs::create_dir_all(&backups).unwrap();

    // 1) Agy (`agy-sqlite-v1`): closed WAL DB + JSONL transcript
    let agy_root = home.join(".gemini/antigravity-cli");
    let agy_logs = agy_root.join("brain/agy-snap/.system_generated/logs");
    fs::create_dir_all(&agy_logs).unwrap();
    {
        let conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 title TEXT,
                 workspace_uris TEXT,
                 last_modified_time TEXT,
                 nesting_depth INTEGER,
                 parent_conversation_id TEXT
             );
             INSERT INTO conversation_summaries VALUES ('agy-snap', 'AgySnap', '[\"file:///work\"]', '2026-12-21T10:01:00Z', 0, '');",
        )
        .unwrap();
    }
    fs::write(
        agy_logs.join("transcript.jsonl"),
        "{\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-21T10:00:01Z\",\"content\":\"agy-hello\"}\n",
    )
    .unwrap();

    // 2) OpenCode (`opencode-sqlite-v2` covering both `v2` and `v1` tables in closed WAL DB)
    let oc_dir = home.join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let oc_db = oc_dir.join("opencode.db");
    {
        let conn = Connection::open(&oc_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             INSERT INTO session_v2 VALUES ('oc-v2-snap', '/work', 'OC2', '1.2', 'm', 1000, 1001, '');
             INSERT INTO session_message VALUES ('m2', 'oc-v2-snap', 'user', 0, 1000, 1000, '{\"text\":\"oc2-hi\"}');
             INSERT INTO session VALUES ('oc-v1-snap', '/work', 'OC1', '0.9', 'm', 1000, 1001, '');
             INSERT INTO message VALUES ('m1', 'oc-v1-snap', 1000, 1000, '{\"role\":\"user\"}');
             INSERT INTO part VALUES ('p1', 'm1', 'oc-v1-snap', 1000, 1000, '{\"type\":\"text\",\"text\":\"oc1-hi\"}');",
        )
        .unwrap();
    }

    // 3) Grok 2.x (`grok-sqlite-v1`): active LIVE-WAL writer with uncheckpointed turns!
    let grok2_dir = home.join(".grok/agent-host/sessions/grok-2x-snap");
    fs::create_dir_all(&grok2_dir).unwrap();
    let grok2_db = grok2_dir.join("session.sqlite");
    let live_grok_writer = Connection::open(&grok2_db).unwrap();
    let h0 = "34".repeat(32);
    let r0 = "cd".repeat(32);
    live_grok_writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
        )
        .unwrap();
    live_grok_writer
        .execute(
            "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
            params![json!({
                "sessionId": "grok-2x-snap",
                "manifestVersion": 1,
                "latestRootBlobIdHex": r0
            })
            .to_string()],
        )
        .unwrap();
    live_grok_writer
        .execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{r0}"),
                build_grok_root_proto(std::slice::from_ref(&h0))
            ],
        )
        .unwrap();
    live_grok_writer
        .execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{h0}"),
                json!({"role": "user", "content": "grok2-live-wal-hi"}).to_string()
            ],
        )
        .unwrap();
    // Ensure both `-wal` and `-shm` already exist before snapshotting:
    {
        let warm_reader = Connection::open(&grok2_db).unwrap();
        let _: i64 = warm_reader
            .query_row("PRAGMA schema_version;", [], |r| r.get(0))
            .unwrap();
    }
    assert!(grok2_dir.join("session.sqlite-wal").exists());
    assert!(grok2_dir.join("session.sqlite-shm").exists());

    // 4) Grok 1.x (`grok-session-directory-v1`)
    let grok1_dir = home.join(".grok/sessions/%2Fwork/grok-1x-snap");
    fs::create_dir_all(&grok1_dir).unwrap();
    fs::write(
        grok1_dir.join("summary.json"),
        "{\"title\":\"Grok1\",\"working_directory\":\"/work\"}",
    )
    .unwrap();
    fs::write(
        grok1_dir.join("chat_history.jsonl"),
        "{\"role\":\"user\",\"content\":\"grok1-hi\"}\n",
    )
    .unwrap();

    // 5) Claude Code (`claude-code-jsonl-v1`) — also hard-linked into `backups/` (`nlink == 2`)!
    let claude_dir = home.join(".claude/projects/-work");
    fs::create_dir_all(&claude_dir).unwrap();
    let claude_leaf = claude_dir.join("claude-snap.jsonl");
    fs::write(
        &claude_leaf,
        "{\"type\":\"user\",\"message\":{\"content\":\"claude-hi\"}}\n",
    )
    .unwrap();
    fs::hard_link(&claude_leaf, backups.join("claude-snap.jsonl.bak")).unwrap();
    fs::hard_link(&oc_db, backups.join("opencode.db.bak")).unwrap();

    // 6) Codex (`codex-session-meta-v1`)
    let codex_dir = home.join(".codex/sessions/2026/12/21");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(
        codex_dir.join("rollout-2026-12-21T10-00-00-codex-snap.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"type": "session_meta", "payload": {"id": "codex-snap", "cwd": "/work"}}),
            json!({"type": "response_item", "payload": {"type": "message", "role": "user", "content": "codex-hi"}})
        ),
    )
    .unwrap();

    // Snapshot store/home, temp candidate, and backup trees BEFORE any read:
    let before_home = snapshot_tree(&home);
    let before_temp = snapshot_tree(&temp_cand);
    let before_backups = snapshot_tree(&backups);

    for (harness, sid) in [
        (Harness::Agy, "agy-snap"),
        (Harness::OpenCode, "oc-v2-snap"),
        (Harness::OpenCode, "oc-v1-snap"),
        (Harness::Grok, "grok-2x-snap"),
        (Harness::Grok, "grok-1x-snap"),
        (Harness::ClaudeCode, "claude-snap"),
        (Harness::Codex, "codex-snap"),
    ] {
        for mode in [
            PageMode::Forward { after_cursor: None },
            PageMode::Tail { last_n: 5 },
            PageMode::Around { target_seq: 0 },
        ] {
            let mut req = TranscriptPageRequest::from_home(home.clone(), harness, sid);
            req.mode = mode;
            let page = read_transcript_page(&req).unwrap();
            assert_valid_page(&validator, &page);
            assert_eq!(page.transcript_status, TranscriptStatus::Available);
            assert_eq!(page.items.len(), 1);
        }
    }

    // Spawn two independent OS reader processes reading `grok-2x-snap`
    // concurrently while `live_grok_writer` remains open on the live-WAL store!
    let exe = std::env::current_exe().unwrap();
    let spawn_child = || {
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "child_public_reader_live_wal_helper",
                "--ignored",
                "--nocapture",
            ])
            .env("CROWPRIMS_CHILD_HOME", &home)
            .env("TMPDIR", &temp_cand)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        (child, stdin, stdout)
    };
    let (mut p1, mut in1, mut out1) = spawn_child();
    let (mut p2, mut in2, mut out2) = spawn_child();

    let wait_marker = |r: &mut BufReader<std::process::ChildStdout>, expected: &str| {
        let mut line = String::new();
        loop {
            line.clear();
            assert!(r.read_line(&mut line).unwrap() > 0);
            if line.trim() == expected {
                return;
            }
        }
    };
    wait_marker(&mut out1, "CHILD_PAGE_OK");
    wait_marker(&mut out2, "CHILD_PAGE_OK");

    // Verify tree and `st_nlink` WHILE both child processes are mid-flight too:
    assert_eq!(snapshot_tree(&home), before_home);
    assert_eq!(snapshot_tree(&temp_cand), before_temp);

    writeln!(in1, "GO").unwrap();
    writeln!(in2, "GO").unwrap();
    drop(in1);
    drop(in2);
    wait_marker(&mut out1, "CHILD_PAGE_DONE");
    wait_marker(&mut out2, "CHILD_PAGE_DONE");
    assert!(p1.wait().unwrap().success());
    assert!(p2.wait().unwrap().success());

    // Zero new entries and 100% unchanged `st_nlink` across home,
    // temp_cand, and backups, plus zero `.crowprims-*` entries in `/tmp` or `/var/tmp`!
    assert_eq!(snapshot_tree(&home), before_home);
    assert_eq!(snapshot_tree(&temp_cand), before_temp);
    assert_eq!(snapshot_tree(&backups), before_backups);
    for sys_tmp in [Path::new("/tmp"), Path::new("/var/tmp")] {
        if let Ok(rd) = fs::read_dir(sys_tmp) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                assert!(
                    !name.to_string_lossy().starts_with(".crowprims-"),
                    "unexpected staging artifact in {}: {:?}",
                    sys_tmp.display(),
                    name
                );
            }
        }
    }
    drop(live_grok_writer);
}

#[test]
#[ignore = "subprocess helper invoked by sqlite_sidecar_admission_matrix_memory_temp_store_and_bounded_vdbe"]
fn child_large_sort_file_operation_observation_helper() {
    let validator = build_page_validator();
    let home = PathBuf::from(std::env::var("CROWPRIMS_LARGE_SORT_HOME").expect("large sort home"));
    for sid in ["oc-v2-large-sort", "oc-v1-large-sort"] {
        for mode in [
            PageMode::Forward { after_cursor: None },
            PageMode::Tail { last_n: 5 },
            PageMode::Around {
                target_seq: 1250_u64 << 12,
            },
        ] {
            let mut req = TranscriptPageRequest::from_home(home.clone(), Harness::OpenCode, sid);
            req.mode = mode;
            req.limits.max_items = 5;
            req.limits.max_source_scan_bytes = 16 * 1024 * 1024;
            let page = read_transcript_page(&req).unwrap();
            assert_valid_page(&validator, &page);
            assert_eq!(page.transcript_status, TranscriptStatus::Available);
            assert_eq!(page.items.len(), 5);
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn sqlite_sidecar_admission_matrix_memory_temp_store_and_bounded_vdbe() {
    use std::fs::File;
    use std::process::Command;
    use std::time::Duration;

    let validator = build_page_validator();
    let root_tmp = tempfile::tempdir().unwrap();
    let historical = std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800); // 2020-01-01T00:00:00Z
    let post_2025 = std::time::UNIX_EPOCH + Duration::from_secs(1_735_689_600); // 2025-01-01T00:00:00Z

    // 0) Positive control for filesystem-operation detection: verify on this host
    //    filesystem that even a transient file creation + immediate unlink inside a
    //    writable directory advances the backdated directory `mtime` from 2020 to >2025!
    let control_dir = root_tmp.path().join("positive_control_dir");
    fs::create_dir_all(&control_dir).unwrap();
    let can_backdate_dir_mtime = File::open(&control_dir)
        .and_then(|f| f.set_modified(historical))
        .is_ok()
        && fs::symlink_metadata(&control_dir)
            .ok()
            .and_then(|m| m.modified().ok())
            .is_some_and(|t| t < post_2025);
    if can_backdate_dir_mtime {
        let transient_file = control_dir.join("transient.tmp");
        fs::write(&transient_file, b"x").unwrap();
        fs::remove_file(&transient_file).unwrap();
        let control_after = fs::symlink_metadata(&control_dir)
            .unwrap()
            .modified()
            .unwrap();
        assert!(
            control_after > post_2025,
            "positive control must detect transient create+unlink via directory mtime jump"
        );
    }

    // 1) Seed a WAL-mode OpenCode store with an uncheckpointed WAL turn,
    //    capture `<db>` and non-empty `<db>-wal` bytes, and test:
    //    (a) Missing `-shm` + non-empty `-wal` on a writable `0700` store directory
    //        (backdated directory mtime proves zero transient `-shm` creation),
    //    (b) Missing `-shm` + non-empty `-wal` on a `chmod 0555` kernel-read-only dir,
    //    (c) Missing `-shm` + 0-byte `-wal` on a `chmod 0555` kernel-read-only dir (reads cleanly),
    //    (d) Existing 0-byte writable `-shm` + non-empty `-wal` without live writer
    //        (reads uncheckpointed WAL turn via `?mode=ro&readonly_shm=1` while `-shm` stays 0 bytes!).
    let seed_db = root_tmp.path().join("seed_opencode.db");
    let writer = Connection::open(&seed_db).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);
             INSERT INTO session_v2 VALUES ('oc-side', '/work', 'Side', '1.2', 'm', 1000, 1000, '');",
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO session_message VALUES ('m0', 'oc-side', 'user', 0, 1001, 1001, '{\"text\":\"uncheckpointed-wal-turn\"}')",
            [],
        )
        .unwrap();
    let raw_db_bytes = fs::read(&seed_db).unwrap();
    let raw_wal_bytes = fs::read(root_tmp.path().join("seed_opencode.db-wal")).unwrap();
    assert!(!raw_wal_bytes.is_empty());
    drop(writer); // checkpoints seed_db cleanly after we captured raw_db_bytes + raw_wal_bytes!

    // (1a) Writable 0700 directory with `<db>` + non-empty `<db>-wal` and NO `-shm`:
    let home_missing_shm = root_tmp.path().join("home_missing_shm");
    let oc_missing_dir = home_missing_shm.join(".local/share/opencode");
    fs::create_dir_all(&oc_missing_dir).unwrap();
    fs::write(oc_missing_dir.join("opencode.db"), &raw_db_bytes).unwrap();
    fs::write(oc_missing_dir.join("opencode.db-wal"), &raw_wal_bytes).unwrap();
    if can_backdate_dir_mtime {
        File::open(&oc_missing_dir)
            .unwrap()
            .set_modified(historical)
            .unwrap();
    }
    let dir_mtime_before = fs::symlink_metadata(&oc_missing_dir)
        .unwrap()
        .modified()
        .unwrap();

    let missing_err = read_transcript_page(&TranscriptPageRequest::from_home(
        home_missing_shm.clone(),
        Harness::OpenCode,
        "oc-side",
    ))
    .expect_err("non-empty WAL with missing SHM must refuse without creating SHM");
    assert!(matches!(
        missing_err,
        TranscriptError::Sqlite {
            source: rusqlite::Error::SqliteFailure(ffi_err, _),
            ..
        } if ffi_err.extended_code == rusqlite::ffi::SQLITE_READONLY_CANTINIT
    ));
    assert!(!oc_missing_dir.join("opencode.db-shm").exists());
    let dir_mtime_after = fs::symlink_metadata(&oc_missing_dir)
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        dir_mtime_before, dir_mtime_after,
        "store directory mtime must remain untouched (zero transient -shm create+unlink)"
    );

    // (1d) Copied DB + non-empty WAL + 0-byte writable `-shm` (no live writer):
    let home_zero_shm = root_tmp.path().join("home_zero_shm");
    let oc_zero_shm_dir = home_zero_shm.join(".local/share/opencode");
    fs::create_dir_all(&oc_zero_shm_dir).unwrap();
    fs::write(oc_zero_shm_dir.join("opencode.db"), &raw_db_bytes).unwrap();
    fs::write(oc_zero_shm_dir.join("opencode.db-wal"), &raw_wal_bytes).unwrap();
    let zero_shm_file = oc_zero_shm_dir.join("opencode.db-shm");
    fs::write(&zero_shm_file, b"").unwrap();
    let zero_shm_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home_zero_shm.clone(),
        Harness::OpenCode,
        "oc-side",
    ))
    .unwrap();
    assert_valid_page(&validator, &zero_shm_page);
    assert_eq!(zero_shm_page.items.len(), 1);
    assert!(matches!(
        &zero_shm_page.items[0],
        TranscriptItem::User { text, .. } if text == "uncheckpointed-wal-turn"
    ));
    assert_eq!(
        fs::symlink_metadata(&zero_shm_file).unwrap().len(),
        0,
        "readonly_shm=1 must leave 0-byte writable -shm unextended"
    );

    // (1e) Live WAL writer after `PRAGMA wal_checkpoint(TRUNCATE)` (`0`-byte `-wal`
    //      beside active `32 KiB` `-shm`) committing concurrently with reader:
    let home_live_trunc = root_tmp.path().join("home_live_truncated_wal");
    let oc_live_trunc_dir = home_live_trunc.join(".local/share/opencode");
    fs::create_dir_all(&oc_live_trunc_dir).unwrap();
    let live_trunc_db = oc_live_trunc_dir.join("opencode.db");
    let live_trunc_writer = Connection::open(&live_trunc_db).unwrap();
    live_trunc_writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);
             INSERT INTO session_v2 VALUES ('oc-trunc-live', '/work', 'TruncLive', '1.2', 'm', 1000, 1000, '');
             INSERT INTO session_message VALUES ('m0', 'oc-trunc-live', 'user', 0, 1001, 1001, '{\"text\":\"turn-before-truncate\"}');
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    assert_eq!(
        fs::symlink_metadata(oc_live_trunc_dir.join("opencode.db-wal"))
            .unwrap()
            .len(),
        0
    );
    assert!(
        fs::symlink_metadata(oc_live_trunc_dir.join("opencode.db-shm"))
            .unwrap()
            .len()
            >= 32_768
    );
    let pre_commit_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home_live_trunc.clone(),
        Harness::OpenCode,
        "oc-trunc-live",
    ))
    .unwrap();
    assert_valid_page(&validator, &pre_commit_page);
    assert_eq!(pre_commit_page.items.len(), 1);
    live_trunc_writer
        .execute(
            "INSERT INTO session_message VALUES ('m1', 'oc-trunc-live', 'assistant', 1, 1002, 1002, '{\"text\":\"turn-after-truncate\"}')",
            [],
        )
        .unwrap();
    let post_commit_page = read_transcript_page(&TranscriptPageRequest::from_home(
        home_live_trunc,
        Harness::OpenCode,
        "oc-trunc-live",
    ))
    .unwrap();
    assert_valid_page(&validator, &post_commit_page);
    assert_eq!(post_commit_page.items.len(), 2);
    drop(live_trunc_writer);

    // (1b & 1c) Kernel-enforced `chmod 0555` read-only store directories on Unix:
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(&oc_missing_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_probe = File::create(oc_missing_dir.join("probe_denied"));
        let kernel_enforces_ro = ro_probe.is_err();
        let _ = ro_probe;
        if kernel_enforces_ro {
            let ro_missing_err = read_transcript_page(&TranscriptPageRequest::from_home(
                home_missing_shm.clone(),
                Harness::OpenCode,
                "oc-side",
            ))
            .unwrap_err();
            assert!(matches!(
                ro_missing_err,
                TranscriptError::Sqlite {
                    source: rusqlite::Error::SqliteFailure(ffi_err, _),
                    ..
                } if ffi_err.extended_code == rusqlite::ffi::SQLITE_READONLY_CANTINIT
            ));
        }
        fs::set_permissions(&oc_missing_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let home_empty_wal = root_tmp.path().join("home_empty_wal");
        let oc_empty_wal_dir = home_empty_wal.join(".local/share/opencode");
        fs::create_dir_all(&oc_empty_wal_dir).unwrap();
        fs::copy(&seed_db, oc_empty_wal_dir.join("opencode.db")).unwrap();
        fs::write(oc_empty_wal_dir.join("opencode.db-wal"), b"").unwrap();
        fs::set_permissions(
            oc_empty_wal_dir.join("opencode.db"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(
            oc_empty_wal_dir.join("opencode.db-wal"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(&oc_empty_wal_dir, fs::Permissions::from_mode(0o555)).unwrap();
        if kernel_enforces_ro {
            let ew_page = read_transcript_page(&TranscriptPageRequest::from_home(
                home_empty_wal.clone(),
                Harness::OpenCode,
                "oc-side",
            ))
            .unwrap();
            assert_valid_page(&validator, &ew_page);
            assert_eq!(ew_page.items.len(), 1);
            assert!(!oc_empty_wal_dir.join("opencode.db-shm").exists());
        }
        fs::set_permissions(&oc_empty_wal_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // 2) Large multi-megabyte unindexed OpenCode v2 and v1 store forcing
    //    `GROUP BY seq` + `ORDER BY` B-trees well past 2 MiB, verified via isolated
    //    child process file-operation observation (`0555` read-only TMPDIR AND
    //    backdated `2020-01-01` writable TMPDIR + DB dir), PLUS VDBE execution
    //    bound check under `max_source_scan_bytes = 1024`!
    let home_large = root_tmp.path().join("home_large_sort");
    let oc_large_dir = home_large.join(".local/share/opencode");
    fs::create_dir_all(&oc_large_dir).unwrap();
    let large_db = oc_large_dir.join("opencode.db");
    {
        let mut conn = Connection::open(&large_db).unwrap();
        // Deliberately omit secondary indexes on `(session_id, seq)` and
        // `(session_id, time_created)` so SQLite MUST build temporary B-trees for
        // `GROUP BY seq` and `ORDER BY`!
        conn.execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_message (id TEXT, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, type TEXT, call_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE message (id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE part (id TEXT, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             INSERT INTO session_v2 VALUES ('oc-v2-large-sort', '/work', 'LargeV2', '1.2', 'm', 1000, 1000, '');
             INSERT INTO session VALUES ('oc-v1-large-sort', '/work', 'LargeV1', '0.9', 'm', 1000, 1000, '');
             INSERT INTO session_v2 VALUES ('oc-v2-huge-unindexed', '/work', 'HugeV2', '1.2', 'm', 1000, 1000, '');
             INSERT INTO session VALUES ('oc-v1-huge-unindexed', '/work', 'HugeV1', '0.9', 'm', 1000, 1000, '');",
        )
        .unwrap();
        let pad = "S".repeat(1200);
        let tx = conn.transaction().unwrap();
        for idx in 0_i64..2_500 {
            // Insert in scrambled order so temporary B-tree sorting/grouping does real multi-MiB work:
            let seq = (idx * 997) % 2_500;
            let body_v2 = format!("{{\"text\":\"v2-{seq:04}-{pad}\"}}");
            tx.execute(
                "INSERT INTO session_message VALUES (?1, 'oc-v2-large-sort', 'user', ?2, ?3, ?3, ?4)",
                params![format!("m2-{seq:04}"), seq, 10_000 + seq, body_v2],
            )
            .unwrap();
            let ts = 10_000 + seq;
            tx.execute(
                "INSERT INTO message VALUES (?1, 'oc-v1-large-sort', ?2, ?2, '{\"role\":\"user\"}')",
                params![format!("m1-{seq:04}"), ts],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO part VALUES (?1, ?2, 'oc-v1-large-sort', ?3, ?3, ?4)",
                params![
                    format!("p1-{seq:04}"),
                    format!("m1-{seq:04}"),
                    ts,
                    format!("{{\"type\":\"text\",\"text\":\"v1-{seq:04}-{pad}\"}}")
                ],
            )
            .unwrap();
        }
        // Also seed 20,000 rows for bounded-VDBE small-budget interruption test:
        for idx in 0_i64..20_000 {
            let seq = 20_000 - idx;
            tx.execute(
                "INSERT INTO session_message VALUES (?1, 'oc-v2-huge-unindexed', 'user', ?2, ?2, ?2, '{\"text\":\"hi\"}')",
                params![format!("h2-{idx}"), seq],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO message VALUES (?1, 'oc-v1-huge-unindexed', ?2, ?2, '{\"role\":\"user\"}')",
                params![format!("h1-{idx}"), seq],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let exe = std::env::current_exe().unwrap();

    // (2a) Run large multi-MiB sort/group with `SQLITE_TMPDIR` / `TMPDIR` / `TMP` / `TEMP`
    //      pointed at a writable `0700` directory backdated to 2020-01-01 AND backdated DB dir:
    let watched_tmp = root_tmp.path().join("watched_writable_tmp");
    fs::create_dir_all(&watched_tmp).unwrap();
    if can_backdate_dir_mtime {
        File::open(&watched_tmp)
            .unwrap()
            .set_modified(historical)
            .unwrap();
        File::open(&oc_large_dir)
            .unwrap()
            .set_modified(historical)
            .unwrap();
    }
    let tmp_mtime_before = fs::symlink_metadata(&watched_tmp)
        .unwrap()
        .modified()
        .unwrap();
    let dbdir_mtime_before = fs::symlink_metadata(&oc_large_dir)
        .unwrap()
        .modified()
        .unwrap();

    let st_writable = Command::new(&exe)
        .args([
            "--exact",
            "child_large_sort_file_operation_observation_helper",
            "--ignored",
            "--nocapture",
        ])
        .env("CROWPRIMS_LARGE_SORT_HOME", &home_large)
        .env("SQLITE_TMPDIR", &watched_tmp)
        .env("TMPDIR", &watched_tmp)
        .env("TMP", &watched_tmp)
        .env("TEMP", &watched_tmp)
        .status()
        .unwrap();
    assert!(
        st_writable.success(),
        "large OpenCode v2/v1 sort+group helper must succeed in memory"
    );
    assert_eq!(
        fs::symlink_metadata(&watched_tmp)
            .unwrap()
            .modified()
            .unwrap(),
        tmp_mtime_before,
        "TMPDIR/SQLITE_TMPDIR mtime must remain untouched (zero transient temp-file creations)"
    );
    assert_eq!(
        fs::symlink_metadata(&oc_large_dir)
            .unwrap()
            .modified()
            .unwrap(),
        dbdir_mtime_before,
        "OpenCode DB directory mtime must remain untouched during multi-MiB sorting/grouping"
    );

    // (2b) Also run the same multi-MiB sort/group with `SQLITE_TMPDIR` / `TMPDIR`
    //      pointed at a `chmod 0555` kernel-read-only directory on Unix:
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_tmp = root_tmp.path().join("readonly_0555_tmp");
        fs::create_dir_all(&ro_tmp).unwrap();
        fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o555)).unwrap();
        let st_ro = Command::new(&exe)
            .args([
                "--exact",
                "child_large_sort_file_operation_observation_helper",
                "--ignored",
                "--nocapture",
            ])
            .env("CROWPRIMS_LARGE_SORT_HOME", &home_large)
            .env("SQLITE_TMPDIR", &ro_tmp)
            .env("TMPDIR", &ro_tmp)
            .env("TMP", &ro_tmp)
            .env("TEMP", &ro_tmp)
            .status()
            .unwrap();
        fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            st_ro.success(),
            "large OpenCode v2/v1 sort+group must succeed even when SQLITE_TMPDIR/TMPDIR is 0555 read-only"
        );
    }

    // (2c) Verify bounded SQLite VDBE execution on 20,000-row unindexed v2 & v1
    //      tables under a small 1024-byte scan budget: aborts cleanly with a
    //      schema-valid truncated page rather than scanning/sorting all 20,000 rows!
    for sid in ["oc-v2-huge-unindexed", "oc-v1-huge-unindexed"] {
        for mode in [
            PageMode::Forward { after_cursor: None },
            PageMode::Tail { last_n: 3 },
            PageMode::Around {
                target_seq: 500_u64 << 12,
            },
        ] {
            let mut req =
                TranscriptPageRequest::from_home(home_large.clone(), Harness::OpenCode, sid);
            req.mode = mode;
            req.limits.max_items = 3;
            req.limits.max_source_scan_bytes = 1024;
            let page = read_transcript_page(&req).unwrap();
            assert_valid_page(&validator, &page);
            assert_eq!(page.transcript_status, TranscriptStatus::Available);
            assert!(
                page.page_truncated && page.has_more,
                "20,000-row unindexed session must report bounded truncation under 1024B budget for {sid}"
            );
        }
    }
}

#[test]
fn agy_generic_exit_code_is_error_fifo_tool_name_pairing_tail_safety_and_clipped_modified_time() {
    let validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    let agy_dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_dir).unwrap();

    let sid = "00000000-0000-4000-8000-000000000611";
    let sid_clipped_mod = "00000000-0000-4000-8000-000000000612";
    {
        let conn = Connection::open(agy_dir.join("conversation_summaries.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 title TEXT,
                 workspace_uris TEXT,
                 last_modified_time TEXT,
                 nesting_depth INTEGER,
                 parent_conversation_id TEXT
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, 'Agy Tool Fidelity', '[\"file:///work/agy\"]', '2026-12-23T15:00:00Z', 0, '')",
            params![sid],
        )
        .unwrap();
        let oversized_mod = format!("2026-12-23T15:00:00Z{}", " ".repeat(180));
        assert!(oversized_mod.len() > 128);
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, 'Short Title', '[\"file:///work/agy\"]', ?2, 0, '')",
            params![sid_clipped_mod, oversized_mod],
        )
        .unwrap();
    }

    let logs_dir = agy_dir
        .join("brain")
        .join(sid)
        .join(".system_generated/logs");
    fs::create_dir_all(&logs_dir).unwrap();
    let lines = [
        json!({
            "type": "USER_INPUT",
            "created_at": "2026-12-23T15:00:01Z",
            "content": "Verify tools"
        })
        .to_string(),
        json!({
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "created_at": "2026-12-23T15:00:02Z",
            "model": "gemini-carbon",
            "tool_calls": [
                {"name": "run_command", "args": {"cmd": "true"}},
                {"name": "run_command_fail", "args": {"cmd": "false"}},
                {"name": "read_file", "args": {"path": "Cargo.toml"}}
            ]
        })
        .to_string(),
        json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:00:03Z",
            "status": "DONE",
            "exit_code": 0,
            "content": "ok"
        })
        .to_string(),
        json!({
            "type": "GENERIC",
            "source": "MODEL",
            "created_at": "2026-12-23T15:00:04Z",
            "status": "DONE",
            "exit_code": 1,
            "content": "command exited 1"
        })
        .to_string(),
        json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:00:05Z",
            "status": "CANCELLED",
            "content": "cancelled by caller"
        })
        .to_string(),
        // Extra 4th GENERIC row beyond the 3 offered tool_calls must stay `tool_name: None`:
        json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:00:06Z",
            "status": "DONE",
            "content": "unpaired extra generic"
        })
        .to_string(),
    ];
    fs::write(
        logs_dir.join("transcript.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();

    // 1) Forward full page pairs the 3 tool names FIFO, sets `is_error` accurately,
    //    and leaves the 4th unpaired GENERIC row with `tool_name: None`.
    let fwd = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Agy,
        sid,
    ))
    .unwrap();
    assert_valid_page(&validator, &fwd);
    let results: Vec<(&Option<String>, Option<bool>)> = fwd
        .items
        .iter()
        .filter_map(|it| match it {
            TranscriptItem::ToolResult {
                tool_name,
                is_error,
                ..
            } => Some((tool_name, *is_error)),
            _ => None,
        })
        .collect();
    assert_eq!(
        results,
        vec![
            (&Some("run_command".to_owned()), Some(false)),
            (&Some("run_command_fail".to_owned()), Some(true)),
            (&Some("read_file".to_owned()), Some(true)),
            (&None, Some(false)),
        ]
    );

    // 2) Full-turn `Tail` (`last_n: 10`) and `Around` preserve identical FIFO pairing:
    let mut tail_full_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    tail_full_req.mode = PageMode::Tail { last_n: 10 };
    let tail_full = read_transcript_page(&tail_full_req).unwrap();
    assert_valid_page(&validator, &tail_full);
    assert_eq!(tail_full.items, fwd.items);

    let mut around_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    around_req.mode = PageMode::Around {
        target_seq: fwd.items[5].seq(),
    };
    let around_page = read_transcript_page(&around_req).unwrap();
    assert_valid_page(&validator, &around_page);
    assert_eq!(around_page.items, fwd.items);

    // 3) Mid-turn backward `Tail` (`last_n: 2`, stopping after scanning only the
    //    trailing GENERIC lines before reaching `PLANNER_RESPONSE`) MUST leave
    //    `tool_name: None` rather than misattributing `"run_command"`!
    let mut tail_mid_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    tail_mid_req.mode = PageMode::Tail { last_n: 2 };
    let tail_mid = read_transcript_page(&tail_mid_req).unwrap();
    assert_valid_page(&validator, &tail_mid);
    assert_eq!(tail_mid.items.len(), 2);
    for it in &tail_mid.items {
        match it {
            TranscriptItem::ToolResult { tool_name, .. } => {
                assert_eq!(
                    *tool_name, None,
                    "mid-turn backward Tail slice must not misattribute tool_name: {it:?}"
                );
            }
            other => panic!("expected trailing ToolResult items, got {other:?}"),
        }
    }

    // 4) Clipped `last_modified_time` (> 128 bytes) flags `page_truncated = true`:
    let logs_mod = agy_dir
        .join("brain")
        .join(sid_clipped_mod)
        .join(".system_generated/logs");
    fs::create_dir_all(&logs_mod).unwrap();
    fs::write(
        logs_mod.join("transcript.jsonl"),
        "{\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-23T15:00:00Z\",\"content\":\"hi\"}\n",
    )
    .unwrap();
    let mut mod_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid_clipped_mod);
    mod_req.limits.max_source_scan_bytes = 1024;
    let mod_page = read_transcript_page(&mod_req).unwrap();
    assert_valid_page(&validator, &mod_page);
    assert!(
        mod_page.page_truncated,
        "byte-clipped Agy last_modified_time must flag budget_exhausted / page_truncated"
    );

    // 5) Cursor continuation across `PLANNER_RESPONSE` -> `GENERIC` line boundaries:
    //    - Page 1 (`max_items = 4`) ends right on the 3rd `ToolCall` of `PLANNER_RESPONSE`
    //      (`resume_same_line = false`).
    //    - Page 2 (`Forward { after_cursor }`, `max_items = 1`) emits `GENERIC #1` with
    //      `tool_name = Some("run_command")`.
    //    - Page 3 (`After`, `max_items = 3`) resumes between `GENERIC #1` and `GENERIC #2`
    //      and emits `Some("run_command_fail")`, `Some("read_file")`, and `None`!
    let mut split_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    split_req.limits.max_items = 4;
    let sp1 = read_transcript_page(&split_req).unwrap();
    assert_valid_page(&validator, &sp1);
    assert_eq!(sp1.items.len(), 4);
    assert!(matches!(
        sp1.items.last(),
        Some(TranscriptItem::ToolCall { tool_name, .. }) if tool_name == "read_file"
    ));

    split_req.mode = PageMode::Forward {
        after_cursor: sp1.next_cursor.clone(),
    };
    split_req.limits.max_items = 1;
    let sp2 = read_transcript_page(&split_req).unwrap();
    assert_valid_page(&validator, &sp2);
    assert_eq!(sp2.items.len(), 1);
    assert!(matches!(
        &sp2.items[0],
        TranscriptItem::ToolResult {
            tool_name: Some(name),
            is_error: Some(false),
            ..
        } if name == "run_command"
    ));

    split_req.mode = PageMode::After {
        cursor: sp2.next_cursor.clone().unwrap(),
    };
    split_req.limits.max_items = 3;
    let sp3 = read_transcript_page(&split_req).unwrap();
    assert_valid_page(&validator, &sp3);
    let sp3_results: Vec<(&Option<String>, Option<bool>)> = sp3
        .items
        .iter()
        .filter_map(|it| match it {
            TranscriptItem::ToolResult {
                tool_name,
                is_error,
                ..
            } => Some((tool_name, *is_error)),
            _ => None,
        })
        .collect();
    assert_eq!(
        sp3_results,
        vec![
            (&Some("run_command_fail".to_owned()), Some(true)),
            (&Some("read_file".to_owned()), Some(true)),
            (&None, Some(false)),
        ]
    );

    // 6) Live-follow `PageMode::After` (PLANNER_RESPONSE at EOF on page 1, including
    //    whitespace-only tool name normalized to `"tool"`, then GENERIC appended)
    //    AND outward-expansion `Around` with a zero-block unknown `"EPHEMERAL"` record
    //    resetting pairing:
    let mut live_text = fs::read_to_string(logs_dir.join("transcript.jsonl")).unwrap();
    live_text.push_str(
        &json!({
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "created_at": "2026-12-23T15:01:00Z",
            "tool_calls": [
                {"name": "   ", "args": {}},
                {"name": "live_follow_probe", "args": {}}
            ]
        })
        .to_string(),
    );
    live_text.push('\n');
    fs::write(logs_dir.join("transcript.jsonl"), &live_text).unwrap();

    let before_append = read_transcript_page(&TranscriptPageRequest::from_home(
        home.path().to_path_buf(),
        Harness::Agy,
        sid,
    ))
    .unwrap();
    assert_valid_page(&validator, &before_append);
    let ws_call = &before_append.items[before_append.items.len() - 2];
    assert!(matches!(
        ws_call,
        TranscriptItem::ToolCall { tool_name, .. } if tool_name == "tool"
    ));

    live_text.push_str(
        &json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:01:01Z",
            "status": "DONE",
            "exit_code": 0,
            "content": "ws tool result"
        })
        .to_string(),
    );
    live_text.push('\n');
    // Insert a zero-block unknown Agy record ("EPHEMERAL") before the 2nd GENERIC
    // to verify unknown non-GENERIC records reset pending tool pairing across both
    // `After` and outward-expansion `Around`:
    live_text.push_str(
        &json!({
            "type": "EPHEMERAL",
            "created_at": "2026-12-23T15:01:02Z",
            "note": " ".repeat(2048)
        })
        .to_string(),
    );
    live_text.push('\n');
    live_text.push_str(
        &json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:01:03Z",
            "status": "DONE",
            "content": "after ephemeral reset"
        })
        .to_string(),
    );
    live_text.push('\n');
    fs::write(logs_dir.join("transcript.jsonl"), &live_text).unwrap();

    let mut follow_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    follow_req.mode = PageMode::After {
        cursor: before_append.next_cursor.unwrap(),
    };
    let followed = read_transcript_page(&follow_req).unwrap();
    assert_valid_page(&validator, &followed);
    assert_eq!(followed.items.len(), 2);
    assert!(matches!(
        &followed.items[0],
        TranscriptItem::ToolResult {
            tool_name: Some(name),
            ..
        } if name == "tool"
    ));
    assert!(matches!(
        &followed.items[1],
        TranscriptItem::ToolResult {
            tool_name: None,
            ..
        }
    ));

    let mut outward_around =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid);
    outward_around.mode = PageMode::Around {
        target_seq: followed.items[1].seq(),
    };
    outward_around.limits.max_source_scan_bytes = 2_048;
    let outward_page = read_transcript_page(&outward_around).unwrap();
    assert_valid_page(&validator, &outward_page);
    let target_item = outward_page
        .items
        .iter()
        .find(|it| it.seq() == followed.items[1].seq())
        .unwrap();
    assert!(matches!(
        target_item,
        TranscriptItem::ToolResult {
            tool_name: None,
            ..
        }
    ));

    // Tight backward scan budget on `PageMode::After` when `PLANNER_RESPONSE` lies
    // > `remaining_scan / 2` bytes before `start_offset` (beyond `effective_head`)
    // must mark `page_truncated = true` (`budget_exhausted`) rather than silently
    // pretending the resumed `GENERIC` was cleanly unpaired:
    let sid_far = "00000000-0000-4000-8000-000000000904";
    {
        let conn = Connection::open(agy_dir.join("conversation_summaries.db")).unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, 'Far Offer Session', '[]', '2026-12-23T15:02:00Z', 0, '')",
            params![sid_far],
        )
        .unwrap();
    }
    let far_logs = agy_dir
        .join("brain")
        .join(sid_far)
        .join(".system_generated")
        .join("logs");
    fs::create_dir_all(&far_logs).unwrap();
    let mut far_jsonl = String::new();
    far_jsonl.push_str(
        &json!({
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-23T15:02:00Z",
            "response": "launching two tools with large pad",
            "padding": "p".repeat(70_000),
            "tool_calls": [
                {"id": "fc1", "name": "far_tool_one", "args": {}},
                {"id": "fc2", "name": "far_tool_two", "args": {}}
            ]
        })
        .to_string(),
    );
    far_jsonl.push('\n');
    far_jsonl.push_str(
        &json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:02:01Z",
            "status": "DONE",
            "padding": "g".repeat(12_000),
            "content": "first result"
        })
        .to_string(),
    );
    far_jsonl.push('\n');
    far_jsonl.push_str(
        &json!({
            "type": "GENERIC",
            "source": "TOOL",
            "created_at": "2026-12-23T15:02:02Z",
            "status": "DONE",
            "content": "second result"
        })
        .to_string(),
    );
    far_jsonl.push('\n');
    fs::write(far_logs.join("transcript.jsonl"), &far_jsonl).unwrap();

    let mut far_p1_req =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid_far);
    far_p1_req.limits.max_items = 3; // ToolCall#1 + ToolCall#2 + ToolResult#1
    let far_p1 = read_transcript_page(&far_p1_req).unwrap();
    assert_valid_page(&validator, &far_p1);
    assert_eq!(far_p1.items.len(), 3);
    assert!(far_p1.has_more);

    let mut far_p2_tight =
        TranscriptPageRequest::from_home(home.path().to_path_buf(), Harness::Agy, sid_far);
    far_p2_tight.mode = PageMode::After {
        cursor: far_p1.next_cursor.unwrap(),
    };
    far_p2_tight.limits.max_source_scan_bytes = 2_048;
    let far_p2 = read_transcript_page(&far_p2_tight).unwrap();
    assert_valid_page(&validator, &far_p2);
    assert_eq!(far_p2.items.len(), 1);
    assert!(
        far_p2.page_truncated,
        "tight backward pairing budget exhaustion must flag page_truncated"
    );
}
