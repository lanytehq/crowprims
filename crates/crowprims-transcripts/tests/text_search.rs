//! Integration, Unicode conformance, coverage, budget, allowlist, and zero-write
//! tests for Capability B (`search_text`, `crowprims/session-text-search-report/v0`).
#![allow(clippy::similar_names)]

use crowprims_sessions::{
    Cancellation, DiscoveryRequest, DriverRegistry, Harness, ObservedProcess,
};
use crowprims_testkit::FixtureHome;
use crowprims_transcripts::{
    read_transcript_page, search_text, CwdFilter, CwdFilterMode, HarnessSearchCoverage, MatchMode,
    PageMode, SearchStoreStatus, SessionLivenessFilter, TextSearchMode, TextSearchReport,
    TextSearchRequest, TranscriptPage, TranscriptPageRequest, TranscriptStatus,
};
use jsonschema::Validator;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

static HOOK_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn build_search_report_validator() -> Validator {
    let root = repo_root();
    let record_schema: Value = serde_json::from_str(
        &fs::read_to_string(root.join("schemas/crowprims/v0/session-record.schema.json")).unwrap(),
    )
    .unwrap();
    let page_schema: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("schemas/crowprims/transcripts/v0/session-transcript-page.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let search_schema: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("schemas/crowprims/transcripts/v0/session-text-search-report.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();

    jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(record_schema).unwrap(),
        )
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/transcripts/v0/session-transcript-page.schema.json",
            jsonschema::Resource::from_contents(page_schema).unwrap(),
        )
        .build(&search_schema)
        .expect("compile session-text-search-report schema")
}

fn build_page_validator() -> Validator {
    let root = repo_root();
    let record_schema: Value = serde_json::from_str(
        &fs::read_to_string(root.join("schemas/crowprims/v0/session-record.schema.json")).unwrap(),
    )
    .unwrap();
    let page_schema: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("schemas/crowprims/transcripts/v0/session-transcript-page.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();

    jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(record_schema).unwrap(),
        )
        .build(&page_schema)
        .expect("compile session-transcript-page schema")
}

fn assert_valid_report(validator: &Validator, report: &TextSearchReport) -> Value {
    let val = serde_json::to_value(report).expect("serialize TextSearchReport");
    let errors: Vec<String> = validator
        .iter_errors(&val)
        .map(|e| format!("{}: {}", e.instance_path, e))
        .collect();
    assert!(
        errors.is_empty(),
        "TextSearchReport failed JSON Schema validation:\n{}\nJSON:\n{}",
        errors.join("\n"),
        serde_json::to_string_pretty(&val).unwrap()
    );
    for cov in &report.coverage {
        assert_coverage_partition(cov);
    }
    val
}

fn assert_valid_page(validator: &Validator, page: &TranscriptPage) -> Value {
    let val = serde_json::to_value(page).expect("serialize TranscriptPage");
    let errors: Vec<String> = validator
        .iter_errors(&val)
        .map(|e| format!("{}: {}", e.instance_path, e))
        .collect();
    assert!(
        errors.is_empty(),
        "TranscriptPage failed JSON Schema validation:\n{}",
        errors.join("\n")
    );
    val
}

fn assert_coverage_partition(cov: &HarnessSearchCoverage) {
    assert_eq!(
        cov.eligible_sessions,
        cov.inspected_sessions + cov.unavailable_sessions + cov.skipped_budget_sessions,
        "coverage partition broken for {:?}: {cov:?}",
        cov.harness
    );
    assert!(
        cov.bytes_capped_sessions <= cov.inspected_sessions,
        "bytes_capped_sessions exceeded inspected_sessions for {:?}: {cov:?}",
        cov.harness
    );
}

fn canonical_non_verbatim(path: &Path) -> PathBuf {
    let canon = fs::canonicalize(path).unwrap();
    #[cfg(windows)]
    {
        if let Some(s) = canon.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            return PathBuf::from(s);
        }
    }
    canon
}

fn set_rfc3339_mtime(path: &Path, rfc3339: &str) {
    let dt = OffsetDateTime::parse(rfc3339, &Rfc3339).unwrap();
    let secs = u64::try_from(dt.unix_timestamp()).unwrap();
    let st = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(st)
        .unwrap();
}

fn encode_proto_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(val & 0x7F).unwrap();
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn build_grok_root_proto(hex_hashes: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for hex in hex_hashes {
        assert_eq!(hex.len(), 64);
        encode_proto_varint(10, &mut out); // field 1, wire_type 2
        encode_proto_varint(32, &mut out);
        for idx in (0..64).step_by(2) {
            let b = u8::from_str_radix(&hex[idx..idx + 2], 16).unwrap();
            out.push(b);
        }
    }
    out
}

#[allow(clippy::too_many_lines)]
fn seed_five_harness_fixture(home: &Path) {
    // 1) Agy (`agy-sqlite-v1`): one full session (`agy-main`) + one `conversations/<id>.db`-only session (`agy-conv-only`)
    let agy_root = home.join(".gemini/antigravity-cli");
    let agy_logs =
        agy_root.join("brain/00000000-0000-4000-8000-000000000101/.system_generated/logs");
    let agy_conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&agy_logs).unwrap();
    fs::create_dir_all(&agy_conv_dir).unwrap();
    {
        let conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 title TEXT,
                 workspace_uris TEXT,
                 last_modified_time TEXT,
                 nesting_depth INTEGER,
                 parent_conversation_id TEXT,
                 raw_summary BLOB
             );
             INSERT INTO conversation_summaries VALUES (
                 '00000000-0000-4000-8000-000000000101',
                 'Agy Café Über Review',
                 '[\"file:///work/alpha\"]',
                 '2026-12-21T18:00:00Z',
                 0,
                 '',
                 X''
             );",
        )
        .unwrap();
    }
    fs::write(
        agy_logs.join("transcript.jsonl"),
        format!(
            "{}\n{}\n",
            json!({
                "type": "USER_INPUT",
                "created_at": "2026-12-21T17:59:00Z",
                "content": "Inspect ΟΔΥΣΣΕΥΣ and Журнал logs"
            }),
            json!({
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-12-21T18:00:00Z",
                "model": "gemini-carbon",
                "thinking": "Checking 日本語セッション検索 details",
                "content": "Verified \u{212A}elvin threshold",
                "tool_calls": [{
                    "name": "read_config",
                    "id": "tc-agy-1",
                    "args": {"secret": "TOOL_PAYLOAD_ONLY_SECRET_AGY"}
                }]
            })
        ),
    )
    .unwrap();
    // Seed forbidden Agy files with distinct canaries:
    fs::write(
        agy_logs.join("transcript_full.jsonl"),
        "{\"type\":\"USER_INPUT\",\"content\":\"CANARY_FORBIDDEN_AGY_FULL_TRANSCRIPT\"}\n",
    )
    .unwrap();
    fs::write(
        agy_root.join("antigravity-oauth-token-unified"),
        "CANARY_FORBIDDEN_AGY_OAUTH_TOKEN",
    )
    .unwrap();
    fs::write(
        agy_root.join("settings.json"),
        "{\"token\":\"CANARY_FORBIDDEN_AGY_SETTINGS\"}",
    )
    .unwrap();
    fs::write(
        agy_root.join("history.jsonl"),
        "{\"text\":\"CANARY_FORBIDDEN_AGY_HISTORY\"}\n",
    )
    .unwrap();
    // Also seed a `conversations/<id>.db`-only top-level session discovered by `crowprims-sessions`
    // (must appear as `transcript_unavailable` in browse mode while `crowprims-transcripts` never opens `conversations/<id>.db`!):
    {
        let conv_db_path = agy_conv_dir.join("00000000-0000-4000-8000-000000000102.db");
        let cconn = Connection::open(&conv_db_path).unwrap();
        cconn
            .execute_batch(
                "CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);
                 INSERT INTO trajectory_metadata_blob VALUES ('main', X'');
                 CREATE TABLE secret_extra (k TEXT PRIMARY KEY, v TEXT);
                 INSERT INTO secret_extra VALUES ('secret_canary', 'CANARY_FORBIDDEN_AGY_CONVERSATION_DB');",
            )
            .unwrap();
        drop(cconn);
        set_rfc3339_mtime(&conv_db_path, "2026-12-21T20:15:00Z");
    }

    // 2) OpenCode (`opencode-sqlite-v2`: both `v2` and `v1` sessions + forbidden secret tables + system rows)
    let oc_dir = home.join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    {
        let conn = Connection::open(oc_dir.join("opencode.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_part (message_id TEXT NOT NULL, session_id TEXT NOT NULL, ordinal INTEGER NOT NULL, type TEXT NOT NULL, call_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE credential (id TEXT PRIMARY KEY, secret TEXT);
             CREATE TABLE env_secret (key TEXT PRIMARY KEY, val TEXT);
             CREATE TABLE account (id TEXT PRIMARY KEY, token TEXT);
             CREATE TABLE control_account (id TEXT PRIMARY KEY, token TEXT);
             INSERT INTO credential VALUES ('c1', 'CANARY_FORBIDDEN_OPENCODE_CREDENTIAL');
             INSERT INTO env_secret VALUES ('e1', 'CANARY_FORBIDDEN_OPENCODE_ENV_SECRET');
             INSERT INTO account VALUES ('a1', 'CANARY_FORBIDDEN_OPENCODE_ACCOUNT');
             INSERT INTO control_account VALUES ('ca1', 'CANARY_FORBIDDEN_OPENCODE_CONTROL_ACCOUNT');

             INSERT INTO session_v2 VALUES ('oc-v2-1', '/work/alpha/sub', 'OpenCode V2 Fuß Check', '1.2.0', 'claude-sonnet', 1797870000000, 1797873600000, '');
             INSERT INTO session_message VALUES ('oc2-sys', 'oc-v2-1', 'system', 0, 1797870000000, 1797870000000, '{\"text\":\"CANARY_FORBIDDEN_OPENCODE_SYSTEM_ROW\"}');
             INSERT INTO session_message VALUES ('oc2-u1', 'oc-v2-1', 'user', 1, 1797870001000, 1797870001000, '{}');
             INSERT INTO session_part VALUES ('oc2-u1', 'oc-v2-1', 0, 'system', NULL, 1797870001000, 1797870001000, '{\"type\":\"system\",\"text\":\"CANARY_FORBIDDEN_OPENCODE_SYSTEM_PART\"}');
             INSERT INTO session_part VALUES ('oc2-u1', 'oc-v2-1', 1, 'text', NULL, 1797870001000, 1797870001000, '{\"type\":\"text\",\"text\":\"Investigate Fußnoten and cafe\\u0301 parser\"}');
             INSERT INTO session_message VALUES ('oc2-a2', 'oc-v2-1', 'assistant', 2, 1797870002000, 1797870002000, '{}');
             INSERT INTO session_part VALUES ('oc2-a2', 'oc-v2-1', 0, 'tool', 'call-1', 1797870002000, 1797870002000, '{\"type\":\"tool\",\"tool\":\"env_reader\",\"state\":{\"status\":\"completed\",\"output\":\"TOOL_RESULT_SECRET_OPENCODE\"}}');
             INSERT INTO session_part VALUES ('oc2-a2', 'oc-v2-1', 1, 'text', NULL, 1797870002000, 1797870002000, '{\"type\":\"text\",\"text\":\"Completed walnut indexing\"}');

             INSERT INTO session_v2 VALUES ('oc-v2-other', '/work/alpha-other', 'OpenCode Other Project', '1.2.0', 'gpt', 1797860000000, 1797863600000, '');
             INSERT INTO session_message VALUES ('oc2-o0', 'oc-v2-other', 'user', 0, 1797860001000, 1797860001000, '{\"text\":\"Check istanbul locale handling\"}');",
        )
        .unwrap();
    }

    // 3) Grok 2.x (`grok-sqlite-v1`) + Grok 1.x (`grok-session-directory-v1`)
    let grok_ah = home.join(".grok/agent-host");
    let grok_sdir = grok_ah.join("sessions/grok2-sid");
    fs::create_dir_all(&grok_sdir).unwrap();
    {
        // `data.sqlite` holds discovery metadata + a data-only session (`grok2-data-only`) + forbidden daemon canary!
        let dconn = Connection::open(grok_ah.join("data.sqlite")).unwrap();
        dconn
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
                 INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:grok2-sid', '{\"workspacePaths\":[\"/work/alpha\"]}');
                 INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:grok2-data-only', '{\"workspacePaths\":[\"/work/alpha\"]}');
                 INSERT INTO ItemTable VALUES ('agentHostDaemon:secretToken', 'CANARY_FORBIDDEN_GROK_DATA_SQLITE');",
            )
            .unwrap();

        let sconn = Connection::open(grok_sdir.join("session.sqlite")).unwrap();
        let h_sys = "10".repeat(32);
        let h_u1 = "20".repeat(32);
        let h_a1 = "30".repeat(32);
        let h_unref = "99".repeat(32);
        let root_hex = "aa".repeat(32);
        sconn
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({
                    "sessionId": "grok2-sid",
                    "manifestVersion": 1,
                    "latestRootBlobIdHex": root_hex,
                    "createdAtMs": 1_797_880_000_000_i64
                })
                .to_string()],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO ItemTable VALUES ('agentHost:listingProjection', ?1)",
                params![json!({
                    "title": "Grok2 Walnut Session",
                    "updatedAtMs": 1_797_883_600_000_i64
                })
                .to_string()],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO ItemTable VALUES ('agentHost:checkpoints:secret', 'CANARY_FORBIDDEN_GROK_ITEM_KEY')",
                [],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{root_hex}"),
                    build_grok_root_proto(&[h_sys.clone(), h_u1.clone(), h_a1.clone()])
                ],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h_sys}"),
                    json!({"role": "system", "content": "CANARY_FORBIDDEN_GROK2_SYSTEM_BLOB"})
                        .to_string()
                ],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h_u1}"),
                    json!({"role": "user", "content": "First preliminary turn"}).to_string()
                ],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h_a1}"),
                    json!({"role": "assistant", "content": "Grok2 second turn with unique-grok2-anchor"}).to_string()
                ],
            )
            .unwrap();
        sconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h_unref}"),
                    json!({"role": "user", "content": "CANARY_FORBIDDEN_GROK2_UNREFERENCED_BLOB"})
                        .to_string()
                ],
            )
            .unwrap();
    }

    let grok1_dir = home.join(".grok/sessions/%2Fwork%2Falpha/grok1-sid");
    fs::create_dir_all(&grok1_dir).unwrap();
    fs::write(
        grok1_dir.join("summary.json"),
        json!({
            "session_id": "grok1-sid",
            "title": "Grok1 Legacy Summary",
            "working_directory": "/work/alpha",
            "updated_at": "2026-12-21T16:00:00Z"
        })
        .to_string(),
    )
    .unwrap();
    set_rfc3339_mtime(&grok1_dir.join("summary.json"), "2026-12-21T16:00:00Z");
    fs::write(
        grok1_dir.join("system_prompt.txt"),
        "CANARY_FORBIDDEN_GROK1_SYSTEM_PROMPT",
    )
    .unwrap();
    fs::write(
        grok1_dir.join("chat_history.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"type": "system", "content": "CANARY_FORBIDDEN_GROK1_SYSTEM_LINE"}),
            json!({"role": "user", "content": "Grok1 legacy walnut phrase match"})
        ),
    )
    .unwrap();
    set_rfc3339_mtime(
        &grok1_dir.join("chat_history.jsonl"),
        "2026-12-21T16:00:00Z",
    );

    // 4) Claude Code (`claude-code-jsonl-v1`) + excluded `subagents/`
    let claude_proj = home.join(".claude/projects/-work-alpha");
    let claude_sub = claude_proj.join("claude-sid/subagents");
    fs::create_dir_all(&claude_sub).unwrap();
    fs::write(
        claude_sub.join("sub-1.jsonl"),
        "{\"type\":\"user\",\"cwd\":\"/work/alpha\",\"message\":{\"content\":\"CANARY_FORBIDDEN_CLAUDE_SUBAGENT\"}}\n",
    )
    .unwrap();
    let deep_prefix = "padding ".repeat(1600); // > 12 KiB before the needle!
    fs::write(
        claude_proj.join("claude-sid.jsonl"),
        format!(
            "{}\n{}\n{}\n",
            json!({"type": "ai-title", "aiTitle": "Claude \x1b[31mTitle\x1b[0m\u{202E}"}),
            json!({
                "type": "user",
                "cwd": "/work/alpha",
                "timestamp": "2026-12-21T19:00:00Z",
                "message": {"content": "Initial question"}
            }),
            json!({
                "type": "assistant",
                "cwd": "/work/alpha",
                "timestamp": "2026-12-21T19:01:00Z",
                "message": {
                    "content": [
                        {"type": "text", "text": format!("{deep_prefix}\x1b[32mDEEP_SNIPPET_NEEDLE\x1b[0m\u{2066} after-context")},
                        {"type": "tool_use", "id": "tu-1", "name": "bash_runner", "input": {"cmd": "echo TOOL_ARG_SECRET_CLAUDE"}}
                    ]
                }
            })
        ),
    )
    .unwrap();
    set_rfc3339_mtime(
        &claude_proj.join("claude-sid.jsonl"),
        "2026-12-21T19:01:00Z",
    );

    // 5) Codex (`codex-session-meta-v1`) + mismatched `session_meta.payload.id` decoy
    let codex_day = home.join(".codex/sessions/2026/12/21");
    fs::create_dir_all(&codex_day).unwrap();
    fs::write(
        codex_day.join("rollout-2026-12-21T20-00-00-codex-sid.jsonl"),
        format!(
            "{}\n{}\n{}\n",
            json!({
                "timestamp": "2026-12-21T20:00:00Z",
                "type": "session_meta",
                "payload": {"id": "codex-sid", "cwd": "/work/alpha", "cli_version": "0.166.0"}
            }),
            json!({
                "timestamp": "2026-12-21T20:00:01Z",
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": "Codex walnut query"}
            }),
            json!({
                "timestamp": "2026-12-21T20:00:02Z",
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "fc-1", "output": "TOOL_OUTPUT_SECRET_CODEX"}
            })
        ),
    )
    .unwrap();
    set_rfc3339_mtime(
        &codex_day.join("rollout-2026-12-21T20-00-00-codex-sid.jsonl"),
        "2026-12-21T20:00:02Z",
    );
    fs::write(
        codex_day.join("rollout-2026-12-21T20-05-00-codex-spoof.jsonl"),
        format!(
            "{}\n{}\n",
            json!({
                "timestamp": "2026-12-21T20:05:00Z",
                "type": "session_meta",
                "payload": {"id": "different-real-id", "cwd": "/work/alpha"}
            }),
            json!({
                "timestamp": "2026-12-21T20:05:01Z",
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": "CANARY_FORBIDDEN_CODEX_MISMATCHED_META"}
            })
        ),
    )
    .unwrap();
    set_rfc3339_mtime(
        &codex_day.join("rollout-2026-12-21T20-05-00-codex-spoof.jsonl"),
        "2026-12-21T20:05:01Z",
    );
}

#[test]
fn browse_mode_matches_crowprims_sessions_1_to_1_and_preserves_liveness() {
    let validator = build_search_report_validator();
    let home = FixtureHome::new().unwrap();
    seed_five_harness_fixture(home.path());

    // Inject deterministic observed processes marking `claude-sid` live (PID 4242)!
    let procs = vec![ObservedProcess::with_command_line(
        4242,
        "claude",
        Some(PathBuf::from("/usr/local/bin/claude")),
        vec![
            "claude".to_owned(),
            "--resume".to_owned(),
            "claude-sid".to_owned(),
        ],
    )];

    let disc_req = DiscoveryRequest::new(home.path().to_path_buf());
    let expected_disc = DriverRegistry::with_default_drivers()
        .discover_with_processes(&disc_req, &procs)
        .unwrap();
    assert!(!expected_disc.sessions.is_empty());

    for raw_query in [None, Some("   \t\n ".to_owned())] {
        let mut req = TextSearchRequest::from_home(home.path().to_path_buf());
        req.query = raw_query;
        req.observed_processes = Some(procs.clone());

        let report = search_text(&req, &Cancellation::default()).unwrap();
        let json_val = assert_valid_report(&validator, &report);
        assert_eq!(report.mode, TextSearchMode::Browse);
        assert_eq!(report.unicode_version, "18.0.0");
        assert_eq!(report.case_fold_mode, "unicode_simple");
        assert!(!report.include_snippets);
        assert!(!report.include_tool_payloads);
        assert_eq!(report.coverage.len(), 5);

        // Exact 1:1 `SessionRecord` vector parity with `crowprims-sessions`!
        let browse_records: Vec<_> = report.hits.iter().map(|h| h.session.clone()).collect();
        assert_eq!(browse_records, expected_disc.sessions);

        // Confirm `claude-sid` preserved `observed_live == true, pid == Some(4242)` and scrubbed title!
        let claude_hit = report
            .hits
            .iter()
            .find(|h| h.session.session_id == "claude-sid")
            .unwrap();
        assert!(claude_hit.session.observed_live);
        assert_eq!(claude_hit.session.pid, Some(4242));
        assert_eq!(claude_hit.title.as_deref(), Some("Claude Title"));

        // Confirm fallback metadata-only sessions (`00000000-0000-4000-8000-000000000102` and `grok2-data-only`)
        // appear with `TranscriptStatus::TranscriptUnavailable` without opening forbidden files!
        for unavailable_sid in ["00000000-0000-4000-8000-000000000102", "grok2-data-only"] {
            let h = report
                .hits
                .iter()
                .find(|h| h.session.session_id == unavailable_sid)
                .unwrap();
            assert_eq!(h.transcript_status, TranscriptStatus::TranscriptUnavailable);
        }

        let serialized = json_val.to_string();
        assert!(!serialized.contains("CANARY_FORBIDDEN_"));
    }

    // Liveness filters (`ObservedLiveOnly` vs `InactiveOnly`):
    let mut live_req = TextSearchRequest::from_home(home.path().to_path_buf());
    live_req.observed_processes = Some(procs.clone());
    live_req.liveness = SessionLivenessFilter::ObservedLiveOnly;
    let live_report = search_text(&live_req, &Cancellation::default()).unwrap();
    assert_valid_report(&validator, &live_report);
    assert_eq!(live_report.hits.len(), 1);
    assert_eq!(live_report.hits[0].session.session_id, "claude-sid");

    let mut inactive_req = TextSearchRequest::from_home(home.path().to_path_buf());
    inactive_req.observed_processes = Some(procs);
    inactive_req.liveness = SessionLivenessFilter::InactiveOnly;
    let inactive_report = search_text(&inactive_req, &Cancellation::default()).unwrap();
    assert_valid_report(&validator, &inactive_report);
    assert_eq!(inactive_report.hits.len() + 1, expected_disc.sessions.len());
    assert!(inactive_report
        .hits
        .iter()
        .all(|h| !h.session.observed_live));
}

#[test]
#[allow(clippy::too_many_lines)]
fn unicode_18_0_0_conformance_allowlist_isolation_default_off_hygiene_and_around_roundtrip() {
    let report_validator = build_search_report_validator();
    let page_validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    seed_five_harness_fixture(home.path());

    // 1) Unicode 18.0.0 non-ASCII queries across AllTerms and Phrase:
    for (query, mode, expected_sids) in [
        // NFC `café` matches both NFC `Café` (Agy title) and NFD `cafe\u{0301}` (OpenCode v2 turn)!
        (
            "caf\u{00E9}",
            MatchMode::AllTerms,
            vec!["00000000-0000-4000-8000-000000000101", "oc-v2-1"],
        ),
        // NFD uppercase `CAFE\u{0301}` + `ÜBER` matches Agy session (`title`):
        (
            "CAFE\u{0301} über",
            MatchMode::AllTerms,
            vec!["00000000-0000-4000-8000-000000000101"],
        ),
        // Greek final sigma `οδυσσευς` + Cyrillic `журнал` + Kelvin `kelvin` + CJK:
        (
            "οδυσσευς журнал kelvin 日本語セッション検索",
            MatchMode::AllTerms,
            vec!["00000000-0000-4000-8000-000000000101"],
        ),
        // German capital sharp S (U+1E9E -> `ß` under Simple Case Folding `S`) matches `Fuß` & `Fußnoten`:
        ("FU\u{1E9E}", MatchMode::AllTerms, vec!["oc-v2-1"]),
        // German `FUSS` must NOT match `Fuß` (1:1 Simple Case Folding, no multi-scalar `F` expansion):
        ("FUSS", MatchMode::AllTerms, vec![]),
        // Turkish dotless i (U+0131 + `stanbul`) must NOT match ASCII `istanbul` (locale-independent, `T` excluded):
        ("\u{0131}stanbul", MatchMode::AllTerms, vec![]),
        // Turkish uppercase ASCII `ISTANBUL` matches `istanbul` (`I` -> `i`):
        ("ISTANBUL", MatchMode::AllTerms, vec!["oc-v2-other"]),
        // Phrase mode (`"legacy walnut phrase"` vs non-contiguous `"legacy match"`):
        ("legacy walnut phrase", MatchMode::Phrase, vec!["grok1-sid"]),
        ("legacy match", MatchMode::Phrase, vec![]),
        // `tool_call.tool_name` (`bash_runner`, `read_config`) IS matched by default (`include_tool_payloads == false`):
        ("bash_runner", MatchMode::AllTerms, vec!["claude-sid"]),
    ] {
        let mut req = TextSearchRequest::from_home(home.path().to_path_buf());
        req.query = Some(query.to_owned());
        req.match_mode = mode;
        req.observed_processes = Some(Vec::new());
        let rep = search_text(&req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &rep);
        let actual_sids: BTreeSet<&str> = rep
            .hits
            .iter()
            .map(|h| h.session.session_id.as_str())
            .collect();
        let expected_set: BTreeSet<&str> = expected_sids.into_iter().collect();
        assert_eq!(actual_sids, expected_set, "query={query:?} mode={mode:?}");
        // Default `include_snippets == false` -> every `snippet` MUST be `None`!
        assert!(rep.hits.iter().all(|h| h.snippet.is_none()));
    }

    // 2) Default-off `include_tool_payloads: false` secret hygiene:
    for secret in [
        "TOOL_PAYLOAD_ONLY_SECRET_AGY",
        "TOOL_RESULT_SECRET_OPENCODE",
        "TOOL_ARG_SECRET_CLAUDE",
        "TOOL_OUTPUT_SECRET_CODEX",
    ] {
        let mut default_req = TextSearchRequest::from_home(home.path().to_path_buf());
        default_req.query = Some(secret.to_owned());
        default_req.observed_processes = Some(Vec::new());
        let default_rep = search_text(&default_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &default_rep);
        assert!(
            default_rep.hits.is_empty(),
            "tool payload secret {secret} must NOT match when include_tool_payloads is false"
        );

        let mut opt_in_req = default_req;
        opt_in_req.include_tool_payloads = true;
        opt_in_req.include_snippets = true;
        let opt_in_rep = search_text(&opt_in_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &opt_in_rep);
        assert_eq!(
            opt_in_rep.hits.len(),
            1,
            "tool payload secret {secret} must match when include_tool_payloads is true"
        );
        assert!(opt_in_rep.hits[0]
            .snippet
            .as_deref()
            .unwrap()
            .contains(secret));
    }

    // 3) Forbidden files, secret tables, and system prompt scaffolding NEVER match even with
    //    `include_tool_payloads = true` and `include_snippets = true`:
    for forbidden_canary in [
        "CANARY_FORBIDDEN_AGY_FULL_TRANSCRIPT",
        "CANARY_FORBIDDEN_AGY_OAUTH_TOKEN",
        "CANARY_FORBIDDEN_AGY_SETTINGS",
        "CANARY_FORBIDDEN_AGY_HISTORY",
        "CANARY_FORBIDDEN_AGY_CONVERSATION_DB",
        "CANARY_FORBIDDEN_OPENCODE_CREDENTIAL",
        "CANARY_FORBIDDEN_OPENCODE_ENV_SECRET",
        "CANARY_FORBIDDEN_OPENCODE_ACCOUNT",
        "CANARY_FORBIDDEN_OPENCODE_CONTROL_ACCOUNT",
        "CANARY_FORBIDDEN_OPENCODE_SYSTEM_ROW",
        "CANARY_FORBIDDEN_OPENCODE_SYSTEM_PART",
        "CANARY_FORBIDDEN_GROK_DATA_SQLITE",
        "CANARY_FORBIDDEN_GROK_ITEM_KEY",
        "CANARY_FORBIDDEN_GROK2_SYSTEM_BLOB",
        "CANARY_FORBIDDEN_GROK2_UNREFERENCED_BLOB",
        "CANARY_FORBIDDEN_GROK1_SYSTEM_PROMPT",
        "CANARY_FORBIDDEN_GROK1_SYSTEM_LINE",
        "CANARY_FORBIDDEN_CLAUDE_SUBAGENT",
        "CANARY_FORBIDDEN_CODEX_MISMATCHED_META",
    ] {
        let mut req = TextSearchRequest::from_home(home.path().to_path_buf());
        req.query = Some(forbidden_canary.to_owned());
        req.include_tool_payloads = true;
        req.include_snippets = true;
        req.observed_processes = Some(Vec::new());
        let rep = search_text(&req, &Cancellation::default()).unwrap();
        let raw = assert_valid_report(&report_validator, &rep).to_string();
        assert!(
            rep.hits.is_empty() && !raw.contains(forbidden_canary),
            "forbidden canary leaked: {forbidden_canary}"
        );
    }

    // 4) Deep (> 12 KiB) centered snippet scrubbing (`<= 240` scalars, ANSI & BiDi stripped)
    //    AND `first_match_seq` -> `PageMode::Around` round-trip across harnesses!
    let mut deep_req = TextSearchRequest::from_home(home.path().to_path_buf());
    deep_req.query = Some("deep_snippet_needle".to_owned());
    deep_req.include_snippets = true;
    deep_req.observed_processes = Some(Vec::new());
    let deep_rep = search_text(&deep_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &deep_rep);
    assert_eq!(deep_rep.hits.len(), 1);
    let deep_hit = &deep_rep.hits[0];
    let snip = deep_hit.snippet.as_deref().unwrap();
    assert!(
        snip.contains("DEEP_SNIPPET_NEEDLE"),
        "snippet must center on deep match at >12 KiB offset: {snip:?}"
    );
    assert!(snip.chars().count() <= 240);
    assert!(!snip.contains('\x1b') && !snip.contains('\u{2066}') && !snip.contains('\u{202E}'));

    // Round-trip `first_match_seq` -> `read_transcript_page(PageMode::Around)` across all 5 harnesses:
    for (query, expected_harness) in [
        ("kelvin", Harness::Agy),
        ("walnut", Harness::OpenCode),
        ("unique-grok2-anchor", Harness::Grok),
        ("deep_snippet_needle", Harness::ClaudeCode),
        ("Codex walnut", Harness::Codex),
    ] {
        let mut req = TextSearchRequest::from_home(home.path().to_path_buf());
        req.harnesses = BTreeSet::from([expected_harness]);
        req.query = Some(query.to_owned());
        req.observed_processes = Some(Vec::new());
        let rep = search_text(&req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &rep);
        assert!(!rep.hits.is_empty(), "missing hit for {expected_harness:?}");
        for hit in &rep.hits {
            let target_seq = hit.first_match_seq.expect("turn hit has first_match_seq");
            let mut page_req = TranscriptPageRequest::from_home(
                home.path().to_path_buf(),
                hit.session.harness,
                hit.session.session_id.clone(),
            );
            page_req.mode = PageMode::Around { target_seq };
            page_req.limits.max_items = 5;
            let around_page = read_transcript_page(&page_req).unwrap();
            assert_valid_page(&page_validator, &around_page);
            assert_eq!(
                around_page.target_seq_matched,
                Some(true),
                "first_match_seq={target_seq} failed Around round-trip on {:?}/{}",
                hit.session.harness,
                hit.session.session_id
            );
            assert!(around_page.items.iter().any(|it| it.seq() == target_seq));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cwd_exact_vs_subtree_time_bounds_source_roots_multipage_budgets_cancellation_and_grok_vdbe_truncation(
) {
    let report_validator = build_search_report_validator();
    let page_validator = build_page_validator();
    let home = FixtureHome::new().unwrap();
    seed_five_harness_fixture(home.path());

    // 1) Component-aware `Subtree` vs `Exact` working-directory filtering:
    //    `/work/alpha` in `Subtree` includes `/work/alpha` AND `/work/alpha/sub` (`oc-v2-1`),
    //    while excluding `/work/alpha-other` (`oc-v2-other`)!
    //    `/work/alpha` in `Exact` excludes `/work/alpha/sub` (`oc-v2-1`) too!
    let mut sub_req = TextSearchRequest::from_home(home.path().to_path_buf());
    sub_req.working_directory = Some(CwdFilter {
        path: PathBuf::from("/work/alpha"),
        mode: CwdFilterMode::Subtree,
    });
    sub_req.observed_processes = Some(Vec::new());
    let sub_rep = search_text(&sub_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &sub_rep);
    let sub_sids: BTreeSet<&str> = sub_rep
        .hits
        .iter()
        .map(|h| h.session.session_id.as_str())
        .collect();
    assert!(sub_sids.contains("oc-v2-1"));
    assert!(!sub_sids.contains("oc-v2-other"));

    let mut exact_req = sub_req.clone();
    exact_req.working_directory = Some(CwdFilter {
        path: PathBuf::from("/work/alpha"),
        mode: CwdFilterMode::Exact,
    });
    let exact_rep = search_text(&exact_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &exact_rep);
    let exact_sids: BTreeSet<&str> = exact_rep
        .hits
        .iter()
        .map(|h| h.session.session_id.as_str())
        .collect();
    assert!(!exact_sids.contains("oc-v2-1"));
    assert!(!exact_sids.contains("oc-v2-other"));
    assert!(exact_sids.contains("claude-sid"));

    // 2) `modified_since` and `before_exclusive` windowing:
    let mut time_req = TextSearchRequest::from_home(home.path().to_path_buf());
    time_req.modified_since =
        Some(OffsetDateTime::parse("2026-12-21T18:30:00Z", &Rfc3339).unwrap());
    time_req.before_exclusive =
        Some(OffsetDateTime::parse("2026-12-21T19:30:00Z", &Rfc3339).unwrap());
    time_req.observed_processes = Some(Vec::new());
    let time_rep = search_text(&time_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &time_rep);
    let time_sids: Vec<&str> = time_rep
        .hits
        .iter()
        .map(|h| h.session.session_id.as_str())
        .collect();
    assert_eq!(time_sids, vec!["claude-sid"]);

    // 3) Explicit `TextSearchRoot::SourceRoots` delegation to `recovery_census`
    //    (using canonical symlink-free paths per `DDR-0002` `source_roots` admission):
    let canon_home = canonical_non_verbatim(home.path());
    let roots = BTreeMap::from([
        (Harness::Agy, canon_home.join(".gemini/antigravity-cli")),
        (Harness::ClaudeCode, canon_home.join(".claude/projects")),
        (Harness::Codex, canon_home.join(".codex/sessions")),
        (Harness::Grok, canon_home.join(".grok/agent-host")),
        (
            Harness::OpenCode,
            canon_home.join(".local/share/opencode/opencode.db"),
        ),
    ]);
    let mut sr_req = TextSearchRequest::from_source_roots(roots);
    sr_req.query = Some("walnut".to_owned());
    let sr_rep = search_text(&sr_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &sr_rep);
    let sr_sids: BTreeSet<&str> = sr_rep
        .hits
        .iter()
        .map(|h| h.session.session_id.as_str())
        .collect();
    assert_eq!(
        sr_sids,
        BTreeSet::from(["grok2-sid", "oc-v2-1", "codex-sid"])
    );

    // 3b) Dedicated legacy OpenCode `v1`-only store (`session` + `message` + `part`, no `session_v2`)
    //     search + `first_match_seq` -> `PageMode::Around` round-trip:
    let v1_home = FixtureHome::new().unwrap();
    let v1_oc_dir = v1_home.path().join(".local/share/opencode");
    fs::create_dir_all(&v1_oc_dir).unwrap();
    {
        let conn = Connection::open(v1_oc_dir.join("opencode.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, session_id TEXT NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             INSERT INTO session VALUES ('oc-v1-only', '/work/v1', 'Legacy V1 Store', '0.9.0', 'gpt', 1797860000000, 1797863600000, '');
             INSERT INTO message VALUES ('m1-0', 'oc-v1-only', 1797860001000, 1797860001000, '{\"role\":\"user\"}');
             INSERT INTO part VALUES ('p1-0', 'm1-0', 'oc-v1-only', 1797860001000, 1797860001000, '{\"type\":\"text\",\"text\":\"First v1 turn\"}');
             INSERT INTO message VALUES ('m1-1', 'oc-v1-only', 1797860002000, 1797860002000, '{\"role\":\"assistant\"}');
             INSERT INTO part VALUES ('p1-1', 'm1-1', 'oc-v1-only', 1797860002000, 1797860002000, '{\"type\":\"text\",\"text\":\"Second v1 turn with V1_GENERATION_NEEDLE\"}');",
        )
        .unwrap();
    }
    let mut v1_req = TextSearchRequest::from_home(v1_home.path().to_path_buf());
    v1_req.harnesses = BTreeSet::from([Harness::OpenCode]);
    v1_req.query = Some("v1_generation_needle".to_owned());
    v1_req.include_snippets = true;
    v1_req.observed_processes = Some(Vec::new());
    let v1_rep = search_text(&v1_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &v1_rep);
    assert_eq!(v1_rep.hits.len(), 1);
    let v1_seq = v1_rep.hits[0].first_match_seq.unwrap();
    let mut v1_around = TranscriptPageRequest::from_home(
        v1_home.path().to_path_buf(),
        Harness::OpenCode,
        "oc-v1-only",
    );
    v1_around.mode = PageMode::Around { target_seq: v1_seq };
    let v1_page = read_transcript_page(&v1_around).unwrap();
    assert_valid_page(&page_validator, &v1_page);
    assert_eq!(v1_page.target_seq_matched, Some(true));

    // 4) Multi-page (> 600 turns) session search AND strict `max_bytes_per_session` cap across pages:
    let multi_home = FixtureHome::new().unwrap();
    let multi_proj = multi_home.path().join(".claude/projects/-work-multi");
    fs::create_dir_all(&multi_proj).unwrap();
    let mut lines = String::new();
    for idx in 0..620_usize {
        let msg = if idx == 610 {
            format!("turn-{idx:04} LATE_PAGE2_NEEDLE {}", "x".repeat(60))
        } else {
            format!("turn-{idx:04} {}", "x".repeat(60))
        };
        lines.push_str(
            &json!({
                "type": "user",
                "cwd": "/work/multi",
                "timestamp": "2026-12-21T21:00:00Z",
                "message": {"content": msg}
            })
            .to_string(),
        );
        lines.push('\n');
    }
    fs::write(multi_proj.join("multi-620.jsonl"), &lines).unwrap();

    // Ample per-session byte budget (`1 MiB`) reaches turn 610 on continuation page 2!
    let mut ample_multi = TextSearchRequest::from_home(multi_home.path().to_path_buf());
    ample_multi.harnesses = BTreeSet::from([Harness::ClaudeCode]);
    ample_multi.query = Some("late_page2_needle".to_owned());
    ample_multi.observed_processes = Some(Vec::new());
    let ample_rep = search_text(&ample_multi, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &ample_rep);
    assert_eq!(ample_rep.hits.len(), 1);
    assert!(!ample_rep.hits[0].scan_truncated);
    assert_eq!(ample_rep.coverage[0].store_status, SearchStoreStatus::Ok);
    assert_eq!(ample_rep.coverage[0].bytes_capped_sessions, 0);

    // Tight per-session byte budget (`32 KiB` < ~95 KiB file, where page 1 of 500 items takes ~75 KiB)
    // stops BEFORE turn 610 and reports `bytes_capped_sessions == 1`!
    let mut tight_multi = ample_multi;
    tight_multi.limits.max_bytes_per_session = 32_768;
    let tight_rep = search_text(&tight_multi, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &tight_rep);
    assert!(tight_rep.hits.is_empty());
    assert_eq!(tight_rep.coverage[0].inspected_sessions, 1);
    assert_eq!(tight_rep.coverage[0].bytes_capped_sessions, 1);

    // 5) Pre-cancelled `Cancellation` performs zero store reads and reports `cancelled = true`:
    let cancel = Cancellation::default();
    cancel.cancel();
    let cancel_req = TextSearchRequest::from_home(home.path().to_path_buf());
    let cancel_rep = search_text(&cancel_req, &cancel).unwrap();
    assert_valid_report(&report_validator, &cancel_rep);
    assert!(cancel_rep.cancelled);
    assert!(cancel_rep.sessions_truncated);
    assert!(cancel_rep.hits.is_empty());
    assert!(cancel_rep.coverage.iter().all(|c| c.discovery_truncated));

    // 6) Coverage `source_missing`, `source_refused` (symlink), and `transcript_unavailable`:
    let cov_home = FixtureHome::new().unwrap();
    // Agy store with 1 session lacking `transcript.jsonl` -> `store_status == TranscriptUnavailable`!
    let cov_agy = cov_home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&cov_agy).unwrap();
    {
        let conn = Connection::open(cov_agy.join("conversation_summaries.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 title TEXT,
                 workspace_uris TEXT,
                 last_modified_time TEXT,
                 nesting_depth INTEGER,
                 parent_conversation_id TEXT,
                 raw_summary BLOB
             );
             INSERT INTO conversation_summaries VALUES ('00000000-0000-4000-8000-000000000777', 'NoTranscript', '[]', '2026-12-21T12:00:00Z', 0, '', X'');",
        )
        .unwrap();
    }
    #[cfg(unix)]
    {
        let target = cov_home.path().join("outside-claude");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(cov_home.path().join(".claude")).unwrap();
        std::os::unix::fs::symlink(&target, cov_home.path().join(".claude/projects")).unwrap();
    }
    let mut cov_req = TextSearchRequest::from_home(cov_home.path().to_path_buf());
    cov_req.observed_processes = Some(Vec::new());
    let cov_rep = search_text(&cov_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &cov_rep);
    let by_h: BTreeMap<Harness, &HarnessSearchCoverage> =
        cov_rep.coverage.iter().map(|c| (c.harness, c)).collect();
    assert_eq!(
        by_h[&Harness::Agy].store_status,
        SearchStoreStatus::TranscriptUnavailable
    );
    assert_eq!(by_h[&Harness::Agy].eligible_sessions, 1);
    assert_eq!(by_h[&Harness::Agy].inspected_sessions, 0);
    assert_eq!(by_h[&Harness::Agy].unavailable_sessions, 1);
    assert_eq!(
        by_h[&Harness::Codex].store_status,
        SearchStoreStatus::SourceMissing
    );
    #[cfg(unix)]
    assert_eq!(
        by_h[&Harness::ClaudeCode].store_status,
        SearchStoreStatus::SourceRefused
    );

    // 7) Grok 2.x post-admission unindexed `cursorDiskKV` VDBE `progress_handler` budget interrupt
    //    degrades cleanly to a schema-valid bounded truncated page (`page_truncated && has_more`):
    let vdbe_home = FixtureHome::new().unwrap();
    let vdbe_sdir = vdbe_home
        .path()
        .join(".grok/agent-host/sessions/grok-vdbe-cap");
    fs::create_dir_all(&vdbe_sdir).unwrap();
    {
        let mut conn = Connection::open(vdbe_sdir.join("session.sqlite")).unwrap();
        let h_target = "ee".repeat(32);
        let root_hex = "ff".repeat(32);
        // Deliberately omit `PRIMARY KEY` on `cursorDiskKV` so looking up `h_target` at row 15,000
        // under a 1024-byte scan budget triggers the VDBE `progress_handler` interrupt!
        conn.execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
             CREATE TABLE cursorDiskKV (key TEXT, value BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
            params![json!({
                "sessionId": "grok-vdbe-cap",
                "manifestVersion": 1,
                "latestRootBlobIdHex": root_hex
            })
            .to_string()],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{root_hex}"),
                build_grok_root_proto(std::slice::from_ref(&h_target))
            ],
        )
        .unwrap();
        for idx in 0..15_000_u32 {
            tx.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, '{\"role\":\"user\",\"content\":\"filler\"}')",
                params![format!("agentKv:blob:filler-{idx:06}")],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, '{\"role\":\"user\",\"content\":\"target-at-end\"}')",
            params![format!("agentKv:blob:{h_target}")],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let mut grok_vdbe_req = TranscriptPageRequest::from_home(
        vdbe_home.path().to_path_buf(),
        Harness::Grok,
        "grok-vdbe-cap",
    );
    grok_vdbe_req.limits.max_source_scan_bytes = 1024;
    let grok_vdbe_page = read_transcript_page(&grok_vdbe_req).unwrap();
    assert_valid_page(&page_validator, &grok_vdbe_page);
    assert_eq!(
        grok_vdbe_page.transcript_status,
        TranscriptStatus::Available
    );
    assert!(grok_vdbe_page.page_truncated && grok_vdbe_page.has_more);

    // 8) Zero disk writes and unchanged `st_nlink` across `search_text`:
    let snapshot_tree = |root: &Path| -> BTreeMap<PathBuf, (bool, bool, u64)> {
        let mut map = BTreeMap::new();
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            let entry = entry.unwrap();
            let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            #[cfg(unix)]
            let nlink = {
                use std::os::unix::fs::MetadataExt;
                if meta.is_file() {
                    meta.nlink()
                } else {
                    0
                }
            };
            #[cfg(not(unix))]
            let nlink = u64::from(meta.is_file());
            map.insert(rel, (meta.is_dir(), meta.is_file(), nlink));
        }
        map
    };
    let before = snapshot_tree(home.path());
    let mut zreq = TextSearchRequest::from_home(home.path().to_path_buf());
    zreq.query = Some("walnut".to_owned());
    zreq.include_snippets = true;
    zreq.include_tool_payloads = true;
    zreq.observed_processes = Some(Vec::new());
    let zrep = search_text(&zreq, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &zrep);
    assert_eq!(snapshot_tree(home.path()), before);
}

#[test]
fn invalid_search_requests_fail_closed_before_store_access() {
    let bogus_home = PathBuf::from("/nonexistent/crowprims-validation-check");

    // > 8 terms in AllTerms:
    let mut too_many = TextSearchRequest::from_home(bogus_home.clone());
    too_many.query = Some("t1 t2 t3 t4 t5 t6 t7 t8 t9".to_owned());
    assert!(search_text(&too_many, &Cancellation::default()).is_err());

    // > 256 UTF-8 bytes in a single term:
    let mut huge_term = TextSearchRequest::from_home(bogus_home.clone());
    huge_term.query = Some("a".repeat(257));
    assert!(search_text(&huge_term, &Cancellation::default()).is_err());

    // > 256 UTF-8 bytes in Phrase mode:
    let mut huge_phrase = TextSearchRequest::from_home(bogus_home.clone());
    huge_phrase.match_mode = MatchMode::Phrase;
    huge_phrase.query = Some("p".repeat(257));
    assert!(search_text(&huge_phrase, &Cancellation::default()).is_err());

    // modified_since >= before_exclusive:
    let mut bad_time = TextSearchRequest::from_home(bogus_home.clone());
    let ts = OffsetDateTime::parse("2026-12-21T12:00:00Z", &Rfc3339).unwrap();
    bad_time.modified_since = Some(ts);
    bad_time.before_exclusive = Some(ts);
    assert!(search_text(&bad_time, &Cancellation::default()).is_err());

    // Invalid limit bounds:
    let mut bad_lim = TextSearchRequest::from_home(bogus_home);
    bad_lim.limits.max_results = 0;
    assert!(search_text(&bad_lim, &Cancellation::default()).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn source_byte_accounting_multipage_unavailable_effective_recency_and_final_read_stop() {
    let report_validator = build_search_report_validator();

    // 1) Exact source-byte accounting across:
    //    (a) JSONL reaching EOF with zero emitted items,
    //    (b) JSONL with trailing non-emitting records after an emitted turn,
    //    (c) SQLite (`opencode-sqlite-v2`) with non-emitting `system` rows, and
    //    (d) Browse-mode zero-item byte-capped truncation (`bytes_capped_sessions` + full budget debit).
    {
        // (1a + 1b) Two Claude JSONL sessions under a 6,000-byte `max_total_scan_bytes` budget:
        // Newer `claude-non-emitting` has ~5,400 bytes of non-emitting `progress` records (0 items
        // or 1 early item + 5,200 bytes of trailing `progress` records); older `claude-second` has
        // `"target_needle"` in ~300 bytes. Charging actual source bytes read (~5,400 B) leaves
        // < 1,024 B for `claude-second`, so `claude-second` MUST be skipped (`skipped_budget_sessions == 1`)!
        for emit_one_early_item in [false, true] {
            let bh = FixtureHome::new().unwrap();
            let slug = bh.path().join(".claude/projects/-work-bytes");
            fs::create_dir_all(&slug).unwrap();

            let mut s1_lines = String::new();
            if emit_one_early_item {
                s1_lines.push_str(
                    &json!({
                        "type": "user",
                        "cwd": "/work/bytes",
                        "message": {"role": "user", "content": "initial header"}
                    })
                    .to_string(),
                );
                s1_lines.push('\n');
            }
            let filler = "x".repeat(480);
            for _ in 0..10 {
                s1_lines.push_str(
                    &json!({
                        "type": "progress",
                        "cwd": "/work/bytes",
                        "data": filler
                    })
                    .to_string(),
                );
                s1_lines.push('\n');
            }
            assert!(s1_lines.len() >= 5_100 && s1_lines.len() <= 5_900);
            let p1 = slug.join("claude-s1.jsonl");
            fs::write(&p1, s1_lines).unwrap();
            set_rfc3339_mtime(&p1, "2026-12-22T02:00:00Z");

            let p2 = slug.join("claude-s2.jsonl");
            fs::write(
                &p2,
                format!(
                    "{}\n",
                    json!({
                        "type": "user",
                        "cwd": "/work/bytes",
                        "message": {"role": "user", "content": "target_needle"}
                    })
                ),
            )
            .unwrap();
            set_rfc3339_mtime(&p2, "2026-12-22T01:00:00Z");

            let mut req = TextSearchRequest::from_home(bh.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::ClaudeCode]);
            req.query = Some("target_needle".to_owned());
            req.observed_processes = Some(Vec::new());
            req.limits.max_bytes_per_session = 6_000;
            req.limits.max_total_scan_bytes = 6_000;

            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert!(
                rep.hits.is_empty(),
                "emit_one_early_item={emit_one_early_item}: second session should be skipped by exact total scan budget"
            );
            assert!(rep.sessions_truncated);
            assert_eq!(rep.coverage[0].eligible_sessions, 2);
            assert_eq!(rep.coverage[0].inspected_sessions, 1);
            assert_eq!(rep.coverage[0].skipped_budget_sessions, 1);
        }

        // (1c) OpenCode SQLite session with 5,300 bytes of non-emitting `system` message rows
        // leaves < 1,024 B of a 6,000-byte `max_total_scan_bytes` budget for the second session:
        {
            let sh = FixtureHome::new().unwrap();
            let oc_dir = sh.path().join(".local/share/opencode");
            fs::create_dir_all(&oc_dir).unwrap();
            let conn = Connection::open(oc_dir.join("opencode.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
                 CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_v2 VALUES ('oc-sys-heavy', '/work/sql', 'Heavy System Rows', '1.2.0', 'm', 1797910000000, 1797920000000, '')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_v2 VALUES ('oc-second', '/work/sql', 'Second Session', '1.2.0', 'm', 1797910000000, 1797915000000, '')",
                [],
            )
            .unwrap();
            let sys_payload = json!({"text": "s".repeat(5_200)}).to_string();
            conn.execute(
                "INSERT INTO session_message VALUES ('m-sys', 'oc-sys-heavy', 'system', 0, 1797920000000, 1797920000000, ?1)",
                params![sys_payload],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_message VALUES ('m-hit', 'oc-second', 'user', 0, 1797915000000, 1797915000000, '{\"text\":\"sqlite_needle\"}')",
                [],
            )
            .unwrap();
            drop(conn);

            let mut req = TextSearchRequest::from_home(sh.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::OpenCode]);
            req.query = Some("sqlite_needle".to_owned());
            req.observed_processes = Some(Vec::new());
            req.limits.max_bytes_per_session = 6_000;
            req.limits.max_total_scan_bytes = 6_000;

            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert!(rep.hits.is_empty());
            assert_eq!(rep.coverage[0].eligible_sessions, 2);
            assert_eq!(rep.coverage[0].inspected_sessions, 1);
            assert_eq!(rep.coverage[0].skipped_budget_sessions, 1);
        }

        // (1d) Browse mode on a zero-item byte-capped session (`max_bytes_per_session = 1024`,
        // `max_total_scan_bytes = 1500`) increments `bytes_capped_sessions`, keeps browse
        // `hit.scan_truncated == false` per schema, and exhausts total budget so session 2 is skipped:
        {
            let br_home = FixtureHome::new().unwrap();
            let grok_leg1 = br_home
                .path()
                .join(".grok/sessions/%2Fwork%2Fbrowse/leg-capped");
            let grok_leg2 = br_home
                .path()
                .join(".grok/sessions/%2Fwork%2Fbrowse/leg-second");
            fs::create_dir_all(&grok_leg1).unwrap();
            fs::create_dir_all(&grok_leg2).unwrap();
            let s1_sum = grok_leg1.join("summary.json");
            fs::write(&s1_sum, "{}").unwrap();
            set_rfc3339_mtime(&s1_sum, "2026-12-22T03:00:00Z");
            let p1 = grok_leg1.join("chat_history.jsonl");
            // Single non-emitting system line > 1,024 bytes so 1,024-byte browse probe caps at 0 items:
            fs::write(
                &p1,
                format!(
                    "{}\n",
                    json!({"type": "system", "content": "z".repeat(2_048)})
                ),
            )
            .unwrap();
            set_rfc3339_mtime(&p1, "2026-12-22T03:00:00Z");

            let s2_sum = grok_leg2.join("summary.json");
            fs::write(&s2_sum, "{}").unwrap();
            set_rfc3339_mtime(&s2_sum, "2026-12-22T02:00:00Z");
            let p2 = grok_leg2.join("chat_history.jsonl");
            fs::write(
                &p2,
                format!("{}\n", json!({"type": "user", "content": "hello"})),
            )
            .unwrap();
            set_rfc3339_mtime(&p2, "2026-12-22T02:00:00Z");

            let mut req = TextSearchRequest::from_home(br_home.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::Grok]);
            req.observed_processes = Some(Vec::new());
            req.limits.max_bytes_per_session = 1_024;
            req.limits.max_total_scan_bytes = 1_500;

            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert_eq!(rep.mode, TextSearchMode::Browse);
            assert_eq!(rep.hits.len(), 1);
            assert_eq!(rep.hits[0].session.session_id, "leg-capped");
            assert!(!rep.hits[0].scan_truncated);
            assert_eq!(rep.coverage[0].eligible_sessions, 2);
            assert_eq!(rep.coverage[0].inspected_sessions, 1);
            assert_eq!(rep.coverage[0].bytes_capped_sessions, 1);
            assert_eq!(rep.coverage[0].skipped_budget_sessions, 1);
            assert_eq!(rep.coverage[0].unavailable_sessions, 0);
        }
    }

    // 2) Multi-page `Available` -> `TranscriptUnavailable` transition (Grok 2.x with 505 turns
    //    where turn 502 is missing from `cursorDiskKV`) counts the candidate in exactly ONE
    //    coverage bucket (`inspected_sessions == 1, unavailable_sessions == 0`) and marks the
    //    partial hit `scan_truncated == true`:
    {
        let mp_home = FixtureHome::new().unwrap();
        let grok_ah = mp_home.path().join(".grok/agent-host");
        let sdir = grok_ah.join("sessions/grok-mp-unavail");
        fs::create_dir_all(&sdir).unwrap();
        let dconn = Connection::open(grok_ah.join("data.sqlite")).unwrap();
        dconn
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
                 INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:grok-mp-unavail', '{\"workspacePaths\":[\"/work/mp\"]}');",
            )
            .unwrap();
        drop(dconn);

        let mut sconn = Connection::open(sdir.join("session.sqlite")).unwrap();
        sconn
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
        let mut hashes = Vec::with_capacity(505);
        let tx = sconn.transaction().unwrap();
        for i in 0..505_u32 {
            let h = format!("{i:064x}");
            if i != 502 {
                let text = if i == 10 {
                    "early_page_keyword"
                } else {
                    "filler turn"
                };
                tx.execute(
                    "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                    params![
                        format!("agentKv:blob:{h}"),
                        json!({"role": "user", "content": text})
                            .to_string()
                            .into_bytes()
                    ],
                )
                .unwrap();
            }
            hashes.push(h);
        }
        let root_hex = "ab".repeat(32);
        tx.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            params![
                format!("agentKv:blob:{root_hex}"),
                build_grok_root_proto(&hashes)
            ],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
            params![json!({
                "sessionId": "grok-mp-unavail",
                "manifestVersion": 1,
                "latestRootBlobIdHex": root_hex,
                "createdAtMs": 1_797_900_000_000_i64
            })
            .to_string()],
        )
        .unwrap();
        tx.commit().unwrap();
        drop(sconn);

        let mut req = TextSearchRequest::from_home(mp_home.path().to_path_buf());
        req.harnesses = BTreeSet::from([Harness::Grok]);
        req.query = Some("early_page_keyword".to_owned());
        req.observed_processes = Some(Vec::new());

        let rep = search_text(&req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &rep);
        assert_eq!(rep.coverage[0].eligible_sessions, 1);
        assert_eq!(rep.coverage[0].inspected_sessions, 1);
        assert_eq!(rep.coverage[0].unavailable_sessions, 0);
        assert_eq!(rep.coverage[0].skipped_budget_sessions, 0);
        assert_eq!(rep.hits.len(), 1);
        assert_eq!(rep.hits[0].transcript_status, TranscriptStatus::Available);
        assert_eq!(rep.hits[0].matched_turn_count, 1);
        assert!(rep.hits[0].scan_truncated);
    }

    // 3) Effective recency ordering (`updated_at` falling back to `created_at` parsed as RFC 3339
    //    instants, unknown timestamps last):
    //    - Grok 2.x session `grok-created-newest` has ONLY `created_at = 2026-12-22T05:00:00Z`
    //      (`updated_at = None`, no `listingProjection`).
    //    - Agy session `00000000-0000-4000-8000-000000000201` has `updated_at = 2026-12-22T06:30:00+02:00`
    //      (which equals `2026-12-22T04:30:00Z` — older than `05:00:00Z`, even though `"06:30"` > `"05:00"`!).
    //    - OpenCode session `oc-older` has `updated_at = 2026-12-22T04:00:00Z`.
    //    - Grok `data.sqlite`-only session `grok-unknown-ts` has neither `updated_at` nor `created_at`.
    {
        let ord_home = FixtureHome::new().unwrap();
        // Agy with +02:00 offset timestamp (`04:30:00Z`):
        let agy_dir = ord_home.path().join(".gemini/antigravity-cli");
        let agy_logs =
            agy_dir.join("brain/00000000-0000-4000-8000-000000000201/.system_generated/logs");
        fs::create_dir_all(&agy_logs).unwrap();
        let aconn = Connection::open(agy_dir.join("conversation_summaries.db")).unwrap();
        aconn
            .execute_batch(
                "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT, last_modified_time TEXT, nesting_depth INTEGER, parent_conversation_id TEXT, raw_summary BLOB);
                 INSERT INTO conversation_summaries VALUES ('00000000-0000-4000-8000-000000000201', 'Offset Session', '[\"file:///work/ord\"]', '2026-12-22T06:30:00+02:00', 0, '', X'');",
            )
            .unwrap();
        drop(aconn);
        fs::write(
            agy_logs.join("transcript.jsonl"),
            "{\"type\":\"USER_INPUT\",\"content\":\"recency_token\"}\n",
        )
        .unwrap();

        // Grok 2.x with `createdAtMs` ONLY (`2026-12-22T05:00:00Z` = `1797915600000`) + `grok-unknown-ts`:
        let grok_ah = ord_home.path().join(".grok/agent-host");
        let gsdir = grok_ah.join("sessions/grok-created-newest");
        fs::create_dir_all(&gsdir).unwrap();
        let gdconn = Connection::open(grok_ah.join("data.sqlite")).unwrap();
        gdconn
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
                 INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:grok-created-newest', '{\"workspacePaths\":[\"/work/ord\"]}');
                 INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:grok-unknown-ts', '{\"workspacePaths\":[\"/work/ord\"]}');",
            )
            .unwrap();
        drop(gdconn);
        let gsconn = Connection::open(gsdir.join("session.sqlite")).unwrap();
        let h0 = "11".repeat(32);
        let rhex = "22".repeat(32);
        gsconn
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);",
            )
            .unwrap();
        gsconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![
                    format!("agentKv:blob:{h0}"),
                    json!({"role": "user", "content": "recency_token"})
                        .to_string()
                        .into_bytes()
                ],
            )
            .unwrap();
        gsconn
            .execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                params![format!("agentKv:blob:{rhex}"), build_grok_root_proto(&[h0])],
            )
            .unwrap();
        gsconn
            .execute(
                "INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', ?1)",
                params![json!({
                    "sessionId": "grok-created-newest",
                    "manifestVersion": 1,
                    "latestRootBlobIdHex": rhex,
                    "createdAtMs": 1_797_915_600_000_i64
                })
                .to_string()],
            )
            .unwrap();
        drop(gsconn);

        // OpenCode (`2026-12-22T04:00:00Z` = `1797912000000`):
        let oc_dir = ord_home.path().join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let oconn = Connection::open(oc_dir.join("opencode.db")).unwrap();
        oconn
            .execute_batch(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
                 CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
                 INSERT INTO session_v2 VALUES ('oc-older', '/work/ord', 'Older Session', '1.2.0', 'm', 1797912000000, 1797912000000, '');
                 INSERT INTO session_message VALUES ('m0', 'oc-older', 'user', 0, 1797912000000, 1797912000000, '{\"text\":\"recency_token\"}');",
            )
            .unwrap();
        drop(oconn);

        let mut browse_req = TextSearchRequest::from_home(ord_home.path().to_path_buf());
        browse_req.harnesses = BTreeSet::from([Harness::Agy, Harness::Grok, Harness::OpenCode]);
        browse_req.observed_processes = Some(Vec::new());
        let browse_rep = search_text(&browse_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &browse_rep);
        let ordered_ids: Vec<&str> = browse_rep
            .hits
            .iter()
            .map(|h| h.session.session_id.as_str())
            .collect();
        assert_eq!(
            ordered_ids,
            vec![
                "grok-created-newest",
                "00000000-0000-4000-8000-000000000201",
                "oc-older",
                "grok-unknown-ts",
            ]
        );

        // Under `max_sessions_inspected = 1`, `grok-created-newest` MUST receive priority!
        let mut prio_req = browse_req;
        prio_req.query = Some("recency_token".to_owned());
        prio_req.limits.max_sessions_inspected = 1;
        let prio_rep = search_text(&prio_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &prio_rep);
        assert_eq!(prio_rep.hits.len(), 1);
        assert_eq!(prio_rep.hits[0].session.session_id, "grok-created-newest");
    }

    // 4) Cancellation and deadline expiry triggered DURING a single-session final page read
    //    are reported reliably (`report.cancelled` and `report.elapsed_limit_reached`):
    {
        struct HookResetGuard;
        impl Drop for HookResetGuard {
            fn drop(&mut self) {
                crowprims_transcripts::set_test_post_admit_hook(None);
            }
        }
        let _hook_serial = HOOK_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let stop_home = FixtureHome::new().unwrap();
        let slug = stop_home.path().join(".claude/projects/-work-stop");
        fs::create_dir_all(&slug).unwrap();
        fs::write(
            slug.join("single-sid.jsonl"),
            format!(
                "{}\n",
                json!({
                    "type": "user",
                    "cwd": "/work/stop",
                    "message": {"role": "user", "content": "final_read_token"}
                })
            ),
        )
        .unwrap();

        let hook_prefix = stop_home.path().to_path_buf();

        // (4a) Cooperative cancellation tripped inside `read_transcript_page` on the only candidate:
        {
            let _guard = HookResetGuard;
            let cancel = std::sync::Arc::new(Cancellation::default());
            let cancel_in_hook = std::sync::Arc::clone(&cancel);
            let pref = hook_prefix.clone();
            crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |p| {
                if p.starts_with(&pref) {
                    cancel_in_hook.cancel();
                }
            })));

            let mut req = TextSearchRequest::from_home(stop_home.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::ClaudeCode]);
            req.query = Some("final_read_token".to_owned());
            req.observed_processes = Some(Vec::new());

            let rep = search_text(&req, &cancel).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert!(
                rep.cancelled,
                "cancellation during final single-session read must set report.cancelled=true"
            );
        }

        // (4b) Deadline (`max_elapsed_ms = 5`) expiring during the only candidate's page read:
        {
            let _guard = HookResetGuard;
            let pref = hook_prefix;
            crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |p| {
                if p.starts_with(&pref) {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            })));

            let mut req = TextSearchRequest::from_home(stop_home.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::ClaudeCode]);
            req.query = Some("final_read_token".to_owned());
            req.observed_processes = Some(Vec::new());
            req.limits.max_elapsed_ms = 5;

            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert!(
                rep.elapsed_limit_reached,
                "deadline expiry during final single-session read must set report.elapsed_limit_reached=true"
            );
        }
    }

    // 5) SQLite raw metadata byte accounting (64 KiB and 5.5 KiB OpenCode titles with zero
    //    messages, plus mid-read SQLite corruption after consumed rows) and zero-hit clipped
    //    content coverage (`> 256 KiB` item text and `> 4,096` sub-items per record):
    {
        // (5a) OpenCode session with 64 KiB raw ASCII title (and 5.5 KiB raw ASCII title) and
        //      zero messages charges raw pre-scrub bytes and exhausts a 6,000-byte total budget:
        for title_len in [65_536_usize, 5_500] {
            let mh = FixtureHome::new().unwrap();
            let oc_dir = mh.path().join(".local/share/opencode");
            fs::create_dir_all(&oc_dir).unwrap();
            let conn = Connection::open(oc_dir.join("opencode.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
                 CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);",
            )
            .unwrap();
            let huge_title = format!("Header {}", "t".repeat(title_len));
            conn.execute(
                "INSERT INTO session_v2 VALUES ('oc-huge-title', '/work/meta', ?1, '1.2.0', 'm', 1797910000000, 1797925000000, '')",
                params![huge_title],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_v2 VALUES ('oc-after-title', '/work/meta', 'After Title', '1.2.0', 'm', 1797910000000, 1797920000000, '')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_message VALUES ('m-after', 'oc-after-title', 'user', 0, 1797920000000, 1797920000000, '{\"text\":\"after_meta_needle\"}')",
                [],
            )
            .unwrap();
            drop(conn);

            let mut req = TextSearchRequest::from_home(mh.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::OpenCode]);
            req.query = Some("after_meta_needle".to_owned());
            req.observed_processes = Some(Vec::new());
            req.limits.max_bytes_per_session = 6_000;
            req.limits.max_total_scan_bytes = 6_000;

            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert!(
                rep.hits.is_empty(),
                "title_len={title_len}: raw metadata cost must exhaust 6,000-byte total budget"
            );
            assert_eq!(rep.coverage[0].eligible_sessions, 2);
            assert_eq!(rep.coverage[0].inspected_sessions, 1);
            assert_eq!(rep.coverage[0].skipped_budget_sessions, 1);
            if title_len > 6_000 {
                assert_eq!(rep.coverage[0].bytes_capped_sessions, 1);
            }
        }

        // (5b) Mid-read SQLite error AFTER OpenCode consumes 5,300 bytes on message 0 preserves
        //      accumulated row costs so the remaining < 1,024 B total budget skips the next session:
        {
            let eh = FixtureHome::new().unwrap();
            let oc_dir = eh.path().join(".local/share/opencode");
            let cl_dir = eh.path().join(".claude/projects/-work-err");
            fs::create_dir_all(&oc_dir).unwrap();
            fs::create_dir_all(&cl_dir).unwrap();

            let db_path = oc_dir.join("opencode.db");
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 4096;
                 CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
                 CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_v2 VALUES ('oc-err-after-row', '/work/err', 'Row Then Err', '1.2.0', 'm', 1797910000000, 1797930000000, '')",
                [],
            )
            .unwrap();
            let msg0 = json!({"text": "a".repeat(5_300)}).to_string();
            let marker = "CORRUPT_TARGET_OVERFLOW_PAGE_MARKER_".repeat(140);
            let msg1 = json!({"text": marker}).to_string();
            conn.execute(
                "INSERT INTO session_message VALUES ('m0', 'oc-err-after-row', 'user', 0, 1797930000000, 1797930000000, ?1)",
                params![msg0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO session_message VALUES ('m1', 'oc-err-after-row', 'user', 1, 1797930001000, 1797930001000, ?1)",
                params![msg1],
            )
            .unwrap();
            drop(conn);

            // Corrupt the B-tree page header of the leaf/overflow page holding `m1`? Even better:
            // overwrite the next-overflow-page pointer or B-tree page containing `CORRUPT_TARGET_OVERFLOW_PAGE_MARKER_`
            // so `SELECT CAST(data AS BLOB) FROM session_message WHERE rowid = 2` fails AFTER `rowid = 1` (5,300 B) was read!
            // Actually, an overflow page in SQLite stores 4-byte `next_page` at byte 0 of the 4096-byte page;
            // setting `next_page = 0x7FFF_FFFF` on the overflow page of `m1` makes SQLite return `SQLITE_CORRUPT`
            // strictly when `fetch_rowid_blob` reads `m1`!
            let mut raw_db = fs::read(&db_path).unwrap();
            let needle = b"CORRUPT_TARGET_OVERFLOW_PAGE_MARKER_";
            let mut corrupted = false;
            for page_idx in 1..(raw_db.len() / 4096) {
                let page_off = page_idx * 4096;
                let page_slice = &raw_db[page_off..page_off + 4096];
                // Overflow pages start with a 4-byte big-endian next-page number (`0` on final overflow page)
                // followed immediately by payload bytes (not a B-tree page type `0x02`/`0x05`/`0x0a`/`0x0d`).
                if !matches!(page_slice[0], 0x02 | 0x05 | 0x0a | 0x0d)
                    && page_slice.windows(needle.len()).any(|w| w == needle)
                {
                    raw_db[page_off..page_off + 4].copy_from_slice(&0x7FFF_FFFF_u32.to_be_bytes());
                    corrupted = true;
                    break;
                }
            }
            assert!(corrupted, "expected overflow page for m1");
            fs::write(&db_path, raw_db).unwrap();

            let cl_file = cl_dir.join("claude-after-err.jsonl");
            fs::write(
                &cl_file,
                format!(
                    "{}\n",
                    json!({
                        "type": "user",
                        "cwd": "/work/err",
                        "message": {"role": "user", "content": "second_session_needle"}
                    })
                ),
            )
            .unwrap();
            set_rfc3339_mtime(&cl_file, "2026-12-22T01:00:00Z");

            let mut req = TextSearchRequest::from_home(eh.path().to_path_buf());
            req.harnesses = BTreeSet::from([Harness::ClaudeCode, Harness::OpenCode]);
            req.query = Some("second_session_needle".to_owned());
            req.observed_processes = Some(Vec::new());
            req.limits.max_bytes_per_session = 8_000;
            req.limits.max_total_scan_bytes = 6_000;

            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert!(
                rep.hits.is_empty(),
                "5,300 bytes consumed before m1 SQLite error must prevent scanning claude-after-err under 6,000-byte total cap"
            );
            let cl_cov = rep
                .coverage
                .iter()
                .find(|c| c.harness == Harness::ClaudeCode)
                .unwrap();
            assert_eq!(cl_cov.eligible_sessions, 1);
            assert_eq!(cl_cov.skipped_budget_sessions, 1);
        }

        // (5c) Zero-hit sessions whose content was clipped by `HARD_MAX_ITEM_TEXT_BYTES` (256 KiB)
        //      or `MAX_SUB_ITEMS_PER_RECORD` (4,096 sub-items) report `bytes_capped_sessions == 1`
        //      when the query occurs only in the discarded suffix:
        {
            // Case A: >256 KiB user turn with `"suffix_only_needle"` at byte ~280,000:
            let th1 = FixtureHome::new().unwrap();
            let slug1 = th1.path().join(".claude/projects/-work-clip1");
            fs::create_dir_all(&slug1).unwrap();
            let long_text = format!("{} suffix_only_needle", "p".repeat(280_000));
            fs::write(
                slug1.join("clip-text.jsonl"),
                format!(
                    "{}\n",
                    json!({
                        "type": "user",
                        "cwd": "/work/clip1",
                        "message": {"role": "user", "content": long_text}
                    })
                ),
            )
            .unwrap();

            let mut req1 = TextSearchRequest::from_home(th1.path().to_path_buf());
            req1.harnesses = BTreeSet::from([Harness::ClaudeCode]);
            req1.query = Some("suffix_only_needle".to_owned());
            req1.observed_processes = Some(Vec::new());
            let rep1 = search_text(&req1, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep1);
            assert!(rep1.hits.is_empty());
            assert_eq!(rep1.coverage[0].inspected_sessions, 1);
            assert_eq!(rep1.coverage[0].bytes_capped_sessions, 1);

            // Case B: >4,096 sub-items on one JSONL record with `"subitem_4099_needle"` at index 4,098:
            let th2 = FixtureHome::new().unwrap();
            let slug2 = th2.path().join(".claude/projects/-work-clip2");
            fs::create_dir_all(&slug2).unwrap();
            let mut blocks = Vec::with_capacity(4_100);
            for idx in 0..4_100_usize {
                let txt = if idx == 4_098 {
                    "subitem_4099_needle"
                } else {
                    "x"
                };
                blocks.push(json!({"type": "text", "text": txt}));
            }
            fs::write(
                slug2.join("clip-subitems.jsonl"),
                format!(
                    "{}\n",
                    json!({
                        "type": "assistant",
                        "cwd": "/work/clip2",
                        "message": {"role": "assistant", "content": blocks}
                    })
                ),
            )
            .unwrap();

            let mut req2 = TextSearchRequest::from_home(th2.path().to_path_buf());
            req2.harnesses = BTreeSet::from([Harness::ClaudeCode]);
            req2.query = Some("subitem_4099_needle".to_owned());
            req2.observed_processes = Some(Vec::new());
            let rep2 = search_text(&req2, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep2);
            assert!(rep2.hits.is_empty());
            assert_eq!(rep2.coverage[0].inspected_sessions, 1);
            assert_eq!(rep2.coverage[0].bytes_capped_sessions, 1);
        }

        // (5d) Agy summary field cap & Unicode whitespace parent_conversation_id parity:
        //      - A 516-byte multibyte CJK title (`170 * 3 + 6`) on an empty Agy transcript
        //        exceeds the 432-byte `title_cap` under `max_bytes_per_session = 1024`,
        //        counting the session in `bytes_capped_sessions` instead of reporting an
        //        uncapped 0-hit result.
        //      - A tab/CRLF/NBSP/EM SPACE-only `parent_conversation_id` remains accepted
        //        as a top-level Agy session by `read_transcript_page`.
        {
            let agy_home = FixtureHome::new().unwrap();
            let agy_store = agy_home.path().join(".gemini/antigravity-cli");
            let sid_cjk = "00000000-0000-4000-8000-000000000516";
            let sid_ws_parent = "00000000-0000-4000-8000-000000000517";
            for sid in [sid_cjk, sid_ws_parent] {
                let logs = agy_store
                    .join("brain")
                    .join(sid)
                    .join(".system_generated/logs");
                fs::create_dir_all(&logs).unwrap();
            }
            fs::write(
                agy_store
                    .join("brain")
                    .join(sid_cjk)
                    .join(".system_generated/logs/transcript.jsonl"),
                b"",
            )
            .unwrap();
            fs::write(
                agy_store
                    .join("brain")
                    .join(sid_ws_parent)
                    .join(".system_generated/logs/transcript.jsonl"),
                format!(
                    "{}\n",
                    json!({
                        "type": "USER_INPUT",
                        "created_at": "2026-12-22T01:00:00Z",
                        "content": "top level session with unicode whitespace parent column"
                    })
                ),
            )
            .unwrap();

            let cjk_title = format!("{}needle", "\u{65E5}".repeat(170));
            assert_eq!(cjk_title.len(), 516);
            let conn = Connection::open(agy_store.join("conversation_summaries.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE conversation_summaries (
                     conversation_id TEXT PRIMARY KEY,
                     title TEXT,
                     workspace_uris TEXT,
                     last_modified_time TEXT,
                     nesting_depth INTEGER,
                     parent_conversation_id TEXT,
                     raw_summary BLOB
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?1, ?2, '[\"file:///work/agy\"]', '2026-12-22T01:05:00Z', 0, '', X'')",
                rusqlite::params![sid_cjk, cjk_title],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?1, 'Whitespace Parent Top Level', '[\"file:///work/agy\"]', '2026-12-22T01:04:00Z', 0, ?2, X'')",
                rusqlite::params![sid_ws_parent, "\t\r\n\u{00A0}\u{2003}"],
            )
            .unwrap();
            drop(conn);

            let mut cjk_req = TextSearchRequest::from_home(agy_home.path().to_path_buf());
            cjk_req.harnesses = BTreeSet::from([Harness::Agy]);
            cjk_req.query = Some("needle".to_owned());
            cjk_req.observed_processes = Some(Vec::new());
            cjk_req.limits.max_bytes_per_session = 1_024;
            let cjk_rep = search_text(&cjk_req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &cjk_rep);
            assert!(cjk_rep.hits.is_empty());
            assert_eq!(cjk_rep.coverage[0].inspected_sessions, 1);
            assert_eq!(cjk_rep.coverage[0].bytes_capped_sessions, 1);

            let ws_page = read_transcript_page(&TranscriptPageRequest::from_home(
                agy_home.path().to_path_buf(),
                Harness::Agy,
                sid_ws_parent,
            ))
            .unwrap();
            assert_eq!(ws_page.transcript_status, TranscriptStatus::Available);
            assert_eq!(ws_page.items.len(), 1);

            // Clipped `last_modified_time` (> 128 bytes) flags `page_truncated = true`
            // while falling back cleanly to `transcript.jsonl` filesystem modification time:
            let sid_clip_mod = "00000000-0000-4000-8000-000000000903";
            let clip_mod_logs = agy_store
                .join("brain")
                .join(sid_clip_mod)
                .join(".system_generated/logs");
            fs::create_dir_all(&clip_mod_logs).unwrap();
            fs::write(
                clip_mod_logs.join("transcript.jsonl"),
                "{\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-22T01:06:00Z\",\"content\":\"clipped modified_time keyword_mod_903\"}\n",
            )
            .unwrap();
            let conn2 = Connection::open(agy_store.join("conversation_summaries.db")).unwrap();
            conn2
                .execute(
                    "INSERT INTO conversation_summaries VALUES (?1, 'Short', '[\"file:///work/agy\"]', ?2, 0, '', X'')",
                    rusqlite::params![
                        sid_clip_mod,
                        format!("2026-12-22T01:06:00Z{}", " ".repeat(180))
                    ],
                )
                .unwrap();
            drop(conn2);

            let mut clip_page_req = TranscriptPageRequest::from_home(
                agy_home.path().to_path_buf(),
                Harness::Agy,
                sid_clip_mod,
            );
            clip_page_req.limits.max_source_scan_bytes = 1_024;
            let clip_page = read_transcript_page(&clip_page_req).unwrap();
            let page_validator = build_page_validator();
            assert_valid_page(&page_validator, &clip_page);
            assert_eq!(clip_page.items.len(), 1);
            assert!(
                clip_page.page_truncated,
                "byte-clipped Agy last_modified_time must flag page_truncated"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn agy_multi_session_search_batches_summaries_db_and_survives_live_wal_checkpoint_while_refusing_symlinks(
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    struct ClearHooks;
    impl Drop for ClearHooks {
        fn drop(&mut self) {
            crowprims_transcripts::set_test_post_admit_hook(None);
            crowprims_transcripts::set_test_pre_sqlite_open_hook(None);
        }
    }

    let _hook_serial = HOOK_TEST_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clear = ClearHooks;
    let report_validator = build_search_report_validator();
    let home = FixtureHome::new().unwrap();
    let agy_root = fs::canonicalize(home.path())
        .unwrap()
        .join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_root).unwrap();
    let summaries_db = agy_root.join("conversation_summaries.db");

    // Seed 6 top-level Agy sessions and keep a live WAL writer open with
    // uncheckpointed frames in `conversation_summaries.db-wal`!
    let writer = Connection::open(&summaries_db).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 title TEXT,
                 workspace_uris TEXT,
                 last_modified_time TEXT,
                 nesting_depth INTEGER,
                 parent_conversation_id TEXT,
                 raw_summary BLOB
             );",
        )
        .unwrap();

    for i in 1..=6_u8 {
        let sid = format!("00000000-0000-4000-8000-00000000080{i}");
        writer
            .execute(
                "INSERT INTO conversation_summaries VALUES (?1, ?2, '[\"file:///work/wal-batch\"]', ?3, 0, '', X'')",
                params![
                    sid,
                    format!("Live WAL Agy Session {i}"),
                    format!("2026-12-23T18:0{i}:00Z")
                ],
            )
            .unwrap();
        let logs = agy_root
            .join("brain")
            .join(&sid)
            .join(".system_generated/logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(
            logs.join("transcript.jsonl"),
            format!(
                "{}\n",
                json!({
                    "type": "USER_INPUT",
                    "created_at": format!("2026-12-23T18:0{i}:00Z"),
                    "content": format!("Concurrent WAL churn shared_agy_batch_token session_{i}")
                })
            ),
        )
        .unwrap();
    }
    assert!(agy_root.join("conversation_summaries.db-wal").exists());

    let summaries_admit_calls = Arc::new(AtomicUsize::new(0));
    let sqlite_post_open_calls = Arc::new(AtomicUsize::new(0));
    let live_writer_slot: Arc<Mutex<Option<Connection>>> = Arc::new(Mutex::new(Some(writer)));

    {
        let admit_c = Arc::clone(&summaries_admit_calls);
        let expected_db = summaries_db.clone();
        crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |leaf| {
            if leaf == expected_db {
                admit_c.fetch_add(1, Ordering::SeqCst);
            }
        })));
    }
    {
        let open_c = Arc::clone(&sqlite_post_open_calls);
        let ws = Arc::clone(&live_writer_slot);
        let expected_db = summaries_db.clone();
        crowprims_transcripts::set_test_pre_sqlite_open_hook(Some(Box::new(move |leaf| {
            if leaf == expected_db {
                let n = open_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Simulate live Agy process completing checkpoint & closing
                    // `conversation_summaries.db` right in the middle of open!
                    if let Some(w) = ws.lock().unwrap().take() {
                        drop(w);
                    }
                }
            }
        })));
    }

    let mut req = TextSearchRequest::from_home(fs::canonicalize(home.path()).unwrap());
    req.harnesses = BTreeSet::from([Harness::Agy]);
    req.query = Some("shared_agy_batch_token".to_owned());
    req.observed_processes = Some(Vec::new());
    let rep = search_text(&req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &rep);
    assert_eq!(rep.hits.len(), 6);
    assert_eq!(rep.coverage[0].eligible_sessions, 6);
    assert_eq!(rep.coverage[0].inspected_sessions, 6);
    assert_eq!(rep.coverage[0].unavailable_sessions, 0);
    assert!(
        rep.warnings.is_empty(),
        "mid-open WAL checkpoint transition must recover on 1 retry without warnings: {:?}",
        rep.warnings
    );
    assert_eq!(
        summaries_admit_calls.load(Ordering::SeqCst),
        1,
        "AgySummaryBatch must open conversation_summaries.db once across all 6 Agy candidates"
    );
    assert_eq!(
        sqlite_post_open_calls.load(Ordering::SeqCst),
        2,
        "mid-open checkpoint transition must succeed on attempt 1 (2 post-open checks total)"
    );

    crowprims_transcripts::set_test_post_admit_hook(None);
    crowprims_transcripts::set_test_pre_sqlite_open_hook(None);

    // Tight `max_total_scan_bytes = 1_200` (`max_bytes_per_session = 1_024`) across
    // 6 Agy candidates (`chunk_cap = 1_200 / 1_024 = 1`) inspects 1 session and
    // skips the remaining 5 without over-scanning:
    let mut tight_req = TextSearchRequest::from_home(fs::canonicalize(home.path()).unwrap());
    tight_req.harnesses = BTreeSet::from([Harness::Agy]);
    tight_req.query = Some("shared_agy_batch_token".to_owned());
    tight_req.observed_processes = Some(Vec::new());
    tight_req.limits.max_bytes_per_session = 1_024;
    tight_req.limits.max_total_scan_bytes = 1_200;
    tight_req.limits.max_sessions_inspected = 1_000;
    let tight_rep = search_text(&tight_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &tight_rep);
    assert_eq!(tight_rep.coverage[0].inspected_sessions, 1);
    assert_eq!(tight_rep.coverage[0].skipped_budget_sessions, 5);

    // `max_results = 1` across 6 matching Agy candidates caps chunk prefetch to 1,
    // charges fetched summary bytes immediately to `total_scanned_bytes`, and
    // stops cleanly after the first match:
    let mut one_hit_req = TextSearchRequest::from_home(fs::canonicalize(home.path()).unwrap());
    one_hit_req.harnesses = BTreeSet::from([Harness::Agy]);
    one_hit_req.query = Some("shared_agy_batch_token".to_owned());
    one_hit_req.observed_processes = Some(Vec::new());
    one_hit_req.limits.max_results = 1;
    one_hit_req.limits.max_bytes_per_session = 65_536;
    one_hit_req.limits.max_total_scan_bytes = 4_096;
    let one_hit_rep = search_text(&one_hit_req, &Cancellation::default()).unwrap();
    assert_valid_report(&report_validator, &one_hit_rep);
    assert_eq!(one_hit_rep.hits.len(), 1);
    assert!(one_hit_rep.results_truncated);
    assert_eq!(one_hit_rep.coverage[0].inspected_sessions, 1);
    assert_eq!(one_hit_rep.coverage[0].skipped_budget_sessions, 5);

    // Concurrent live WAL writer committing updates + periodic WAL close/reopen
    // transitions (spaced >= 25 ms so each open sees at most one sidecar
    // lifecycle transition) while `search_text` runs repeatedly must recover via
    // the 1-retry pinned path without spurious `Unavailable` failures:
    {
        let db_for_churn = summaries_db.clone();
        let stop_churn = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop_churn);
        let churn_thread = std::thread::spawn(move || {
            let mut round = 0_u32;
            while !stop_for_thread.load(Ordering::Relaxed) && round < 12 {
                if let Ok(w) = Connection::open(&db_for_churn) {
                    let _ = w.busy_timeout(std::time::Duration::from_millis(250));
                    let _ = w.execute_batch("PRAGMA journal_mode = WAL;");
                    for sub in 0..4_u32 {
                        let _ = w.execute(
                            "UPDATE conversation_summaries SET title = ?1 WHERE conversation_id = '00000000-0000-4000-8000-000000000701'",
                            rusqlite::params![format!("Batch Agy 1 round {round}.{sub}")],
                        );
                        std::thread::sleep(std::time::Duration::from_millis(6));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
                round += 1;
            }
        });
        for _ in 0..6 {
            let mut churn_req =
                TextSearchRequest::from_home(fs::canonicalize(home.path()).unwrap());
            churn_req.harnesses = BTreeSet::from([Harness::Agy]);
            churn_req.query = Some("shared_agy_batch_token".to_owned());
            churn_req.observed_processes = Some(Vec::new());
            let churn_rep = search_text(&churn_req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &churn_rep);
            assert_eq!(churn_rep.coverage[0].unavailable_sessions, 0);
            assert_eq!(churn_rep.hits.len(), 6);
        }
        stop_churn.store(true, Ordering::Relaxed);
        churn_thread.join().unwrap();
    }

    // 1) Lookahead budget reservation: under `max_total_scan_bytes = 2_500`
    //    and `max_bytes_per_session = 2_048`, an older Agy candidate with a 2,000-byte
    //    summary title must never cannibalize the newest candidate's 1,024+ byte floor
    //    in either Search or Browse mode:
    {
        let reserve_home = tempfile::tempdir().unwrap();
        let reserve_agy = reserve_home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&reserve_agy).unwrap();
        let rdb = reserve_agy.join("conversation_summaries.db");
        let rconn = Connection::open(&rdb).unwrap();
        rconn
            .execute_batch(
                "CREATE TABLE conversation_summaries (
                     conversation_id TEXT PRIMARY KEY,
                     title TEXT,
                     workspace_uris TEXT,
                     last_modified_time TEXT,
                     nesting_depth INTEGER,
                     parent_conversation_id TEXT,
                     raw_summary BLOB
                 );",
            )
            .unwrap();
        let sid_newest = "00000000-0000-4000-8000-000000000951";
        let sid_older_big = "00000000-0000-4000-8000-000000000952";
        rconn
            .execute(
                "INSERT INTO conversation_summaries VALUES (?1, 'Newest Small Summary', '[]', '2026-12-23T16:10:00Z', 0, '', X'')",
                rusqlite::params![sid_newest],
            )
            .unwrap();
        rconn
            .execute(
                "INSERT INTO conversation_summaries VALUES (?1, ?2, '[]', '2026-12-23T16:00:00Z', 0, '', X'')",
                rusqlite::params![sid_older_big, "B".repeat(2_000)],
            )
            .unwrap();
        drop(rconn);
        for sid in [sid_newest, sid_older_big] {
            let logs = reserve_agy
                .join("brain")
                .join(sid)
                .join(".system_generated/logs");
            fs::create_dir_all(&logs).unwrap();
            fs::write(
                logs.join("transcript.jsonl"),
                format!(
                    "{{\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-23T16:10:00Z\",\"content\":\"newest_reserved_budget_needle {}\"}}\n",
                    "x".repeat(1_100)
                ),
            )
            .unwrap();
        }
        let canon_rhome = fs::canonicalize(reserve_home.path()).unwrap();
        for q in [Some("newest_reserved_budget_needle".to_owned()), None] {
            let mut req = TextSearchRequest::from_home(canon_rhome.clone());
            req.harnesses = BTreeSet::from([Harness::Agy]);
            req.query = q;
            req.observed_processes = Some(Vec::new());
            req.limits.max_bytes_per_session = 2_048;
            req.limits.max_total_scan_bytes = 2_500;
            let rep = search_text(&req, &Cancellation::default()).unwrap();
            assert_valid_report(&report_validator, &rep);
            assert_eq!(rep.coverage[0].unavailable_sessions, 0);
            assert!(rep.coverage[0].inspected_sessions >= 1);
            assert!(!rep.hits.is_empty());
            assert_eq!(rep.hits[0].session.session_id, sid_newest);
        }
        // Verify `peek_precharged_bytes` floor credit: under `max_total_scan_bytes = 3_100`
        // (`lookahead_pool = 1_052 >= 1_024`), `sid_older_big` is prefetched (`1_052` B
        // precharged), leaving `remaining_total < 1_024` after `sid_newest` (`~1_260` B)
        // while `remaining_total + peek_precharged_bytes >= 1_024`, so both sessions are
        // inspected rather than skipping `sid_older_big`:
        let mut peek_req = TextSearchRequest::from_home(canon_rhome.clone());
        peek_req.harnesses = BTreeSet::from([Harness::Agy]);
        peek_req.query = Some("newest_reserved_budget_needle".to_owned());
        peek_req.observed_processes = Some(Vec::new());
        peek_req.limits.max_bytes_per_session = 2_048;
        peek_req.limits.max_total_scan_bytes = 3_100;
        let peek_rep = search_text(&peek_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &peek_rep);
        assert_eq!(peek_rep.coverage[0].inspected_sessions, 2);
        assert_eq!(peek_rep.coverage[0].skipped_budget_sessions, 0);
        assert_eq!(peek_rep.coverage[0].bytes_capped_sessions, 1);

        // 2) Cancellation tripping during `ensure_session_loaded` must skip
        //    candidate inspection without falling through to uncached `lookup_top_level_summary`:
        let cancel_token = Arc::new(Cancellation::default());
        let cancel_for_hook = Arc::clone(&cancel_token);
        let cancel_sqlite_opens = Arc::new(AtomicUsize::new(0));
        let opens_for_hook = Arc::clone(&cancel_sqlite_opens);
        let cancel_jsonl_opens = Arc::new(AtomicUsize::new(0));
        let jsonl_opens_for_hook = Arc::clone(&cancel_jsonl_opens);
        let expected_rdb = fs::canonicalize(&rdb).unwrap();
        let expected_rdb_2 = expected_rdb.clone();
        let rhome_for_hook = canon_rhome.clone();
        crowprims_transcripts::set_test_post_admit_hook(Some(Box::new(move |admitted| {
            if admitted == expected_rdb {
                // Fire cancellation during `open_sqlite_leaf_250ms` so
                // `ensure_session_loaded`'s pre-row-0 `stop.should_stop()` fires
                // (`loaded_count == 0`, leaving `sid_0` uncached):
                cancel_for_hook.cancel();
            } else if admitted.starts_with(&rhome_for_hook)
                && admitted
                    .file_name()
                    .is_some_and(|f| f == "transcript.jsonl")
            {
                jsonl_opens_for_hook.fetch_add(1, Ordering::SeqCst);
            }
        })));
        crowprims_transcripts::set_test_pre_sqlite_open_hook(Some(Box::new(move |leaf| {
            if leaf == expected_rdb_2 {
                opens_for_hook.fetch_add(1, Ordering::SeqCst);
            }
        })));
        let mut cancel_req = TextSearchRequest::from_home(canon_rhome.clone());
        cancel_req.harnesses = BTreeSet::from([Harness::Agy]);
        cancel_req.query = Some("newest_reserved_budget_needle".to_owned());
        cancel_req.observed_processes = Some(Vec::new());
        let cancel_rep = search_text(&cancel_req, &cancel_token).unwrap();
        crowprims_transcripts::set_test_post_admit_hook(None);
        crowprims_transcripts::set_test_pre_sqlite_open_hook(None);
        assert_valid_report(&report_validator, &cancel_rep);
        assert!(cancel_rep.cancelled);
        assert_eq!(
            cancel_sqlite_opens.load(Ordering::SeqCst),
            1,
            "observed pre-row-0 batch cancellation must not fall through to a second uncached SQLite lookup"
        );
        assert_eq!(
            cancel_jsonl_opens.load(Ordering::SeqCst),
            0,
            "observed pre-row-0 batch cancellation must skip transcript.jsonl inspection"
        );
        assert_eq!(cancel_rep.coverage[0].inspected_sessions, 0);
        assert_eq!(cancel_rep.coverage[0].skipped_budget_sessions, 2);

        // 3) Multi-page JSONL `After` resume-pairing clip: when page 1 ends
        //    after 500 items with a large `PLANNER_RESPONSE` (> `remaining_scan / 2`
        //    bytes before page 2's `GENERIC` tool result), `search_text` must keep
        //    paginating later turns and still find a query needle after the clip:
        let multipage_home = tempfile::tempdir().unwrap();
        let mp_agy = multipage_home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&mp_agy).unwrap();
        let mp_db = mp_agy.join("conversation_summaries.db");
        let mp_conn = Connection::open(&mp_db).unwrap();
        mp_conn
            .execute_batch(
                "CREATE TABLE conversation_summaries (
                     conversation_id TEXT PRIMARY KEY,
                     title TEXT,
                     workspace_uris TEXT,
                     last_modified_time TEXT,
                     nesting_depth INTEGER,
                     parent_conversation_id TEXT,
                     raw_summary BLOB
                 );",
            )
            .unwrap();
        let sid_mp = "00000000-0000-4000-8000-000000000953";
        mp_conn
            .execute(
                "INSERT INTO conversation_summaries VALUES (?1, 'Multipage Pairing Clip', '[]', '2026-12-23T16:20:00Z', 0, '', X'')",
                rusqlite::params![sid_mp],
            )
            .unwrap();
        drop(mp_conn);
        let mp_logs = mp_agy
            .join("brain")
            .join(sid_mp)
            .join(".system_generated/logs");
        fs::create_dir_all(&mp_logs).unwrap();
        let mut mp_lines: Vec<String> = (0..497_u32)
            .map(|idx| {
                serde_json::json!({
                    "type": "USER_INPUT",
                    "created_at": "2026-12-23T16:20:00Z",
                    "content": format!("turn {idx}")
                })
                .to_string()
            })
            .collect();
        // Items 498 & 499 (2 tool_calls -> hits HARD_MAX_ITEMS = 500 with GENERIC #1!):
        mp_lines.push(
            serde_json::json!({
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-12-23T16:20:01Z",
                "padding": "p".repeat(16_000),
                "tool_calls": [
                    {"id": "c1", "name": "t1", "args": {}},
                    {"id": "c2", "name": "t2", "args": {}}
                ]
            })
            .to_string(),
        );
        // Item 500 (`GENERIC #1` finishes page 1; 120 KiB padding exceeds `remaining_scan / 2` (~50 KiB) on page 2):
        mp_lines.push(
            serde_json::json!({
                "type": "GENERIC",
                "source": "TOOL",
                "created_at": "2026-12-23T16:20:02Z",
                "status": "DONE",
                "padding": "g".repeat(120_000),
                "content": "r1"
            })
            .to_string(),
        );
        // Item 501 (first record on page 2 `PageMode::After` -> triggers `BudgetClipped` under 340 KiB session cap):
        mp_lines.push(
            serde_json::json!({
                "type": "GENERIC",
                "source": "TOOL",
                "created_at": "2026-12-23T16:20:03Z",
                "status": "DONE",
                "content": "r2"
            })
            .to_string(),
        );
        // Items 502..=1000 (fill the rest of 500-item page 2 so the unique needle sits on page 3!):
        for idx in 0..499_u32 {
            mp_lines.push(
                serde_json::json!({
                    "type": "USER_INPUT",
                    "created_at": "2026-12-23T16:20:03Z",
                    "content": format!("p2 filler {idx}")
                })
                .to_string(),
            );
        }
        // Item 1001 (page 3 turn holding the unique search needle — unreachable if page 2 stopped on `BudgetClipped`):
        mp_lines.push(
            serde_json::json!({
                "type": "USER_INPUT",
                "created_at": "2026-12-23T16:20:04Z",
                "content": "post_pairing_clip_unique_needle_777"
            })
            .to_string(),
        );
        fs::write(
            mp_logs.join("transcript.jsonl"),
            format!("{}\n", mp_lines.join("\n")),
        )
        .unwrap();

        let mut mp_req =
            TextSearchRequest::from_home(fs::canonicalize(multipage_home.path()).unwrap());
        mp_req.harnesses = BTreeSet::from([Harness::Agy]);
        mp_req.query = Some("post_pairing_clip_unique_needle_777".to_owned());
        mp_req.observed_processes = Some(Vec::new());
        mp_req.limits.max_bytes_per_session = 340_000;
        let mp_rep = search_text(&mp_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &mp_rep);
        assert_eq!(
            mp_rep.hits.len(),
            1,
            "search_text must paginate onto page 3 past page 2 After-page pairing BudgetClipped"
        );
        assert_eq!(mp_rep.hits[0].session.session_id, sid_mp);
        assert!(!mp_rep.hits[0].scan_truncated);
    }

    // On Unix, planting a symlink at `conversation_summaries.db-shm` mid-open
    // must fail closed immediately (`UnsafeSource` -> `SourceRefused`) with zero
    // retries AND zero `N`-candidate re-open amplification in `search_text`!
    #[cfg(unix)]
    {
        // Ensure any WAL/SHM sidecars left on disk if `churn_thread`'s final
        // writer closed while a concurrent read-only `search_text` reader still
        // held a lock are cleanly checkpointed and unlinked before planting the
        // mid-open `-shm` symlink.
        {
            let cleanup_conn = Connection::open(&summaries_db).unwrap();
            cleanup_conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }

        let conv_dir = agy_root.join("conversations");
        fs::create_dir_all(&conv_dir).unwrap();
        for i in 1..=4_u8 {
            let sid = format!("00000000-0000-4000-8000-00000000080{i}");
            let cconn = Connection::open(conv_dir.join(format!("{sid}.db"))).unwrap();
            cconn
                .execute_batch(
                    "CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);
                     INSERT INTO trajectory_metadata_blob VALUES ('main', X'');",
                )
                .unwrap();
        }

        let decoy = agy_root.join("decoy_secret.txt");
        fs::write(&decoy, b"CANARY_DECOY").unwrap();
        let sym_open_calls = Arc::new(AtomicUsize::new(0));
        {
            let c = Arc::clone(&sym_open_calls);
            let expected_db = summaries_db.clone();
            let shm_path = agy_root.join("conversation_summaries.db-shm");
            let decoy_for_hook = decoy.clone();
            crowprims_transcripts::set_test_pre_sqlite_open_hook(Some(Box::new(move |leaf| {
                if leaf == expected_db {
                    c.fetch_add(1, Ordering::SeqCst);
                    let _ = fs::remove_file(&shm_path);
                    std::os::unix::fs::symlink(&decoy_for_hook, &shm_path)
                        .expect("plant mid-open -shm symlink");
                }
            })));
        }

        let mut sym_search_req =
            TextSearchRequest::from_home(fs::canonicalize(home.path()).unwrap());
        sym_search_req.harnesses = BTreeSet::from([Harness::Agy]);
        sym_search_req.query = Some("shared_agy_batch_token".to_owned());
        sym_search_req.observed_processes = Some(Vec::new());
        let sym_rep = search_text(&sym_search_req, &Cancellation::default()).unwrap();
        assert_valid_report(&report_validator, &sym_rep);
        assert_eq!(
            sym_rep.coverage[0].store_status,
            SearchStoreStatus::SourceRefused
        );
        assert_eq!(
            sym_open_calls.load(Ordering::SeqCst),
            1,
            "AgySummaryBatch must record terminal UnsafeSource on first open without N-candidate re-opens"
        );

        let sym_err = read_transcript_page(&TranscriptPageRequest::from_home(
            fs::canonicalize(home.path()).unwrap(),
            Harness::Agy,
            "00000000-0000-4000-8000-000000000801",
        ))
        .unwrap_err();
        assert!(matches!(
            sym_err,
            crowprims_transcripts::TranscriptError::UnsafeSource { .. }
        ));
    }
}
