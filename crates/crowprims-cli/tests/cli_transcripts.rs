//! End-to-end CLI tests for `crowprims transcript`, `crowprims search-text`,
//! full-field terminal control / ANSI / Unicode `BiDi` scrubbing, stderr
//! non-echo invariants, and one-way crate dependency graph isolation.
#![allow(clippy::similar_names)]

use crowprims_transcripts::scrub::is_bidi_format_char;
use jsonschema::Validator;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn crowprims() -> Command {
    Command::new(env!("CARGO_BIN_EXE_crowprims"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn build_validators() -> (Validator, Validator) {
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

    let page_v = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(record_schema.clone()).unwrap(),
        )
        .build(&page_schema)
        .unwrap();
    let search_v = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(record_schema).unwrap(),
        )
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/transcripts/v0/session-transcript-page.schema.json",
            jsonschema::Resource::from_contents(page_schema).unwrap(),
        )
        .build(&search_schema)
        .unwrap();
    (page_v, search_v)
}

fn assert_clean_human_terminal_stream(stream: &str, label: &str) {
    for ch in stream.chars() {
        assert_ne!(ch, '\x1b', "{label} leaked raw ESC sequence: {stream:?}");
        assert!(
            !is_bidi_format_char(ch),
            "{label} leaked Unicode BiDi format scalar U+{:04X}: {stream:?}",
            u32::from(ch)
        );
        if ch != '\n' && ch != '\t' {
            assert!(
                !ch.is_control(),
                "{label} leaked control character U+{:04X}: {stream:?}",
                u32::from(ch)
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_transcript_and_search_text_scrub_every_human_field_and_emit_schema_valid_json() {
    let (page_validator, search_validator) = build_validators();
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    // Seed an OpenCode v2 store where EVERY rendered field carries hostile ANSI CSI,
    // OSC window-title escapes, C0/C1 controls, and Unicode BiDi overrides!
    let oc_dir = home.join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    {
        let conn = Connection::open(oc_dir.join("opencode.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, version TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER, time_updated INTEGER, data TEXT);
             CREATE TABLE session_part (message_id TEXT NOT NULL, session_id TEXT NOT NULL, ordinal INTEGER NOT NULL, type TEXT NOT NULL, call_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO session_v2 VALUES (
                'oc-dirty-1',
                '/work/\u{202E}bidi_cwd\u{2066}/dir',
                'Dirty \x1b]0;pwn\x07Title\u{2066}',
                '1.2.0',
                'dirty-\x1b[35mmodel\x1b[0m\u{202E}',
                1797900000000,
                1797900060000,
                ''
            )",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m0', 'oc-dirty-1', 'user', 0, 1797900001000, 1797900001000, ?1)",
            [json!({"text": "User \x1b[31mprompt\x1b[0m\u{202E} with ÜBER keyword\x07"}).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO session_message VALUES ('m1', 'oc-dirty-1', 'assistant', 1, 1797900002000, 1797900002000, '{}')",
            [],
        )
        .unwrap();
        for (ord, ptype, cid, payload) in [
            (
                0_i64,
                "reasoning",
                None,
                json!({"type": "reasoning", "text": "Thinking \x1b[33mstep\x1b[0m\u{2067}\u{009B}31m"}),
            ),
            (
                1,
                "text",
                None,
                json!({"type": "text", "text": "Assistant \x1b[32mreply\x1b[0m\u{202A}"}),
            ),
            (
                2,
                "tool",
                Some("call-\x1b[31m1\x1b[0m\u{202E}"),
                json!({
                    "type": "tool",
                    "name": "tool_\x1b[36mexec\x1b[0m\u{202E}",
                    "state": {
                        "status": "completed",
                        "input": {"arg": "arg-\x1b[31mval\x1b[0m\u{2066}"},
                        "output": "out-\x1b]52;c;Y2lip\x07\u{202E}done"
                    }
                }),
            ),
        ] {
            conn.execute(
                "INSERT INTO session_part VALUES ('m1', 'oc-dirty-1', ?1, ?2, ?3, 1797900002000, 1797900002000, ?4)",
                rusqlite::params![ord, ptype, cid, payload.to_string()],
            )
            .unwrap();
        }
        // Also seed a Codex session with a `system_event` (`turn_aborted`) carrying dirty `event_kind` / `detail`:
        let codex_day = home.join(".codex/sessions/2026/12/22");
        fs::create_dir_all(&codex_day).unwrap();
        fs::write(
            codex_day.join("rollout-2026-12-22T01-00-00-codex-dirty.jsonl"),
            format!(
                "{}\n{}\n",
                json!({"type": "session_meta", "payload": {"id": "codex-dirty", "cwd": "/work/clean"}}),
                json!({
                    "type": "event_msg",
                    "payload": {
                        "type": "turn_aborted",
                        "reason": "reason-\x1b[31mabort\x1b[0m\u{202E}"
                    }
                })
            ),
        )
        .unwrap();
    }

    // 1) Human `crowprims transcript` scrubs EVERY field on both OpenCode and Codex:
    for (harness, sid) in [("opencode", "oc-dirty-1"), ("codex", "codex-dirty")] {
        let out = crowprims()
            .args(["transcript", harness, sid, "--home", home.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_clean_human_terminal_stream(&stdout, "transcript human stdout");
        assert_clean_human_terminal_stream(&stderr, "transcript human stderr");
        assert!(!stderr.contains(home.to_str().unwrap()));
    }

    // 2) JSON `crowprims transcript --json` validates against `session-transcript-page.schema.json`:
    let json_page_out = crowprims()
        .args([
            "transcript",
            "opencode",
            "oc-dirty-1",
            "--home",
            home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(json_page_out.status.code(), Some(0));
    let page_val: Value = serde_json::from_slice(&json_page_out.stdout).unwrap();
    assert!(
        page_validator.is_valid(&page_val),
        "CLI transcript --json failed schema validation: {page_val}"
    );

    // 3) Human `crowprims search-text` (with `--snippets` and `--include-tool-payloads`) scrubs every column:
    let human_search_out = crowprims()
        .args([
            "search-text",
            "--home",
            home.to_str().unwrap(),
            "--since-hours",
            "0",
            "--query",
            "über",
            "--snippets",
            "--include-tool-payloads",
        ])
        .output()
        .unwrap();
    assert_eq!(human_search_out.status.code(), Some(0));
    let search_stdout = String::from_utf8_lossy(&human_search_out.stdout);
    let search_stderr = String::from_utf8_lossy(&human_search_out.stderr);
    assert_clean_human_terminal_stream(&search_stdout, "search-text human stdout");
    assert_clean_human_terminal_stream(&search_stderr, "search-text human stderr");
    assert!(search_stdout.contains("oc-dirty-1"));
    assert!(search_stdout.contains("ÜBER"));
    assert!(search_stdout.contains("since=unbounded before=unbounded"));
    assert!(!search_stderr.contains(home.to_str().unwrap()));

    // 3b) Zero-hit human `search-text` under default `--since-hours 168` displays the active `since=` window,
    //     and `--query-stdin` matches without passing the query in `argv`:
    let zero_hit_out = crowprims()
        .args([
            "search-text",
            "--home",
            home.to_str().unwrap(),
            "--query",
            "absent_keyword_xyz",
        ])
        .output()
        .unwrap();
    assert_eq!(zero_hit_out.status.code(), Some(0));
    let zero_stdout = String::from_utf8_lossy(&zero_hit_out.stdout);
    assert!(
        zero_stdout.contains("hits=0 since=20") && zero_stdout.contains("before=unbounded"),
        "expected active search window in 0-hit human output: {zero_stdout}"
    );

    let mut stdin_child = crowprims()
        .args([
            "search-text",
            "--home",
            home.to_str().unwrap(),
            "--since-hours",
            "0",
            "--query-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    stdin_child
        .stdin
        .take()
        .unwrap()
        .write_all("über\n".as_bytes())
        .unwrap();
    let stdin_out = stdin_child.wait_with_output().unwrap();
    assert_eq!(stdin_out.status.code(), Some(0));
    let stdin_stdout = String::from_utf8_lossy(&stdin_out.stdout);
    assert!(stdin_stdout.contains("oc-dirty-1"), "{stdin_stdout}");

    // 4) JSON `crowprims search-text --json` (both default-off and browse mode) validates against schema:
    for extra_args in [
        vec!["--query", "über"],
        vec![], // browse mode!
    ] {
        let mut cmd = crowprims();
        cmd.args([
            "search-text",
            "--home",
            home.to_str().unwrap(),
            "--since-hours",
            "0",
            "--json",
        ]);
        cmd.args(extra_args);
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        let rep_val: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            search_validator.is_valid(&rep_val),
            "CLI search-text --json failed schema validation: {rep_val}"
        );
    }
}

#[test]
fn cli_transcript_and_search_text_never_echo_sensitive_argv_on_stderr() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_home = tmp.path().join("sensitive-home-token-991");

    // 1) Missing session on `transcript` never echoes `session_id` or `home`:
    let miss = crowprims()
        .args([
            "transcript",
            "codex",
            "secret-session-token-777",
            "--home",
            missing_home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(miss.status.code(), Some(0));
    let miss_err = String::from_utf8_lossy(&miss.stderr);
    assert!(!miss_err.contains("secret-session-token-777"), "{miss_err}");
    assert!(!miss_err.contains("sensitive-home-token-991"), "{miss_err}");

    // 2) Invalid cursor on `transcript` never echoes the cursor string:
    let bad_cur = crowprims()
        .args([
            "transcript",
            "agy",
            "00000000-0000-4000-8000-000000000999",
            "--home",
            missing_home.to_str().unwrap(),
            "--after",
            "forged-cursor-secret-888",
        ])
        .output()
        .unwrap();
    assert_ne!(bad_cur.status.code(), Some(0));
    let cur_err = String::from_utf8_lossy(&bad_cur.stderr);
    assert!(!cur_err.contains("forged-cursor-secret-888"), "{cur_err}");

    // 3) >8-term invalid query on `search-text` never echoes query terms:
    let bad_q = crowprims()
        .args([
            "search-text",
            "--home",
            missing_home.to_str().unwrap(),
            "--query",
            "q1 q2 q3 q4 q5 q6 q7 q8 secret-ninth-term-555",
        ])
        .output()
        .unwrap();
    assert_ne!(bad_q.status.code(), Some(0));
    let q_err = String::from_utf8_lossy(&bad_q.stderr);
    assert!(!q_err.contains("secret-ninth-term-555"), "{q_err}");

    // 4) Empty and oversized `--query-stdin` inputs fail closed without echoing stdin:
    for payload in [
        "   \n".to_owned(),
        format!("secret-stdin-token-444{}", "a".repeat(5_000)),
    ] {
        let mut child = crowprims()
            .args([
                "search-text",
                "--home",
                missing_home.to_str().unwrap(),
                "--query-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(!err_s.contains("secret-stdin-token-444"), "{err_s}");
    }
}

#[test]
fn one_way_crate_graph_keeps_sessions_store_and_facade_free_of_transcripts_and_icu() {
    let root = repo_root();
    for pkg in ["crowprims-store", "crowprims-sessions", "crowprims"] {
        let out = Command::new("cargo")
            .current_dir(&root)
            .args(["tree", "--locked", "-p", pkg, "--edges", "normal"])
            .output()
            .expect("run cargo tree");
        assert!(
            out.status.success(),
            "cargo tree failed for {pkg}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let tree = String::from_utf8_lossy(&out.stdout);
        assert!(
            !tree.contains("crowprims-transcripts"),
            "{pkg} normal dependency tree must not contain crowprims-transcripts:\n{tree}"
        );
        assert!(
            !tree.contains("icu_normalizer"),
            "{pkg} normal dependency tree must not contain icu_normalizer:\n{tree}"
        );
    }
}
