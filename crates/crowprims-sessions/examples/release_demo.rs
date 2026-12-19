//! Deterministic synthetic release demo: the primary release walkthrough.
//!
//! Builds a fixed four-harness fixture home, runs `list` / `get` / `search`
//! semantics through the registry, asserts stable outcomes, and prints only
//! stable lines (counts, codes, flags — never fixture paths). Any assertion
//! failure exits nonzero. The live host plays no role here; see
//! `make demo-session-census` for the separate bounded operator check.

use crowprims_sessions::{
    DiscoveryRequest, DriverRegistry, Harness, IdentityMarker, IdentitySearchRequest, SearchLimits,
    WarningCode,
};
use crowprims_testkit::FixtureHome;
use rusqlite::Connection;
use std::fs;

const MARKER_LABEL: &str = "role";
const MARKER_VALUE: &str = "release-demo-probe";

fn codex_rollout(id: &str, second_line: &str) -> Vec<u8> {
    format!(
        "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"cwd\":\"/work\",\"cli_version\":\"0.151.0\"}}}}\n{second_line}\n"
    )
    .into_bytes()
}

fn build_fixture_home() -> FixtureHome {
    let home = FixtureHome::new().expect("fixture home");
    home.write(
        ".claude/projects/%2Fwork/one.jsonl",
        br#"{"sessionId":"demo-claude-one","timestamp":"2026-08-30T10:00:00Z"}"#,
    )
    .expect("claude fixture one");
    home.write(
        ".claude/projects/%2Fwork/two.jsonl",
        br#"{"sessionId":"demo-claude-two","timestamp":"2026-08-30T10:00:00Z"}"#,
    )
    .expect("claude fixture two");
    home.write(
        ".codex/sessions/2026/08/30/rollout-demo-codex-valid.jsonl",
        &codex_rollout("demo-codex-valid", "note release-demo-probe"),
    )
    .expect("codex fixture");
    home.write(
        ".codex/sessions/2026/08/30/rollout-demo-bad.jsonl",
        b"this is not JSON\n",
    )
    .expect("codex bad leaf");
    home.write(".grok/sessions/%2Fwork%2Fone/one/summary.json", b"{}")
        .expect("grok fixture one");
    home.write(".grok/sessions/%2Fwork%2Ftwo/two/summary.json", b"{}")
        .expect("grok fixture two");
    let grok_ah = home.path().join(".grok/agent-host");
    fs::create_dir_all(grok_ah.join("sessions/demo-grok2")).expect("grok sqlite dirs");
    let grok_data = Connection::open(grok_ah.join("data.sqlite")).expect("grok data.sqlite");
    grok_data
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:demo-grok2',
                 '{\"workspacePaths\":[\"/work/grok2\"]}'
             );",
        )
        .expect("grok data rows");
    let grok_sess = Connection::open(grok_ah.join("sessions/demo-grok2/session.sqlite"))
        .expect("grok session.sqlite");
    grok_sess
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHost:sessionManifest',
                 '{\"sessionId\":\"demo-grok2\",\"createdAtMs\":1788084000000}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHost:listingProjection',
                 '{\"title\":\"demo\",\"updatedAtMs\":1788087600000}'
             );",
        )
        .expect("grok session rows");
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .expect("opencode db path");
    fs::remove_file(&database).expect("fresh opencode db");
    let connection = Connection::open(&database).expect("opencode db");
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            INSERT INTO session_v2 VALUES
                ('demo-opencode-one', '/work/one', '1.18.23', 1788084000000, 1788087600000),
                ('demo-opencode-two', '/work/two', '1.18.23', 1788084000000, 1788087600000),
                ('demo-opencode-bad', '/work/bad', '1.18.23', 9223372036854775807, 1788087600000);",
        )
        .expect("opencode rows");
    let agy_root = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(agy_root.join("conversations")).expect("agy conversations dir");
    let agy_sum = Connection::open(agy_root.join("conversation_summaries.db")).expect("agy db");
    agy_sum
        .execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                workspace_uris TEXT NOT NULL,
                last_modified_time DATETIME NOT NULL,
                nesting_depth INTEGER NOT NULL DEFAULT 0,
                parent_conversation_id TEXT NOT NULL DEFAULT '',
                raw_summary BLOB
            );
            INSERT INTO conversation_summaries VALUES (
                'demo-agy-one',
                '[\"file:///work/agy\"]',
                '2026-08-30 11:00:00+00:00',
                0,
                '',
                NULL
            );",
        )
        .expect("agy rows");
    home
}

fn warning_codes(report: &crowprims_sessions::DiscoveryReport) -> Vec<WarningCode> {
    report.warnings.iter().map(|warning| warning.code).collect()
}

fn main() {
    let home = build_fixture_home();
    let registry = DriverRegistry::with_default_drivers();
    let request = DiscoveryRequest::new(home.path().to_path_buf());

    // List: 2 + 1 + 3 + 2 + 1 records; the corrupt leaf and the bad epoch warn.
    let report = registry.discover(&request).expect("discover");
    assert_eq!(report.sessions.len(), 9, "{:?}", report.sessions);
    assert_eq!(report.drivers.len(), 6);
    let codes = warning_codes(&report);
    assert!(
        codes.contains(&WarningCode::SourceUnreadable),
        "missing corrupt-leaf warning: {codes:?}"
    );
    assert!(
        codes.contains(&WarningCode::RecordExcludedInvalidTimestamp),
        "missing bad-epoch warning: {codes:?}"
    );
    assert!(!report.sessions_truncated);
    assert!(!report.warnings_truncated);
    println!(
        "list: sessions=9 drivers=6 warnings={} truncated=false warnings_truncated=false",
        report.warnings.len()
    );

    // Get: exact lookup returns exactly its record.
    let found = registry
        .get(&request, Harness::Codex, "demo-codex-valid")
        .expect("get");
    assert_eq!(found.sessions.len(), 1);
    assert_eq!(found.sessions[0].session_id, "demo-codex-valid");
    assert!(!found.sessions_truncated);
    println!("get: sessions=1 truncated=false");

    // Search: the planted marker matches once with its label only; an
    // absent marker matches nothing.
    let search_request = IdentitySearchRequest {
        discovery: DiscoveryRequest::new(home.path().to_path_buf()),
        markers: vec![IdentityMarker {
            label: MARKER_LABEL.to_owned(),
            exact: MARKER_VALUE.to_owned(),
        }],
        limits: SearchLimits::default(),
    };
    let hit = registry.search_exact(&search_request).expect("search hit");
    assert_eq!(hit.matches.len(), 1);
    assert_eq!(hit.matches[0].marker_labels, vec!["role".to_owned()]);
    assert!(!hit.matches[0].scan_truncated);
    println!("search-hit: matches=1 labels=[role] truncated=false");
    let miss_request = IdentitySearchRequest {
        discovery: DiscoveryRequest::new(home.path().to_path_buf()),
        markers: vec![IdentityMarker {
            label: MARKER_LABEL.to_owned(),
            exact: "nothing-planted-here".to_owned(),
        }],
        limits: SearchLimits::default(),
    };
    let miss = registry.search_exact(&miss_request).expect("search miss");
    assert!(miss.matches.is_empty());
    println!("search-miss: matches=0");
    println!("release-demo: PASS");
}
