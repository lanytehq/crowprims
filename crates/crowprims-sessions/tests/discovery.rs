use crowprims_sessions::{
    driver_complete, DiscoveryReport, DiscoveryRequest, DriverRegistry, Harness, IdentityMarker,
    IdentitySearchRequest, ObservedProcess, SearchLimits, WarningCode,
};
use crowprims_testkit::FixtureHome;
use rusqlite::Connection;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn assert_discovery_report_schema_valid(report: &DiscoveryReport) {
    let schema_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0");
    let session_schema: serde_json::Value =
        serde_json::from_slice(&fs::read(schema_root.join("session-record.schema.json")).unwrap())
            .unwrap();
    let report_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(schema_root.join("session-discovery-report.schema.json")).unwrap(),
    )
    .unwrap();
    let validator = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(session_schema).unwrap(),
        )
        .build(&report_schema)
        .unwrap();
    let value = serde_json::to_value(report).unwrap();
    assert!(validator.is_valid(&value), "invalid report: {value}");
}

#[test]
fn discovers_each_supported_harness_without_reading_transcript_content() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-test.jsonl",
        br#"{"timestamp":"2026-08-30T10:00:00Z","type":"session_meta","payload":{"id":"codex-session","timestamp":"2026-08-30T10:00:00Z","cwd":"/work/codex","cli_version":"0.151.0"}}
{"type":"response_item","payload":{"content":"must not be inspected"}}
"#,
    )
    .unwrap();
    home.write(
        ".claude/projects/-Users-test-work/claude-session.jsonl",
        b"not JSON because the driver must not open transcript files\n",
    )
    .unwrap();
    home.write(
        ".grok/sessions/%2Fwork%2Fgrok/grok-session/summary.json",
        b"not JSON because directory metadata is sufficient\n",
    )
    .unwrap();

    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            INSERT INTO session_v2 VALUES (
                'opencode-session', '/work/opencode', '1.18.23',
                1788084000000, 1788087600000
            );",
        )
        .unwrap();
    drop(connection);

    let agy_root = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_root).unwrap();
    let agy_conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
    agy_conn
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
                'agy-session', '[\"file:///work/agy\"]', '2026-08-30 11:00:00+00:00', 0, '', NULL
            );",
        )
        .unwrap();
    drop(agy_conn);

    let report = DriverRegistry::with_default_drivers()
        .discover(&DiscoveryRequest::new(home.path().to_path_buf()))
        .unwrap();
    let found = report
        .sessions
        .iter()
        .map(|session| session.harness)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        found,
        BTreeSet::from([
            Harness::Agy,
            Harness::ClaudeCode,
            Harness::Codex,
            Harness::Grok,
            Harness::OpenCode,
        ])
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);

    let schema_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/v0/session-record.schema.json");
    let schema: serde_json::Value =
        serde_json::from_slice(&fs::read(schema_path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for session in &report.sessions {
        let value = serde_json::to_value(session).unwrap();
        assert!(validator.is_valid(&value), "invalid session: {value}");
    }

    let report_schema_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/v0/session-discovery-report.schema.json");
    let report_schema: serde_json::Value =
        serde_json::from_slice(&fs::read(report_schema_path).unwrap()).unwrap();
    let report_validator = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(schema).unwrap(),
        )
        .build(&report_schema)
        .unwrap();
    let value = serde_json::to_value(&report).unwrap();
    assert!(report_validator.is_valid(&value), "invalid report: {value}");
}

#[test]
fn cwd_filter_is_applied_to_normalized_records() {
    let home = FixtureHome::new().unwrap();
    home.write(".grok/sessions/%2Fwork%2Fkeep/kept/summary.json", b"{}")
        .unwrap();
    home.write(".grok/sessions/%2Fwork%2Fdrop/dropped/summary.json", b"{}")
        .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.working_directory = Some("/work/keep".into());
    request.harnesses.insert(Harness::Grok);

    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "kept");
}

#[test]
fn claude_directory_keys_are_not_reported_as_working_directories() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".claude/projects/-Users-test-hyphenated-work/claude-session.jsonl",
        b"content is not inspected\n",
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::ClaudeCode);

    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert!(report.sessions[0].working_directory.is_none());
}

#[test]
fn malformed_codex_timestamps_are_warned_and_excluded() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-test.jsonl",
        br#"{"type":"session_meta","payload":{"id":"codex-session","timestamp":"not-a-time","cwd":"/work","cli_version":"0.151.0"}}
"#,
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Codex);

    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.sessions.is_empty());
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0]
        .message
        .contains("invalid RFC 3339 timestamp"));
    assert!(!report.warnings[0].message.contains("not-a-time"));
}

#[test]
fn empty_session_ids_are_warned_and_excluded_from_schema_valid_reports() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-empty.jsonl",
        br#"{"type":"session_meta","payload":{"id":"","timestamp":"2026-08-30T10:00:00Z","cwd":"/work","cli_version":"0.151.0"}}
"#,
    )
    .unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            INSERT INTO session_v2 VALUES (
                '', '/work/opencode', '1.18.23',
                1788084000000, 1788087600000
            );",
        )
        .unwrap();
    drop(connection);

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses = BTreeSet::from([Harness::Codex, Harness::OpenCode]);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();

    assert!(report.sessions.is_empty());
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|warning| warning.message.contains("session_id must not be empty"))
            .count(),
        2
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn control_characters_in_display_metadata_are_warned_and_excluded() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-control.jsonl",
        br#"{"type":"session_meta","payload":{"id":"codex\nsession","timestamp":"2026-08-30T10:00:00Z","cwd":"/work","cli_version":"0.151.0"}}
"#,
    )
    .unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            INSERT INTO session_v2 VALUES (
                'opencode-session', '/work
injected', '1.18.23', 1788084000000, 1788087600000
            );",
        )
        .unwrap();
    drop(connection);

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses = BTreeSet::from([Harness::Codex, Harness::OpenCode]);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();

    assert!(report.sessions.is_empty());
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|warning| warning.message.contains("contains control characters"))
            .count(),
        2
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn gets_one_exact_session_without_cross_harness_ambiguity() {
    let home = FixtureHome::new().unwrap();
    home.write(".grok/sessions/%2Fwork%2Fgrok/shared/summary.json", b"{}")
        .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-shared.jsonl",
        br#"{"type":"session_meta","payload":{"id":"shared","timestamp":"2026-08-30T10:00:00Z","cwd":"/work/codex","cli_version":"0.151.0"}}
"#,
    )
    .unwrap();

    let report = DriverRegistry::with_default_drivers()
        .get(
            &DiscoveryRequest::new(home.path().to_path_buf()),
            Harness::Codex,
            "shared",
        )
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].harness, Harness::Codex);
}

#[test]
fn searches_exact_markers_without_emitting_values_or_content() {
    let home = FixtureHome::new().unwrap();
    let exact = "EXAMPLE_ROLE=example-role";
    home.write(
        ".codex/sessions/2026/08/30/rollout-test.jsonl",
        format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"codex-session\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"cwd\":\"/work\",\"cli_version\":\"0.151.0\"}}}}\n{{\"private\":\"before {exact} after\"}}\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "role".to_owned(),
                exact: exact.to_owned(),
            }],
            limits: SearchLimits::default(),
        })
        .unwrap();

    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].marker_labels, ["role"]);
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains(exact));
    assert!(!serialized.contains("before"));

    let schema_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0");
    let session_schema: serde_json::Value =
        serde_json::from_slice(&fs::read(schema_root.join("session-record.schema.json")).unwrap())
            .unwrap();
    let discovery_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(schema_root.join("session-discovery-report.schema.json")).unwrap(),
    )
    .unwrap();
    let search_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(schema_root.join("identity-search-report.schema.json")).unwrap(),
    )
    .unwrap();
    let validator = jsonschema::options()
        .with_resources(
            [
                (
                    "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
                    jsonschema::Resource::from_contents(session_schema).unwrap(),
                ),
                (
                    "https://schemas.lanyte.dev/crowprims/v0/session-discovery-report.schema.json",
                    jsonschema::Resource::from_contents(discovery_schema).unwrap(),
                ),
            ]
            .into_iter(),
        )
        .build(&search_schema)
        .unwrap();
    let value = serde_json::to_value(&report).unwrap();
    assert!(validator.is_valid(&value), "invalid search report: {value}");
}

#[test]
fn searches_opencode_rows_with_a_per_session_byte_bound() {
    let home = FixtureHome::new().unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                data TEXT NOT NULL
            );
            INSERT INTO session_v2 VALUES (
                'opencode-session', '/work/opencode', '1.18.23',
                1788084000000, 1788087600000
            );
            INSERT INTO session_message VALUES (
                'message-1', 'opencode-session',
                'EXAMPLE_SCOPE=example'
            );",
        )
        .unwrap();
    drop(connection);

    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::OpenCode);
    let report = DriverRegistry::with_default_drivers()
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "scope".to_owned(),
                exact: "EXAMPLE_SCOPE=example".to_owned(),
            }],
            limits: SearchLimits {
                max_source_bytes: 1024,
                ..SearchLimits::default()
            },
        })
        .unwrap();
    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].marker_labels, ["scope"]);
}

#[test]
fn opencode_search_reaches_rows_after_the_first_1024() {
    let home = FixtureHome::new().unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let mut connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                data TEXT NOT NULL
            );
            INSERT INTO session_v2 VALUES (
                'opencode-session', '/work/opencode', '1.18.23',
                1788084000000, 1788087600000
            );",
        )
        .unwrap();
    let transaction = connection.transaction().unwrap();
    {
        let mut insert = transaction
            .prepare("INSERT INTO session_message VALUES (?1, 'opencode-session', ?2)")
            .unwrap();
        for index in 0..1025 {
            let data = if index == 1024 {
                "EXAMPLE_ROLE=late-match"
            } else {
                "no-match"
            };
            insert.execute((format!("message-{index}"), data)).unwrap();
        }
    }
    transaction.commit().unwrap();
    drop(connection);

    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::OpenCode);
    let report = DriverRegistry::with_default_drivers()
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "role".to_owned(),
                exact: "EXAMPLE_ROLE=late-match".to_owned(),
            }],
            limits: SearchLimits::default(),
        })
        .unwrap();
    assert_eq!(report.matches.len(), 1);
    assert!(!report.matches[0].scan_truncated);
    assert!(report.inconclusive.is_empty());
}

#[test]
fn opencode_exact_byte_limit_ignores_later_null_source_rows() {
    let home = FixtureHome::new().unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                data TEXT
            );
            INSERT INTO session_v2 VALUES (
                'opencode-session', '/work/opencode', '1.18.23',
                1788084000000, 1788087600000
            );
            INSERT INTO session_message VALUES (
                'message-1', 'opencode-session', 'mark'
            );
            INSERT INTO session_message VALUES (
                'message-2', 'opencode-session', NULL
            );",
        )
        .unwrap();
    drop(connection);

    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::OpenCode);
    let registry = DriverRegistry::with_default_drivers();
    let limits = SearchLimits {
        max_source_bytes: 4,
        ..SearchLimits::default()
    };

    let positive = registry
        .search_exact(&IdentitySearchRequest {
            discovery: discovery.clone(),
            markers: vec![IdentityMarker {
                label: "present".to_owned(),
                exact: "mark".to_owned(),
            }],
            limits,
        })
        .unwrap();
    assert_eq!(positive.matches.len(), 1);
    assert!(!positive.matches[0].scan_truncated);
    assert!(positive.inconclusive.is_empty());

    let negative = registry
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "absent".to_owned(),
                exact: "nope".to_owned(),
            }],
            limits,
        })
        .unwrap();
    assert!(negative.matches.is_empty());
    assert!(negative.inconclusive.is_empty());
}

#[test]
fn exact_session_limit_is_not_reported_as_truncation() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".grok/sessions/%2Fwork/only/summary.json",
        b"identity-marker",
    )
    .unwrap();
    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::Grok);
    let report = DriverRegistry::with_default_drivers()
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "identity".to_owned(),
                exact: "identity-marker".to_owned(),
            }],
            limits: SearchLimits {
                max_sessions: 1,
                ..SearchLimits::default()
            },
        })
        .unwrap();
    assert_eq!(report.matches.len(), 1);
    assert!(!report.sessions_truncated);
    assert!(report.matches[0]
        .session
        .source
        .locator
        .ends_with("summary.json"));
}

#[test]
fn over_limit_session_discovery_is_reported_as_truncation() {
    let home = FixtureHome::new().unwrap();
    home.write(".grok/sessions/%2Fwork/one/summary.json", b"marker")
        .unwrap();
    home.write(".grok/sessions/%2Fwork/two/summary.json", b"marker")
        .unwrap();
    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::Grok);
    let report = DriverRegistry::with_default_drivers()
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "identity".to_owned(),
                exact: "marker".to_owned(),
            }],
            limits: SearchLimits {
                max_sessions: 1,
                ..SearchLimits::default()
            },
        })
        .unwrap();
    assert!(report.sessions_truncated);
}

#[test]
fn truncated_negative_scans_are_structured_as_inconclusive() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-codex-session.jsonl",
        br#"{"type":"session_meta","payload":{"id":"codex-session","timestamp":"2026-08-30T10:00:00Z","cwd":"/work","cli_version":"0.151.0"}}
{"private":"a long value that does not contain the configured marker"}
"#,
    )
    .unwrap();
    let mut discovery = DiscoveryRequest::new(home.path().to_path_buf());
    discovery.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .search_exact(&IdentitySearchRequest {
            discovery,
            markers: vec![IdentityMarker {
                label: "absent".to_owned(),
                exact: "not-present".to_owned(),
            }],
            limits: SearchLimits {
                max_source_bytes: 32,
                ..SearchLimits::default()
            },
        })
        .unwrap();
    assert!(report.matches.is_empty());
    assert_eq!(report.inconclusive.len(), 1);
}

#[test]
fn overlong_harness_metadata_is_warned_and_excluded() {
    let home = FixtureHome::new().unwrap();
    let overlong_id = "x".repeat(257);
    home.write(
        ".codex/sessions/2026/08/30/rollout-overlong.jsonl",
        format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{overlong_id}\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"cwd\":\"/work\",\"cli_version\":\"0.151.0\"}}}}\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.sessions.is_empty());
    assert!(report.warnings[0].message.contains("session_id exceeds"));
}

#[test]
fn overlong_opencode_metadata_is_warned_and_excluded() {
    let home = FixtureHome::new().unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(&format!(
            "CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                version TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL
            );
            INSERT INTO session_v2 VALUES (
                'opencode-session', '/work', '{}',
                1788084000000, 1788087600000
            );",
            "v".repeat(129)
        ))
        .unwrap();
    drop(connection);
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::OpenCode);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.sessions.is_empty());
    assert!(report.warnings[0]
        .message
        .contains("harness_version exceeds"));
}

#[test]
fn oversized_codex_metadata_lines_are_bounded() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-large.jsonl",
        &vec![b'x'; 65_537],
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.sessions.is_empty());
    assert!(report.warnings[0].message.contains("exceeds 65536 bytes"));
}

#[cfg(unix)]
#[test]
fn symlinked_opencode_database_is_refused() {
    use std::os::unix::fs::symlink;

    let home = FixtureHome::new().unwrap();
    let target = home.write("database-target", b"not sqlite").unwrap();
    let link = home.path().join(".local/share/opencode/opencode.db");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink(target, &link).unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::OpenCode);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.sessions.is_empty());
    assert!(report.warnings[0].message.contains("refusing symlinked"));
}

#[test]
fn missing_source_roots_warn_source_missing_on_all_default_drivers() {
    let home = FixtureHome::new().unwrap();
    let report = DriverRegistry::with_default_drivers()
        .discover(&DiscoveryRequest::new(home.path().to_path_buf()))
        .unwrap();
    assert!(report.sessions.is_empty());
    assert_eq!(report.drivers.len(), 6);
    for id in [
        "grok-sqlite-v1",
        "agy-sqlite-v1",
        "claude-code-jsonl-v1",
        "codex-session-meta-v1",
        "grok-session-directory-v1",
        "opencode-sqlite-v2",
    ] {
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.driver == id && warning.code == WarningCode::SourceMissing),
            "expected a source_missing warning for {id}: {:?}",
            report.warnings
        );
        assert!(!driver_complete(&report, id));
    }
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn unreadable_codex_leaf_skips_the_leaf_and_keeps_its_sibling() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-good.jsonl",
        br#"{"type":"session_meta","payload":{"id":"codex-good","timestamp":"2026-08-30T10:00:00Z","cwd":"/work","cli_version":"0.151.0"}}
"#,
    )
    .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-bad.jsonl",
        b"this is not JSON and must not abort the driver\n",
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "codex-good");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.driver == "codex-session-meta-v1"
                && warning.code == WarningCode::SourceUnreadable),
        "expected a per-leaf source_unreadable warning: {:?}",
        report.warnings
    );
    // A stable tree raises no stability or partial-enumeration warnings.
    assert!(
        report.warnings.iter().all(|warning| !matches!(
            warning.code,
            WarningCode::SourceChangedDuringRead | WarningCode::SourcePartiallyEnumerated
        )),
        "no spurious stability warnings: {:?}",
        report.warnings
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn opencode_invalid_epochs_are_excluded_with_warning() {
    let home = FixtureHome::new().unwrap();
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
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
                ('opencode-good', '/work/good', '1.18.23', 1788084000000, 1788087600000),
                ('opencode-overflow', '/work/bad', '1.18.23', 9223372036854775807, 1788087600000),
                ('opencode-negative', '/work/bad', '1.18.23', 1788084000000, -5),
                ('opencode-zero', '/work/bad', '1.18.23', 1788084000000, 0);",
        )
        .unwrap();
    drop(connection);
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::OpenCode);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "opencode-good");
    // Emitted OpenCode records never carry a silently nulled epoch.
    for session in &report.sessions {
        assert!(session.created_at.is_some(), "{session:?}");
        assert!(session.updated_at.is_some(), "{session:?}");
    }
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|warning| warning.code == WarningCode::RecordExcludedInvalidTimestamp)
            .count(),
        3
    );
    // Raw epoch values only ever appear inside timestamp warnings.
    for warning in &report.warnings {
        if warning.message.contains("9223372036854775807") {
            assert_eq!(
                warning.code,
                WarningCode::RecordExcludedInvalidTimestamp,
                "{warning:?}"
            );
        }
    }
    assert_discovery_report_schema_valid(&report);
}

fn codex_rollout(id: &str, cwd: &str) -> Vec<u8> {
    format!(
        "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"cwd\":\"{cwd}\",\"cli_version\":\"0.151.0\"}}}}\n"
    )
    .into_bytes()
}

#[test]
fn cwd_dotdot_traversal_is_excluded_and_lookalikes_rejected() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-traversal.jsonl",
        &codex_rollout("codex-traversal", "/work/../evil"),
    )
    .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-lookalike.jsonl",
        &codex_rollout("codex-lookalike", "/work-evil"),
    )
    .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-normalized.jsonl",
        &codex_rollout("codex-normalized", "/work/sub/.."),
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.working_directory = Some("/work".into());
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    let found: Vec<_> = report
        .sessions
        .iter()
        .map(|session| session.session_id.as_str())
        .collect();
    assert_eq!(found, ["codex-normalized"]);
    assert_discovery_report_schema_valid(&report);
}

#[cfg(unix)]
#[test]
fn symlink_cwd_is_matched_lexically_without_resolution() {
    use std::os::unix::fs::symlink;

    let home = FixtureHome::new().unwrap();
    let real = home.path().join("realdir");
    fs::create_dir(&real).unwrap();
    symlink(&real, home.path().join("linkdir")).unwrap();
    let link_cwd = home.path().join("linkdir/proj");
    home.write(
        ".codex/sessions/2026/08/30/rollout-link.jsonl",
        &codex_rollout("codex-link", link_cwd.to_str().unwrap()),
    )
    .unwrap();

    // Lexical filter through the link matches: the link is never resolved.
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.working_directory = Some(home.path().join("linkdir"));
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);

    // The resolved target does not match: resolution never happens.
    let mut resolved = DiscoveryRequest::new(home.path().to_path_buf());
    resolved.working_directory = Some(real);
    resolved.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&resolved)
        .unwrap();
    assert!(report.sessions.is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_codex_leaf_is_refused_without_reading_the_target() {
    use std::os::unix::fs::symlink;

    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-real.jsonl",
        &codex_rollout("codex-target-bytes", "/work"),
    )
    .unwrap();
    // Swap one leaf for a symlink to the real rollout: the target's session
    // must not surface a second time through the link.
    let link = home
        .path()
        .join(".codex/sessions/2026/08/30/rollout-link.jsonl");
    symlink(
        home.path()
            .join(".codex/sessions/2026/08/30/rollout-real.jsonl"),
        &link,
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "codex-target-bytes");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.driver == "codex-session-meta-v1"
                && warning.code == WarningCode::SourceRefusedUnsafe),
        "expected a symlink refusal: {:?}",
        report.warnings
    );
    assert_discovery_report_schema_valid(&report);
}

#[cfg(unix)]
#[test]
fn escaping_symlink_is_skipped_with_a_partial_enumeration_warning() {
    use std::os::unix::fs::symlink;

    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-real.jsonl",
        &codex_rollout("codex-real", "/work"),
    )
    .unwrap();
    symlink(
        "/definitely/not/under/the/walker/root",
        home.path()
            .join(".codex/sessions/2026/08/30/rollout-escape.jsonl"),
    )
    .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Codex);
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.driver == "codex-session-meta-v1"
                && warning.code == WarningCode::SourcePartiallyEnumerated),
        "expected an escaping-link warning: {:?}",
        report.warnings
    );
    assert_discovery_report_schema_valid(&report);
}

use crowprims_sessions::{
    Compatibility, DriverContext, DriverDescriptor, DriverOutput, SearchDriverOutput,
    SessionDriver, SessionProvenance, SessionRecord, SessionSource, SourceKind,
    SESSION_RECORD_CONTRACT,
};
use std::sync::{Arc, Mutex};

struct ProbeHandles {
    seen_bounds: Arc<Mutex<Vec<usize>>>,
    calls: Arc<Mutex<usize>>,
}

/// Test-only driver that records the session bound it was given and yields
/// up to `yield_count` canned records, truncating honestly like a real
/// driver. Proves what the second driver saw, not just the final pool.
struct ProbeDriver {
    id: &'static str,
    yield_count: usize,
    /// Extra inspected-but-not-yielded candidates (excluded, warned,
    /// duplicate). Reported `examined` is yielded plus extra.
    extra_examined: usize,
    seen_bounds: Arc<Mutex<Vec<usize>>>,
    calls: Arc<Mutex<usize>>,
}

impl ProbeDriver {
    fn new(id: &'static str, yield_count: usize) -> (Self, ProbeHandles) {
        Self::with_examined(id, yield_count, 0)
    }

    fn with_examined(
        id: &'static str,
        yield_count: usize,
        extra_examined: usize,
    ) -> (Self, ProbeHandles) {
        let seen_bounds = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(Mutex::new(0usize));
        (
            Self {
                id,
                yield_count,
                extra_examined,
                seen_bounds: Arc::clone(&seen_bounds),
                calls: Arc::clone(&calls),
            },
            ProbeHandles { seen_bounds, calls },
        )
    }

    fn record(&self, index: usize) -> SessionRecord {
        SessionRecord {
            contract: SESSION_RECORD_CONTRACT,
            driver: self.id,
            harness: Harness::Codex,
            session_id: format!("{}-session-{index}", self.id),
            harness_version: None,
            working_directory: None,
            created_at: None,
            updated_at: None,
            provenance: SessionProvenance {
                working_directory: None,
                created_at: None,
                updated_at: None,
            },
            source: SessionSource {
                kind: SourceKind::Jsonl,
                locator: format!("{}-{index}.jsonl", self.id).into(),
            },
            compatibility: Compatibility::UnknownVersion,
            observed_live: false,
            pid: None,
        }
    }
}

impl SessionDriver for ProbeDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: self.id,
            harness: Harness::Codex,
            driver_version: "0",
            source_format: "probe",
            tested_harness_versions: "probe",
            priority: 50,
        }
    }

    fn discover(
        &self,
        context: &DriverContext<'_>,
    ) -> Result<DriverOutput, crowprims_sessions::DriverError> {
        let bound = context.request.max_sessions;
        *self.calls.lock().unwrap() += 1;
        self.seen_bounds.lock().unwrap().push(bound);
        let take = self.yield_count.min(bound);
        Ok(DriverOutput {
            sessions: (0..take).map(|index| self.record(index)).collect(),
            warnings: Vec::new(),
            truncated: self.yield_count > bound,
            examined: take + self.extra_examined,
        })
    }

    fn search_exact(
        &self,
        _context: &DriverContext<'_>,
        _sessions: &[SessionRecord],
        _markers: &[IdentityMarker],
        _limits: SearchLimits,
    ) -> Result<SearchDriverOutput, crowprims_sessions::DriverError> {
        Ok(SearchDriverOutput::default())
    }
}

#[test]
fn exhausted_budget_skips_later_drivers_with_truncation_set() {
    let home = FixtureHome::new().unwrap();
    let mut registry = crowprims_sessions::DriverRegistry::new();
    let (first, first_handles) = ProbeDriver::new("probe-first-v1", 5);
    let (second, second_handles) = ProbeDriver::new("probe-second-v1", 5);
    let first_bounds = first_handles.seen_bounds;
    let second_calls = second_handles.calls;
    registry.register(first);
    registry.register(second);
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.max_sessions = 3;
    let report = registry.discover(&request).unwrap();
    // First driver sees the full caller bound and fills it.
    assert_eq!(*first_bounds.lock().unwrap(), vec![3]);
    // Second driver never runs once the bound is filled.
    assert_eq!(*second_calls.lock().unwrap(), 0);
    assert_eq!(report.sessions.len(), 3);
    assert!(report.sessions_truncated);
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn later_drivers_see_only_the_remaining_budget() {
    let home = FixtureHome::new().unwrap();
    let mut registry = crowprims_sessions::DriverRegistry::new();
    let (first, _) = ProbeDriver::new("probe-first-v1", 1);
    let (second, second_handles) = ProbeDriver::new("probe-second-v1", 5);
    let second_bounds = second_handles.seen_bounds;
    registry.register(first);
    registry.register(second);
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.max_sessions = 3;
    let report = registry.discover(&request).unwrap();
    // First yields 1 of 3; second sees bound 2 and truncates honestly.
    assert_eq!(*second_bounds.lock().unwrap(), vec![2]);
    assert_eq!(report.sessions.len(), 3);
    assert!(report.sessions_truncated);
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn examined_without_yield_still_constrains_later_drivers() {
    let home = FixtureHome::new().unwrap();
    let mut registry = crowprims_sessions::DriverRegistry::new();
    // First driver inspects 5 candidates and yields none of them.
    let (first, _) = ProbeDriver::with_examined("probe-first-v1", 0, 5);
    let (second, second_handles) = ProbeDriver::new("probe-second-v1", 5);
    let second_calls = second_handles.calls;
    registry.register(first);
    registry.register(second);
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.max_sessions = 3;
    let report = registry.discover(&request).unwrap();
    // Examination debits the work budget exactly like yielded output: the
    // second driver never runs once 5 examined consumed a budget of 3.
    assert_eq!(*second_calls.lock().unwrap(), 0);
    assert!(report.sessions.is_empty());
    assert!(report.sessions_truncated);
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn file_enumeration_stops_at_the_bound() {
    let home = FixtureHome::new().unwrap();
    for index in 0..10 {
        home.write(
            format!(".codex/sessions/2026/08/30/rollout-bad-{index}.jsonl"),
            b"this is not JSON and must not consume later drivers\n",
        )
        .unwrap();
    }
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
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
                ('opencode-bad-one', '/work/bad', '1.18.23', 9223372036854775807, 1788087600000),
                ('opencode-bad-two', '/work/bad', '1.18.23', 1788084000000, -5),
                ('opencode-bad-three', '/work/bad', '1.18.23', 1788084000000, 0);",
        )
        .unwrap();
    drop(connection);
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses = BTreeSet::from([Harness::Codex, Harness::OpenCode]);
    request.max_sessions = 10;
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    // Codex examines exactly its bound of 10 corrupt leaves and yields
    // nothing; the 10 examined debit the whole budget, so OpenCode never
    // runs and its 3 bad rows never even warn.
    assert!(report.sessions.is_empty());
    assert_eq!(report.warnings.len(), 10);
    assert!(
        report
            .warnings
            .iter()
            .all(|warning| warning.driver == "codex-session-meta-v1"),
        "no later driver may warn: {:?}",
        report.warnings
    );
    assert!(!report.warnings_truncated);
    assert!(report.sessions_truncated);
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn warning_overflow_is_capped_with_an_explicit_flag() {
    let home = FixtureHome::new().unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.max_sessions = 1;
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    // Four missing roots warn, but the caller bound keeps one: the cut is
    // reported by the flag, never by a warning code.
    assert!(report.sessions.is_empty());
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings_truncated);
    assert!(!report.sessions_truncated);
    assert!(
        report
            .warnings
            .iter()
            .all(|warning| warning.code != WarningCode::SourcePartiallyEnumerated),
        "the cap is a flag, not a code: {:?}",
        report.warnings
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn two_driver_census_caps_the_second_driver_yield() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-one.jsonl",
        &codex_rollout("codex-one", "/work"),
    )
    .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-two.jsonl",
        &codex_rollout("codex-two", "/work"),
    )
    .unwrap();
    home.write(".grok/sessions/%2Fwork%2Fone/one/summary.json", b"{}")
        .unwrap();
    home.write(".grok/sessions/%2Fwork%2Ftwo/two/summary.json", b"{}")
        .unwrap();
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses = BTreeSet::from([Harness::Codex, Harness::Grok]);
    request.max_sessions = 3;
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    let codex = report
        .sessions
        .iter()
        .filter(|session| session.harness == Harness::Codex)
        .count();
    let grok = report
        .sessions
        .iter()
        .filter(|session| session.harness == Harness::Grok)
        .count();
    // Codex fills 2 of 3; Grok sees the remaining 1, not its full yield.
    assert_eq!(codex, 2);
    assert_eq!(grok, 1);
    assert!(report.sessions_truncated);
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn exact_lookup_runs_every_driver_without_truncation() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-codex-target.jsonl",
        &codex_rollout("codex-target", "/work"),
    )
    .unwrap();
    home.write(".grok/sessions/%2Fwork%2Fother/other/summary.json", b"{}")
        .unwrap();
    // Targeted lookup with the tightest bound: no driver is skipped, so no
    // truncation flag may be set for the drivers that ran clean.
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses = BTreeSet::from([Harness::Codex, Harness::Grok]);
    request.session_id = Some("codex-target".to_owned());
    request.max_sessions = 1;
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "codex-target");
    assert!(!report.sessions_truncated);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn exact_lookup_honors_the_caller_bound_with_an_honest_miss() {
    let home = FixtureHome::new().unwrap();
    for index in 0..5 {
        let id = format!("target-{index:02}");
        home.write(
            format!(".codex/sessions/2026/08/30/rollout-{id}.jsonl"),
            &codex_rollout(&id, "/work"),
        )
        .unwrap();
    }
    // A bound covering the tree finds the target cleanly.
    let mut hit = DiscoveryRequest::new(home.path().to_path_buf());
    hit.harnesses = BTreeSet::from([Harness::Codex]);
    hit.session_id = Some("target-00".to_owned());
    hit.max_sessions = 10;
    let report = DriverRegistry::with_default_drivers()
        .discover(&hit)
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "target-00");
    assert!(
        !report.sessions_truncated,
        "5 files are under a bound of 10: {:?}",
        report.warnings
    );
    // The same target beyond a tight bound is an honest miss, never an
    // unbounded walk and never a clean negative: the caller bound caps
    // enumeration for exact lookups exactly as it does for the census.
    let mut miss = DiscoveryRequest::new(home.path().to_path_buf());
    miss.harnesses = BTreeSet::from([Harness::Codex]);
    miss.session_id = Some("target-00".to_owned());
    miss.max_sessions = 1;
    let report = DriverRegistry::with_default_drivers()
        .discover(&miss)
        .unwrap();
    assert!(
        report.sessions.len() <= 1,
        "at most the requested pair: {:?}",
        report.sessions
    );
    if report.sessions.is_empty() {
        assert!(
            report.sessions_truncated,
            "beyond-bound miss must report truncation: {:?}",
            report.warnings
        );
    }
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn census_exact_boundary_is_honest_on_the_public_path() {
    let home = FixtureHome::new().unwrap();
    for index in 0..3 {
        let id = format!("boundary-{index:02}");
        home.write(
            format!(".codex/sessions/2026/08/30/rollout-{id}.jsonl"),
            &codex_rollout(&id, "/work"),
        )
        .unwrap();
    }
    // Exactly N matches on bound N: complete, no truncation.
    let mut exact = DiscoveryRequest::new(home.path().to_path_buf());
    exact.harnesses = BTreeSet::from([Harness::Codex]);
    exact.max_sessions = 3;
    let report = DriverRegistry::with_default_drivers()
        .discover(&exact)
        .unwrap();
    assert_eq!(report.sessions.len(), 3);
    assert!(
        !report.sessions_truncated,
        "N/N must stay complete: {:?}",
        report.warnings
    );
    // N+1 matches on bound N: the first N in driver order, honest truncation.
    home.write(
        ".codex/sessions/2026/08/30/rollout-boundary-03.jsonl",
        &codex_rollout("boundary-03", "/work"),
    )
    .unwrap();
    let mut over = DiscoveryRequest::new(home.path().to_path_buf());
    over.harnesses = BTreeSet::from([Harness::Codex]);
    over.max_sessions = 3;
    let report = DriverRegistry::with_default_drivers()
        .discover(&over)
        .unwrap();
    assert_eq!(report.sessions.len(), 3);
    assert!(
        report.sessions_truncated,
        "N+1/N must report truncation: {:?}",
        report.sessions
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn exact_miss_is_clean_when_the_tree_is_fully_examined() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-present.jsonl",
        &codex_rollout("present", "/work"),
    )
    .unwrap();
    // Small tree under both the caller bound and the 10,000-file exact
    // ceiling: a miss is a complete negative, not truncation.
    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses = BTreeSet::from([Harness::Codex]);
    request.session_id = Some("absent".to_owned());
    request.max_sessions = 1;
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.sessions.is_empty());
    assert!(
        !report.sessions_truncated,
        "fully examined miss must not claim truncation: {:?}",
        report.warnings
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn illegal_session_bounds_fail_closed_without_truncation_signals() {
    use crowprims_sessions::DiscoveryRequestError;

    let home = FixtureHome::new().unwrap();
    for max_sessions in [0, 10_001, 20_000, usize::MAX] {
        let mut request = DiscoveryRequest::new(home.path().to_path_buf());
        request.harnesses.insert(Harness::Codex);
        request.max_sessions = max_sessions;
        // No clamp, no source warning, no sessions_truncated: a closed error.
        assert!(matches!(
            DriverRegistry::with_default_drivers().discover(&request),
            Err(DiscoveryRequestError::InvalidMaxSessions)
        ));
    }
    for max_sessions in [1, 1000, 10_000] {
        let mut request = DiscoveryRequest::new(home.path().to_path_buf());
        request.harnesses.insert(Harness::Codex);
        request.max_sessions = max_sessions;
        let report = DriverRegistry::with_default_drivers()
            .discover(&request)
            .unwrap();
        // Legal bounds behave normally: the empty home reports the missing
        // Codex root, never truncation.
        assert!(!report.sessions_truncated);
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(report.warnings[0].code, WarningCode::SourceMissing);
    }
}

#[test]
fn claude_code_extracts_header_cwd_and_prunes_unrelated_project_slugs() {
    use crowprims_sessions::MetadataProvenance;

    let home = FixtureHome::new().unwrap();
    home.write(
        ".claude/projects/-work-target/claude-keep.jsonl",
        br#"{"type":"user","cwd":"/work/target","version":"2.1.334","timestamp":"2026-12-10T17:00:00Z","message":{"content":"NEVER_EMITTED"}}
"#,
    )
    .unwrap();
    home.write(
        ".claude/projects/-work-target-sub/claude-sub.jsonl",
        br#"{"type":"user","cwd":"/work/target/sub","version":"2.1.334","timestamp":"2026-12-10T17:02:00Z"}
"#,
    )
    .unwrap();
    // Same slug prefix lookalike (`/work-target-evil` -> `-work-target-evil`),
    // rejected by exact lexical `cwd_contains` after header parse.
    home.write(
        ".claude/projects/-work-target-evil/claude-lookalike.jsonl",
        br#"{"type":"user","cwd":"/work/target-evil","version":"2.1.334","timestamp":"2026-12-10T17:03:00Z"}
"#,
    )
    .unwrap();
    // Unrelated project slug carrying an invalid timestamp that WOULD warn if
    // its `.jsonl` leaf were ever opened: forward-slug pruning must skip this
    // directory at depth 1 with zero warnings.
    home.write(
        ".claude/projects/-unrelated-other/claude-poison.jsonl",
        br#"{"type":"user","cwd":"/unrelated/other","timestamp":"not-a-timestamp"}
"#,
    )
    .unwrap();

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::ClaudeCode);
    request.working_directory = Some("/work/target".into());
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();

    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(!report.sessions_truncated);
    let ids: BTreeSet<_> = report
        .sessions
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert_eq!(ids, BTreeSet::from(["claude-keep", "claude-sub"]));
    for session in &report.sessions {
        assert_eq!(session.harness_version.as_deref(), Some("2.1.334"));
        assert_eq!(
            session.provenance.working_directory,
            Some(MetadataProvenance::HarnessMetadata)
        );
        assert_eq!(
            session.provenance.created_at,
            Some(MetadataProvenance::HarnessMetadata)
        );
    }
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("NEVER_EMITTED"));
    assert_discovery_report_schema_valid(&report);
}

#[test]
#[allow(clippy::too_many_lines)]
fn filter_pushdown_prevents_large_historical_stores_from_starving_later_drivers() {
    use std::fs::{File, FileTimes};
    use std::time::{Duration, SystemTime};

    let home = FixtureHome::new().unwrap();
    let old_mtime =
        FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let recent_mtime =
        FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_500_000));

    // 800 Claude sessions across unrelated project slugs + old mtimes.
    for i in 0..800 {
        let p = home
            .write(
                format!(
                    ".claude/projects/-other-proj-{idx}/c-{i:04}.jsonl",
                    idx = i % 20
                ),
                br#"{"cwd":"/other/proj","version":"2.1.241","timestamp":"2026-01-01T00:00:00Z"}"#,
            )
            .unwrap();
        let file_times = if i % 2 == 0 { old_mtime } else { recent_mtime };
        File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_times(file_times)
            .unwrap();
    }
    // 800 Codex sessions (400 old mtime, 400 recent mtime but different cwd).
    for i in 0..800 {
        let p = home
            .write(
                format!(".codex/sessions/2026/12/01/rollout-noise-{i:04}.jsonl"),
                &codex_rollout(&format!("codex-noise-{i:04}"), "/other/codex"),
            )
            .unwrap();
        let file_times = if i < 400 { old_mtime } else { recent_mtime };
        File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_times(file_times)
            .unwrap();
    }

    // Matching sessions across all four harnesses!
    let claude_hit = home
        .write(
            ".claude/projects/-work-3leaps/claude-hit.jsonl",
            br#"{"cwd":"/work/3leaps","version":"2.1.334","timestamp":"2026-12-10T17:00:00Z"}"#,
        )
        .unwrap();
    File::options()
        .write(true)
        .open(claude_hit)
        .unwrap()
        .set_times(recent_mtime)
        .unwrap();

    let codex_hit = home
        .write(
            ".codex/sessions/2026/12/10/rollout-codex-hit.jsonl",
            &codex_rollout("codex-hit", "/work/3leaps/crucible"),
        )
        .unwrap();
    File::options()
        .write(true)
        .open(codex_hit)
        .unwrap()
        .set_times(recent_mtime)
        .unwrap();

    // Grok 2.x SQLite matching session (+ 50 non-matching sessions in data.sqlite).
    let ah_root = home.path().join(".grok/agent-host");
    fs::create_dir_all(ah_root.join("sessions/grok2-hit")).unwrap();
    let c_grok_data = Connection::open(ah_root.join("data.sqlite")).unwrap();
    c_grok_data
        .execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
        .unwrap();
    for i in 0..50 {
        c_grok_data
            .execute(
                "INSERT INTO ItemTable VALUES (?1, '{\"workspacePaths\":[\"/other/grok\"]}')",
                [format!("agentHostDaemon:execConfig:grok-noise-{i:03}")],
            )
            .unwrap();
    }
    c_grok_data
        .execute(
            "INSERT INTO ItemTable VALUES ('agentHostDaemon:execConfig:grok2-hit', '{\"workspacePaths\":[\"/work/3leaps\"]}')",
            [],
        )
        .unwrap();
    drop(c_grok_data);
    let c_grok_sess = Connection::open(ah_root.join("sessions/grok2-hit/session.sqlite")).unwrap();
    c_grok_sess
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES ('agentHost:sessionManifest', '{\"sessionId\":\"grok2-hit\",\"createdAtMs\":1797500000000}');
             INSERT INTO ItemTable VALUES ('agentHost:listingProjection', '{\"title\":\"ignore\",\"updatedAtMs\":1797500100000}');",
        )
        .unwrap();
    drop(c_grok_sess);

    // OpenCode matching session (+ 200 non-matching rows in opencode.db).
    let oc_db = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&oc_db).unwrap();
    let c_oc = Connection::open(&oc_db).unwrap();
    c_oc.execute_batch(
        "CREATE TABLE session_v2 (
            id TEXT PRIMARY KEY,
            directory TEXT NOT NULL,
            version TEXT NOT NULL,
            time_created INTEGER NOT NULL,
            time_updated INTEGER NOT NULL
        );",
    )
    .unwrap();
    for i in 0..200 {
        c_oc.execute(
            "INSERT INTO session_v2 VALUES (?1, '/other/opencode', '1.18.23', 1797500000000, 1797500000000)",
            [format!("oc-noise-{i:03}")],
        )
        .unwrap();
    }
    c_oc.execute(
        "INSERT INTO session_v2 VALUES ('opencode-hit', '/work/3leaps', '1.18.23', 1797500000000, 1797500200000)",
        [],
    )
    .unwrap();
    drop(c_oc);

    // Agy matching session (+ 50 non-matching sessions in conversation_summaries.db).
    let agy_root = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_root).unwrap();
    let c_agy = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
    c_agy
        .execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                workspace_uris TEXT NOT NULL,
                last_modified_time DATETIME NOT NULL,
                nesting_depth INTEGER NOT NULL DEFAULT 0,
                parent_conversation_id TEXT NOT NULL DEFAULT '',
                raw_summary BLOB
            );",
        )
        .unwrap();
    for i in 0..50 {
        c_agy
            .execute(
                "INSERT INTO conversation_summaries VALUES (?1, '[\"file:///other/agy\"]', '2026-12-16 10:00:00+00:00', 0, '', NULL)",
                [format!("agy-noise-{i:03}")],
            )
            .unwrap();
    }
    c_agy
        .execute(
            "INSERT INTO conversation_summaries VALUES ('agy-hit', '[\"file:///work/3leaps\"]', '2026-12-18 12:00:00+00:00', 0, '', NULL)",
            [],
        )
        .unwrap();
    drop(c_agy);

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.working_directory = Some("/work/3leaps".into());
    request.modified_since =
        Some(time::OffsetDateTime::from_unix_timestamp(1_797_400_000).unwrap());
    request.max_sessions = 100;

    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();

    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(
        !report.sessions_truncated,
        "1,850 non-matching sessions must not truncate or starve at max_sessions=100"
    );
    let ids: BTreeSet<_> = report
        .sessions
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert_eq!(
        ids,
        BTreeSet::from([
            "agy-hit",
            "claude-hit",
            "codex-hit",
            "grok2-hit",
            "opencode-hit",
        ])
    );
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn grok_sqlite_and_legacy_session_dir_coexist_and_deduplicate_by_priority() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".grok/sessions/%2Fwork%2Flegacy/shared-grok/summary.json",
        b"{}",
    )
    .unwrap();
    home.write(
        ".grok/sessions/%2Fwork%2Flegacy/legacy-only/summary.json",
        b"ROLE_MARKER=legacy-grok",
    )
    .unwrap();

    let ah_root = home.path().join(".grok/agent-host");
    fs::create_dir_all(ah_root.join("sessions/shared-grok")).unwrap();
    let c_data = Connection::open(ah_root.join("data.sqlite")).unwrap();
    c_data
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:shared-grok',
                 '{\"workspacePaths\":[\"/work/modern\"]}'
             );",
        )
        .unwrap();
    drop(c_data);
    let c_sess = Connection::open(ah_root.join("sessions/shared-grok/session.sqlite")).unwrap();
    c_sess
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
             INSERT INTO ItemTable VALUES (
                 'agentHost:sessionManifest',
                 '{\"sessionId\":\"shared-grok\",\"createdAtMs\":1788084000000}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHost:listingProjection',
                 '{\"title\":\"secret-title\",\"updatedAtMs\":1788087600000}'
             );
             INSERT INTO cursorDiskKV VALUES ('turn:1', 'ROLE_MARKER=modern-grok');",
        )
        .unwrap();
    drop(c_sess);

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Grok);
    let registry = DriverRegistry::with_default_drivers();
    let report = registry.discover(&request).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(report.sessions.len(), 2);

    let shared = report
        .sessions
        .iter()
        .find(|s| s.session_id == "shared-grok")
        .unwrap();
    assert_eq!(shared.driver, "grok-sqlite-v1");
    assert_eq!(
        shared.working_directory.as_deref(),
        Some(std::path::Path::new("/work/modern"))
    );
    let legacy = report
        .sessions
        .iter()
        .find(|s| s.session_id == "legacy-only")
        .unwrap();
    assert_eq!(legacy.driver, "grok-session-directory-v1");

    // Both SQLite (Grok 2.x) and JSON (Grok 1.x) sources support content-free exact marker search!
    let search = registry
        .search_exact(&IdentitySearchRequest {
            discovery: request,
            markers: vec![
                IdentityMarker {
                    label: "modern".to_owned(),
                    exact: "ROLE_MARKER=modern-grok".to_owned(),
                },
                IdentityMarker {
                    label: "legacy".to_owned(),
                    exact: "ROLE_MARKER=legacy-grok".to_owned(),
                },
            ],
            limits: SearchLimits::default(),
        })
        .unwrap();
    assert_eq!(search.matches.len(), 2);
    let serialized = serde_json::to_string(&search).unwrap();
    assert!(!serialized.contains("ROLE_MARKER="));
    assert!(!serialized.contains("secret-title"));
    assert_discovery_report_schema_valid(&report);
}

#[test]
fn single_grok_root_emits_no_spurious_source_missing_from_sibling_driver() {
    let legacy_home = FixtureHome::new().unwrap();
    legacy_home
        .write(".grok/sessions/%2Fwork%2Fone/legacy-1/summary.json", b"{}")
        .unwrap();
    let mut legacy_request = DiscoveryRequest::new(legacy_home.path().to_path_buf());
    legacy_request.harnesses.insert(Harness::Grok);
    let legacy_report = DriverRegistry::with_default_drivers()
        .discover(&legacy_request)
        .unwrap();
    assert!(
        legacy_report.warnings.is_empty(),
        "{:?}",
        legacy_report.warnings
    );
    assert_eq!(legacy_report.sessions.len(), 1);
    assert_eq!(
        legacy_report.sessions[0].driver,
        "grok-session-directory-v1"
    );

    let modern_home = FixtureHome::new().unwrap();
    let ah_root = modern_home.path().join(".grok/agent-host");
    fs::create_dir_all(&ah_root).unwrap();
    let conn = Connection::open(ah_root.join("data.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
         INSERT INTO ItemTable VALUES (
             'agentHostDaemon:execConfig:modern-1',
             '{\"workspacePaths\":[\"/work/modern\"]}'
         );",
    )
    .unwrap();
    drop(conn);
    let mut modern_request = DiscoveryRequest::new(modern_home.path().to_path_buf());
    modern_request.harnesses.insert(Harness::Grok);
    let modern_report = DriverRegistry::with_default_drivers()
        .discover(&modern_request)
        .unwrap();
    assert!(
        modern_report.warnings.is_empty(),
        "{:?}",
        modern_report.warnings
    );
    assert_eq!(modern_report.sessions.len(), 1);
    assert_eq!(modern_report.sessions[0].driver, "grok-sqlite-v1");
}

#[test]
fn claude_lossy_forward_slug_collision_verifies_header_cwd() {
    let home = FixtureHome::new().unwrap();
    // Both `/work/foo` and `/work-foo` encode to `-work-foo` in Claude's project slug.
    home.write(
        ".claude/projects/-work-foo/keep-slash.jsonl",
        b"{\"type\":\"user\",\"cwd\":\"/work/foo\",\"version\":\"2.1.241\",\"timestamp\":\"2026-08-30T10:00:00Z\"}\n",
    )
    .unwrap();
    home.write(
        ".claude/projects/-work-foo/drop-dash.jsonl",
        b"{\"type\":\"user\",\"cwd\":\"/work-foo\",\"version\":\"2.1.241\",\"timestamp\":\"2026-08-30T10:01:00Z\"}\n",
    )
    .unwrap();

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::ClaudeCode);
    request.working_directory = Some(std::path::PathBuf::from("/work/foo"));
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "keep-slash");
}

#[test]
fn wal_newer_than_base_db_satisfies_modified_since() {
    let home = FixtureHome::new().unwrap();
    let db_path = home.path().join(".local/share/opencode/opencode.db");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let writer = Connection::open(&db_path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE session_v2 (
                 id TEXT PRIMARY KEY,
                 directory TEXT NOT NULL,
                 version TEXT NOT NULL,
                 time_created INTEGER NOT NULL,
                 time_updated INTEGER NOT NULL
             );",
        )
        .unwrap();
    let old_time = std::fs::FileTimes::new()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&db_path)
        .unwrap()
        .set_times(old_time)
        .unwrap();

    let now_ms =
        i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap();
    writer
        .execute(
            "INSERT INTO session_v2 VALUES ('wal-fresh', '/work/wal', '1.18.0', ?1, ?1)",
            rusqlite::params![now_ms],
        )
        .unwrap();

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::OpenCode);
    request.modified_since = Some(time::OffsetDateTime::now_utc() - time::Duration::hours(1));
    let report = DriverRegistry::with_default_drivers()
        .discover(&request)
        .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "wal-fresh");
    drop(writer);
}

#[test]
#[allow(clippy::too_many_lines)]
fn agy_fallback_conversation_db_search_and_symlink_refusal_work_end_to_end() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join(".gemini/antigravity-cli");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    // Build a CortexTrajectoryMetadata protobuf in conversations/agy-fb-1.db:
    // field 2 (Timestamp created_at: field 1 = 1788084000), field 7 (workspace_uris = "file:///work/agy-fb").
    let mut ts_msg = Vec::new();
    ts_msg.push(0x08); // field 1, varint
    let mut sec = 1_788_084_000_u64;
    loop {
        let mut b = u8::try_from(sec & 0x7f).unwrap();
        sec >>= 7;
        if sec != 0 {
            b |= 0x80;
        }
        ts_msg.push(b);
        if sec == 0 {
            break;
        }
    }
    let uri = b"file:///work/agy-fb";
    let mut meta_blob = Vec::new();
    meta_blob.push((2 << 3) | 2);
    meta_blob.push(u8::try_from(ts_msg.len()).unwrap());
    meta_blob.extend_from_slice(&ts_msg);
    meta_blob.push((7 << 3) | 2);
    meta_blob.push(u8::try_from(uri.len()).unwrap());
    meta_blob.extend_from_slice(uri);

    let conv_db = conv_dir.join("agy-fb-1.db");
    let conn = Connection::open(&conv_db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);
         CREATE TABLE steps (step_index INTEGER PRIMARY KEY, step_payload BLOB);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
        rusqlite::params![meta_blob],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO steps VALUES (1, ?1)",
        rusqlite::params![b"prefix AGY_EXACT_ROLE=agy-worker suffix".as_slice()],
    )
    .unwrap();
    drop(conn);

    // Also create a subagent conversation DB (field 17 nesting_depth = 1, wire tag 136 -> [0x88, 0x01]) that must be excluded.
    let mut sub_blob = meta_blob.clone();
    sub_blob.extend_from_slice(&[0x88, 0x01, 0x01]);
    let sub_conn = Connection::open(conv_dir.join("agy-sub-1.db")).unwrap();
    sub_conn
        .execute_batch("CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);")
        .unwrap();
    sub_conn
        .execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![sub_blob],
        )
        .unwrap();
    drop(sub_conn);

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Agy);
    request.working_directory = Some(PathBuf::from("/work"));
    let registry = DriverRegistry::with_default_drivers();
    let report = registry.discover(&request).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].session_id, "agy-fb-1");
    assert_eq!(
        report.sessions[0].working_directory.as_deref(),
        Some(std::path::Path::new("/work/agy-fb"))
    );
    assert_eq!(
        report.sessions[0].created_at.as_deref(),
        Some("2026-08-30T10:00:00Z")
    );
    assert_discovery_report_schema_valid(&report);

    let search = registry
        .search_exact(&IdentitySearchRequest {
            discovery: request.clone(),
            markers: vec![IdentityMarker {
                label: "agy-role".to_owned(),
                exact: "AGY_EXACT_ROLE=agy-worker".to_owned(),
            }],
            limits: SearchLimits::default(),
        })
        .unwrap();
    assert_eq!(search.matches.len(), 1);
    assert_eq!(search.matches[0].marker_labels, vec!["agy-role".to_owned()]);
    let search_json = serde_json::to_string(&search).unwrap();
    assert!(!search_json.contains("AGY_EXACT_ROLE="));

    #[cfg(unix)]
    {
        // Replace conversations/ with a symlink to an external directory and verify refusal.
        let outside = home.path().join("outside-agy-convs");
        fs::rename(&conv_dir, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &conv_dir).unwrap();
        let refused_search = registry
            .search_exact(&IdentitySearchRequest {
                discovery: DiscoveryRequest {
                    harnesses: BTreeSet::from([Harness::Agy]),
                    ..DiscoveryRequest::new(home.path().to_path_buf())
                },
                markers: vec![IdentityMarker {
                    label: "agy-role".to_owned(),
                    exact: "AGY_EXACT_ROLE=agy-worker".to_owned(),
                }],
                limits: SearchLimits::default(),
            })
            .unwrap();
        assert!(refused_search.matches.is_empty());
        assert!(refused_search
            .warnings
            .iter()
            .any(|w| w.code == WarningCode::SourceRefusedUnsafe));
    }
}

#[test]
fn agy_invalid_timestamp_and_subagent_rows_are_not_resurrected_by_conversation_db_fallback() {
    use rusqlite::Connection;

    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join(".gemini/antigravity-cli");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    let sum_db = agy_root.join("conversation_summaries.db");
    let conn = Connection::open(&sum_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE conversation_summaries (
             conversation_id TEXT PRIMARY KEY,
             workspace_uris TEXT NOT NULL,
             last_modified_time DATETIME NOT NULL,
             nesting_depth INTEGER NOT NULL DEFAULT 0,
             parent_conversation_id TEXT NOT NULL DEFAULT '',
             raw_summary BLOB
         );
         INSERT INTO conversation_summaries VALUES
             ('agy-good', '[\"file:///work/agy\"]', '2026-08-30 11:00:00+00:00', 0, '', NULL),
             ('agy-bad-ts', '[\"file:///work/agy\"]', 'not-a-timestamp', 0, '', NULL),
             ('agy-sub-orphan-meta', '[\"file:///work/agy\"]', '2026-08-30 11:05:00+00:00', 1, 'agy-good', NULL);",
    )
    .unwrap();
    drop(conn);

    // Create sibling conversation DBs for both excluded rows (including one without trajectory_metadata_blob).
    for id in ["agy-bad-ts", "agy-sub-orphan-meta"] {
        let cdb = Connection::open(conv_dir.join(format!("{id}.db"))).unwrap();
        cdb.execute_batch(
            "CREATE TABLE steps (step_index INTEGER PRIMARY KEY, step_payload BLOB);",
        )
        .unwrap();
        drop(cdb);
    }

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Agy);
    let registry = DriverRegistry::with_default_drivers();

    let list_report = registry.discover(&request).unwrap();
    assert_eq!(list_report.sessions.len(), 1);
    assert_eq!(list_report.sessions[0].session_id, "agy-good");
    assert!(list_report
        .warnings
        .iter()
        .any(|w| w.code == WarningCode::RecordExcludedInvalidTimestamp));
    assert_discovery_report_schema_valid(&list_report);

    let get_bad_ts = registry.get(&request, Harness::Agy, "agy-bad-ts").unwrap();
    assert!(
        get_bad_ts.sessions.is_empty(),
        "get must not resurrect invalid-timestamp summary row: {:?}",
        get_bad_ts.sessions
    );
    assert!(get_bad_ts
        .warnings
        .iter()
        .any(|w| w.code == WarningCode::RecordExcludedInvalidTimestamp));

    let get_sub = registry
        .get(&request, Harness::Agy, "agy-sub-orphan-meta")
        .unwrap();
    assert!(
        get_sub.sessions.is_empty(),
        "get must not resurrect summary-confirmed subagent lacking trajectory_metadata_blob: {:?}",
        get_sub.sessions
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn agy_malformed_summary_rows_recover_verified_conversation_dbs_but_refuse_unverified_resurrection()
{
    use rusqlite::Connection;

    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join(".gemini/antigravity-cli");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    let sum_db = agy_root.join("conversation_summaries.db");
    let conn = Connection::open(&sum_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE conversation_summaries (
             conversation_id TEXT PRIMARY KEY,
             workspace_uris TEXT NOT NULL,
             last_modified_time DATETIME NOT NULL,
             nesting_depth,
             parent_conversation_id TEXT NOT NULL DEFAULT '',
             raw_summary BLOB
         );
         INSERT INTO conversation_summaries VALUES
             ('agy-warn-valid-db', 'not-json', '2026-08-30 11:00:00+00:00', 0, '', NULL),
             ('agy-bad-depth-no-meta', '[\"file:///work/agy\"]', '2026-08-30 11:05:00+00:00', 'not-an-int', '', NULL);",
    )
    .unwrap();
    drop(conn);

    // 1) `agy-warn-valid-db` has a valid top-level trajectory_metadata_blob -> recoverable via fallback!
    let mut ts_msg = Vec::new();
    let mut sec = 1_788_084_000_u64;
    ts_msg.push(1 << 3);
    loop {
        let mut b = u8::try_from(sec & 0x7f).unwrap();
        sec >>= 7;
        if sec != 0 {
            b |= 0x80;
        }
        ts_msg.push(b);
        if sec == 0 {
            break;
        }
    }
    let uri = b"file:///work/agy-recovered";
    let mut meta_blob = Vec::new();
    meta_blob.push((2 << 3) | 2);
    meta_blob.push(u8::try_from(ts_msg.len()).unwrap());
    meta_blob.extend_from_slice(&ts_msg);
    meta_blob.push((7 << 3) | 2);
    meta_blob.push(u8::try_from(uri.len()).unwrap());
    meta_blob.extend_from_slice(uri);

    let valid_cdb = Connection::open(conv_dir.join("agy-warn-valid-db.db")).unwrap();
    valid_cdb
        .execute_batch("CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);")
        .unwrap();
    valid_cdb
        .execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![meta_blob],
        )
        .unwrap();
    drop(valid_cdb);

    // 2) `agy-bad-depth-no-meta` has NO trajectory_metadata_blob -> must NOT be resurrected as top-level!
    let unverified_cdb = Connection::open(conv_dir.join("agy-bad-depth-no-meta.db")).unwrap();
    unverified_cdb
        .execute_batch("CREATE TABLE steps (step_index INTEGER PRIMARY KEY, step_payload BLOB);")
        .unwrap();
    drop(unverified_cdb);

    let mut request = DiscoveryRequest::new(home.path().to_path_buf());
    request.harnesses.insert(Harness::Agy);
    let registry = DriverRegistry::with_default_drivers();

    let list_report = registry.discover(&request).unwrap();
    assert_eq!(list_report.sessions.len(), 1);
    assert_eq!(list_report.sessions[0].session_id, "agy-warn-valid-db");
    assert_eq!(
        list_report.sessions[0].working_directory.as_deref(),
        Some(std::path::Path::new("/work/agy-recovered"))
    );
    assert!(
        list_report
            .warnings
            .iter()
            .filter(|w| w.code == WarningCode::SourceUnreadable)
            .count()
            >= 2
    );
    assert_discovery_report_schema_valid(&list_report);

    let get_recovered = registry
        .get(&request, Harness::Agy, "agy-warn-valid-db")
        .unwrap();
    assert_eq!(get_recovered.sessions.len(), 1);
    assert_eq!(get_recovered.sessions[0].session_id, "agy-warn-valid-db");

    let get_refused = registry
        .get(&request, Harness::Agy, "agy-bad-depth-no-meta")
        .unwrap();
    assert!(
        get_refused.sessions.is_empty(),
        "must not resurrect column-type-failed summary row when conversation DB lacks trajectory_metadata_blob"
    );

    // One-slot bound (`max_sessions = 1`): when a store contains only one warned summary row
    // with a verified sibling conversation DB, `list` still recovers that session without truncating!
    let single_home = FixtureHome::new().unwrap();
    let single_agy = single_home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(single_agy.join("conversations")).unwrap();
    let single_sum = Connection::open(single_agy.join("conversation_summaries.db")).unwrap();
    single_sum
        .execute_batch(
            "CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 workspace_uris TEXT NOT NULL,
                 last_modified_time DATETIME NOT NULL,
                 nesting_depth INTEGER NOT NULL DEFAULT 0,
                 parent_conversation_id TEXT NOT NULL DEFAULT '',
                 raw_summary BLOB
             );
             INSERT INTO conversation_summaries VALUES
                 ('agy-warn-one-slot', 'not-json', '2026-08-30 11:00:00+00:00', 0, '', NULL);",
        )
        .unwrap();
    drop(single_sum);
    fs::copy(
        conv_dir.join("agy-warn-valid-db.db"),
        single_agy.join("conversations/agy-warn-one-slot.db"),
    )
    .unwrap();

    let mut one_slot_req = DiscoveryRequest::new(single_home.path().to_path_buf());
    one_slot_req.harnesses.insert(Harness::Agy);
    one_slot_req.max_sessions = 1;
    let one_slot_report = registry.discover(&one_slot_req).unwrap();
    assert_eq!(one_slot_report.sessions.len(), 1);
    assert_eq!(one_slot_report.sessions[0].session_id, "agy-warn-one-slot");
    assert!(!one_slot_report.sessions_truncated);
    assert_discovery_report_schema_valid(&one_slot_report);
}

#[test]
#[allow(clippy::too_many_lines)]
fn discover_with_processes_binds_grok_runtime_node_and_agy_fd_without_command_line_or_ambient_snapshot(
) {
    let home = FixtureHome::new().unwrap();

    // Grok 2.x store: `grok2-live` held by `.grok/runtime/.../node` PID 77_001;
    // `grok2-recycled` held by generic `/usr/local/bin/node` PID 77_002 (must be refused).
    let ah_root = home.path().join(".grok/agent-host");
    fs::create_dir_all(&ah_root).unwrap();
    let g_conn = Connection::open(ah_root.join("data.sqlite")).unwrap();
    g_conn
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES
                 ('agentHostDaemon:execConfig:grok2-live', '{\"workspacePaths\":[\"/work/g2\"]}'),
                 ('agentHostDaemon:sessionHost:grok2-live:77001:inst-a:writer', '77001'),
                 ('agentHostDaemon:execConfig:grok2-recycled', '{\"workspacePaths\":[\"/work/g2\"]}'),
                 ('agentHostDaemon:sessionHost:grok2-recycled:77002:inst-b:writer', '77002');",
        )
        .unwrap();
    drop(g_conn);

    // Agy store: `agy-fd-live` has an open lock FD held by this test process (`self_pid`);
    // `agy-closed` is a closed historical session.
    let agy_root = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(agy_root.join("presence")).unwrap();
    let held_lock = fs::File::create(agy_root.join("presence/agy-fd-live.lock")).unwrap();
    let a_conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
    a_conn
        .execute_batch(
            "CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 workspace_uris TEXT NOT NULL,
                 last_modified_time DATETIME NOT NULL,
                 nesting_depth INTEGER NOT NULL DEFAULT 0,
                 parent_conversation_id TEXT NOT NULL DEFAULT '',
                 raw_summary BLOB
             );
             INSERT INTO conversation_summaries VALUES
                 ('agy-fd-live', '[\"file:///work/agy\"]', '2026-08-30 11:10:00+00:00', 0, '', NULL),
                 ('agy-closed', '[\"file:///work/agy\"]', '2026-08-30 11:00:00+00:00', 0, '', NULL);",
        )
        .unwrap();
    drop(a_conn);

    let registry = DriverRegistry::with_default_drivers();
    let mut req = DiscoveryRequest::new(home.path().to_path_buf());
    req.harnesses = BTreeSet::from([Harness::Agy, Harness::Grok]);

    // 1) Empty `&[]` must NOT invoke ambient `sysprims_proc::snapshot()`, even though
    // `self_pid` is actively holding `presence/agy-fd-live.lock` open right now!
    let empty_report = registry.discover_with_processes(&req, &[]).unwrap();
    assert_discovery_report_schema_valid(&empty_report);
    for rec in &empty_report.sessions {
        assert!(
            !rec.observed_live && rec.pid.is_none(),
            "empty injected process slice must never fall back to ambient snapshot: {rec:?}"
        );
    }

    // 2) Inject `ObservedProcess::without_command_line` entries:
    // - Grok 2.x BSD `name == "node"` under `/.grok/runtime/.../node` binds `grok2-live` without argv!
    // - Generic `/usr/local/bin/node` is NOT treated as Grok (`grok2-recycled` stays `observed_live == false`).
    // - `self_pid` with `executable_path = /opt/bin/agy` binds `agy-fd-live` via open lock FD without argv,
    //   and emits zero `SourcePartiallyEnumerated` warnings on `agy-sqlite-v1` despite `agy-closed`!
    let self_pid = std::process::id();
    let injected = vec![
        ObservedProcess::without_command_line(
            77_001,
            "node",
            Some(PathBuf::from("/opt/host/.grok/runtime/ab12/node/bin/node")),
        ),
        ObservedProcess::without_command_line(
            77_002,
            "node",
            Some(PathBuf::from("/usr/local/bin/node")),
        ),
        ObservedProcess::without_command_line(
            self_pid,
            "wrapper",
            Some(PathBuf::from("/opt/bin/agy")),
        ),
    ];
    let live_only_grok_req = {
        let mut r = DiscoveryRequest::new(home.path().to_path_buf());
        r.harnesses = BTreeSet::from([Harness::Grok]);
        r.session_id = Some("grok2-live".to_owned());
        r
    };
    let grok_live_report = registry
        .discover_with_processes(&live_only_grok_req, &injected)
        .unwrap();
    assert_eq!(grok_live_report.sessions.len(), 1);
    assert!(grok_live_report.sessions[0].observed_live);
    assert_eq!(grok_live_report.sessions[0].pid, Some(77_001));
    assert!(
        !grok_live_report
            .warnings
            .iter()
            .any(|w| w.driver == "grok-sqlite-v1"),
        "bound Grok writer-lease session must not emit liveness warning: {:?}",
        grok_live_report.warnings
    );

    let combined = registry.discover_with_processes(&req, &injected).unwrap();
    assert_discovery_report_schema_valid(&combined);

    let g_recycled = combined
        .sessions
        .iter()
        .find(|s| s.session_id == "grok2-recycled")
        .unwrap();
    assert!(!g_recycled.observed_live);
    assert_eq!(g_recycled.pid, None);

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let agy_live = combined
            .sessions
            .iter()
            .find(|s| s.session_id == "agy-fd-live")
            .unwrap();
        assert!(agy_live.observed_live);
        assert_eq!(agy_live.pid, Some(self_pid));
        assert!(
            !combined
                .warnings
                .iter()
                .any(|w| w.driver == "agy-sqlite-v1"),
            "FD-matched Agy process must not emit argv fallback warning: {:?}",
            combined.warnings
        );
    }
    drop(held_lock);
}

#[test]
#[allow(clippy::too_many_lines)]
fn discover_with_processes_warns_on_omitted_command_line_without_false_positive_on_empty_argv_or_unrelated_processes(
) {
    let home = FixtureHome::new().unwrap();

    // Populate one unbound session in each of the 6 drivers.
    home.write(
        ".claude/projects/work/claude-s1.jsonl",
        b"{\"type\":\"user\",\"cwd\":\"/work/claude\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"version\":\"2.1.0\"}\n",
    )
    .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-codex-s1.jsonl",
        b"{\"timestamp\":\"2026-08-30T10:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"codex-s1\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"cwd\":\"/work/codex\",\"cli_version\":\"0.151.0\"}}\n",
    )
    .unwrap();
    home.write(
        ".grok/sessions/%2Fwork%2Fgrok1/grok1-s1/summary.json",
        b"{}",
    )
    .unwrap();

    let oc_dir = home.path().join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let oc_conn = Connection::open(oc_dir.join("opencode.db")).unwrap();
    oc_conn
        .execute_batch(
            "CREATE TABLE session_v2 (
                 id TEXT PRIMARY KEY,
                 directory TEXT NOT NULL,
                 version TEXT NOT NULL,
                 time_created INTEGER NOT NULL,
                 time_updated INTEGER NOT NULL
             );
             INSERT INTO session_v2 VALUES
                 ('opencode-s1', '/work/opencode', '1.18.0', 1788084000000, 1788087600000);",
        )
        .unwrap();
    drop(oc_conn);

    let ah_root = home.path().join(".grok/agent-host");
    fs::create_dir_all(&ah_root).unwrap();
    let g_conn = Connection::open(ah_root.join("data.sqlite")).unwrap();
    g_conn
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES
                 ('agentHostDaemon:execConfig:grok2-s1', '{\"workspacePaths\":[\"/work/g2\"]}'),
                 ('agentHostDaemon:sessionHost:grok2-s1:88005:inst-1:writer', '88005');",
        )
        .unwrap();
    drop(g_conn);

    let agy_root = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&agy_root).unwrap();
    let a_conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
    a_conn
        .execute_batch(
            "CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 workspace_uris TEXT NOT NULL,
                 last_modified_time DATETIME NOT NULL,
                 nesting_depth INTEGER NOT NULL DEFAULT 0,
                 parent_conversation_id TEXT NOT NULL DEFAULT '',
                 raw_summary BLOB
             );
             INSERT INTO conversation_summaries VALUES
                 ('agy-s1', '[\"file:///work/agy\"]', '2026-08-30 11:00:00+00:00', 0, '', NULL);",
        )
        .unwrap();
    drop(a_conn);

    let registry = DriverRegistry::with_default_drivers();
    let req = DiscoveryRequest::new(home.path().to_path_buf());

    // Subcase A: Unrelated `zsh` with `command_line: None` + harness processes with
    // `Some(Vec::new())` (observed empty argv) + invalid `pid == 0` -> ZERO warnings
    // and `pid == 0` never binds!
    let benign_processes = vec![
        ObservedProcess::without_command_line(9001, "zsh", Some(PathBuf::from("/bin/zsh"))),
        ObservedProcess::with_command_line(
            9002,
            "claude",
            Some(PathBuf::from("/usr/bin/claude")),
            Vec::new(),
        ),
        ObservedProcess::with_command_line(
            0,
            "claude",
            Some(PathBuf::from("/usr/bin/claude")),
            vec!["--resume=claude-s1".to_owned()],
        ),
    ];
    let benign_report = registry
        .discover_with_processes(&req, &benign_processes)
        .unwrap();
    assert_discovery_report_schema_valid(&benign_report);
    assert!(
        benign_report.warnings.is_empty(),
        "unrelated omitted cmdline or observed empty argv must not warn: {:?}",
        benign_report.warnings
    );
    assert!(benign_report.sessions.iter().all(|s| s.pid.is_none()));

    // Subcase B: Matching harness processes omit `command_line` (`None`) -> all 6 drivers
    // emit `WarningCode::SourcePartiallyEnumerated` with content-free messages!
    let omitted_processes = vec![
        ObservedProcess::without_command_line(
            9101,
            "claude",
            Some(PathBuf::from("/secret-path-1/claude")),
        ),
        ObservedProcess::without_command_line(
            9102,
            "codex",
            Some(PathBuf::from("/secret-path-2/codex")),
        ),
        ObservedProcess::without_command_line(
            9103,
            "opencode",
            Some(PathBuf::from("/secret-path-3/opencode")),
        ),
        ObservedProcess::without_command_line(
            9104,
            "node",
            Some(PathBuf::from(
                "/secret-path-4/.grok/runtime/v2/node/bin/node",
            )),
        ),
        ObservedProcess::without_command_line(
            9105,
            "agy",
            Some(PathBuf::from("/secret-path-5/agy")),
        ),
    ];
    let warned_report = registry
        .discover_with_processes(&req, &omitted_processes)
        .unwrap();
    assert_discovery_report_schema_valid(&warned_report);
    for driver_id in [
        "agy-sqlite-v1",
        "claude-code-jsonl-v1",
        "codex-session-meta-v1",
        "grok-session-directory-v1",
        "grok-sqlite-v1",
        "opencode-sqlite-v2",
    ] {
        assert!(
            warned_report
                .warnings
                .iter()
                .any(|w| w.driver == driver_id && w.code == WarningCode::SourcePartiallyEnumerated),
            "expected SourcePartiallyEnumerated for {driver_id}: {:?}",
            warned_report.warnings
        );
    }
    let serialized = serde_json::to_string(&warned_report).unwrap();
    for secret in [
        "secret-path-1",
        "secret-path-2",
        "secret-path-3",
        "secret-path-4",
        "secret-path-5",
    ] {
        assert!(
            !serialized.contains(secret),
            "warning must never echo executable_path ({secret})"
        );
    }

    // Subcase C: Writer-lease PID 88_005 exists in `processes` with BOTH `executable_path: None`
    // and `command_line: None` (and no other Grok process): `grok-sqlite-v1` refuses liveness
    // AND emits `SourcePartiallyEnumerated` without echoing the process name!
    let mut grok_req = DiscoveryRequest::new(home.path().to_path_buf());
    grok_req.harnesses = BTreeSet::from([Harness::Grok]);
    grok_req.session_id = Some("grok2-s1".to_owned());
    let unresolved_lease = vec![ObservedProcess::without_command_line(
        88_005,
        "SECRET_PROC_NAME_SENTINEL",
        None,
    )];
    let lease_report = registry
        .discover_with_processes(&grok_req, &unresolved_lease)
        .unwrap();
    assert_discovery_report_schema_valid(&lease_report);
    assert_eq!(lease_report.sessions.len(), 1);
    assert!(!lease_report.sessions[0].observed_live);
    assert!(lease_report
        .warnings
        .iter()
        .any(|w| w.driver == "grok-sqlite-v1" && w.code == WarningCode::SourcePartiallyEnumerated));
    assert!(!serde_json::to_string(&lease_report)
        .unwrap()
        .contains("SECRET_PROC_NAME_SENTINEL"));
}
