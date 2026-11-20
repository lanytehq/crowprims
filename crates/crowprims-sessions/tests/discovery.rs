use crowprims_sessions::{
    driver_complete, DiscoveryReport, DiscoveryRequest, DriverRegistry, Harness, IdentityMarker,
    IdentitySearchRequest, SearchLimits, WarningCode,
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
fn missing_source_roots_warn_source_missing_on_all_four_drivers() {
    let home = FixtureHome::new().unwrap();
    let report = DriverRegistry::with_default_drivers()
        .discover(&DiscoveryRequest::new(home.path().to_path_buf()))
        .unwrap();
    assert!(report.sessions.is_empty());
    assert_eq!(report.drivers.len(), 4);
    for id in [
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
