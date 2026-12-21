use crowprims_sessions::{
    Cancellation, CensusCwd, CensusCwdMode, CensusLimits, CensusTime, DriverRegistry, Harness,
    RecoveryCensusReport, RecoveryCensusRequest, UnknownTimePolicy,
};
use crowprims_testkit::FixtureHome;
use rusqlite::Connection;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, FileTimes};
use std::time::{Duration, SystemTime};

fn limits() -> CensusLimits {
    CensusLimits {
        max_results: 10,
        max_entries: 10_000,
        max_metadata_reads: 10_000,
        max_candidates: 10_000,
        max_metadata_bytes: 1_048_576,
        max_record_bytes: 4096,
        max_report_bytes: 1_048_576,
        max_warnings: 10,
        max_elapsed_ms: 60_000,
    }
}

fn request(harness: Harness, root: std::path::PathBuf) -> RecoveryCensusRequest {
    RecoveryCensusRequest {
        contract: "crowprims/recovery-census-request/v0".to_owned(),
        harnesses: vec![harness],
        source_roots: BTreeMap::from([(harness, root)]),
        cwd: None,
        time: CensusTime {
            from_inclusive: None,
            before_exclusive: None,
            unknown: UnknownTimePolicy::Include,
        },
        limits: limits(),
    }
}

fn fixture_json(path: impl AsRef<std::path::Path>) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    #[cfg(windows)]
    {
        String::from_utf8(bytes)
            .unwrap()
            .replace("/synthetic", "C:/synthetic")
            .into_bytes()
    }
    #[cfg(not(windows))]
    {
        bytes
    }
}

fn work_path() -> &'static str {
    if cfg!(windows) {
        "C:/work"
    } else {
        "/work"
    }
}

fn work_file_uri_prefix() -> &'static str {
    if cfg!(windows) {
        "file:///C:/work"
    } else {
        "file:///work"
    }
}

fn encoded_work_path() -> &'static str {
    if cfg!(windows) {
        "C%3A%2Fwork"
    } else {
        "%2Fwork"
    }
}

struct FixtureDriver {
    id: &'static str,
    harness: Harness,
}

impl crowprims_sessions::SessionDriver for FixtureDriver {
    fn descriptor(&self) -> crowprims_sessions::DriverDescriptor {
        crowprims_sessions::DriverDescriptor {
            id: self.id,
            harness: self.harness,
            driver_version: "fixture",
            source_format: "fixture",
            tested_harness_versions: "fixture",
            priority: 100,
        }
    }
    fn discover(
        &self,
        _context: &crowprims_sessions::DriverContext<'_>,
    ) -> Result<crowprims_sessions::DriverOutput, crowprims_sessions::DriverError> {
        Ok(crowprims_sessions::DriverOutput::default())
    }
    fn search_exact(
        &self,
        _context: &crowprims_sessions::DriverContext<'_>,
        _sessions: &[crowprims_sessions::SessionRecord],
        _markers: &[crowprims_sessions::IdentityMarker],
        _limits: crowprims_sessions::SearchLimits,
    ) -> Result<crowprims_sessions::SearchDriverOutput, crowprims_sessions::DriverError> {
        Ok(crowprims_sessions::SearchDriverOutput::default())
    }
}

#[test]
fn report_constructor_accepts_positive_fixture_and_rejects_semantic_fixtures() {
    let schema_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0");
    let request = RecoveryCensusRequest::from_json(&fixture_json(
        schema_root.join("examples/recovery-census-request.json"),
    ))
    .unwrap();
    let mut registry = DriverRegistry::new();
    registry.register(FixtureDriver {
        id: "codex-jsonl-v1",
        harness: Harness::Codex,
    });
    registry.register(FixtureDriver {
        id: "grok-summary-v1",
        harness: Harness::Grok,
    });
    let positive = fixture_json(schema_root.join("examples/recovery-census-report.json"));
    RecoveryCensusReport::from_json(&positive, &request, &registry).unwrap();
    for name in [
        "recovery-census-report-inconsistent-counter-semantic.json",
        "recovery-census-report-inconsistent-output-semantic.json",
        "recovery-census-report-inconsistent-total-semantic.json",
        "recovery-census-report-missing-coverage-semantic.json",
        "recovery-census-report-wrong-provenance-semantic.json",
        "recovery-census-invalid-output-time-semantic.json",
        "recovery-census-report-conflicting-reasons.json",
    ] {
        let bytes = fixture_json(schema_root.join("rejects").join(name));
        assert!(
            RecoveryCensusReport::from_json(&bytes, &request, &registry).is_err(),
            "{name}"
        );
    }
}

#[test]
fn empty_registered_driver_id_is_rejected_at_admission() {
    let home = FixtureHome::new().unwrap();
    let query = request(
        Harness::Codex,
        home.path().canonicalize().unwrap().join("absent"),
    );
    let mut registry = DriverRegistry::new();
    registry.register(FixtureDriver {
        id: "",
        harness: Harness::Codex,
    });
    let failure = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap_err();
    assert_eq!(
        serde_json::to_value(failure).unwrap()["code"],
        "unsupported_driver"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Full mixed-store fixture and its two selection modes form one proof.
fn complete_scan_can_return_a_truncated_newest_shortlist() {
    let home = FixtureHome::new().unwrap();
    let root = home.path().canonicalize().unwrap().join(".codex/sessions");
    for index in 0..2_497 {
        let relative = format!(".codex/sessions/2020/01/01/rollout-{index:04}.jsonl");
        let id = if index == 2_496 {
            "target".to_owned()
        } else {
            format!("session-{index:04}")
        };
        let line = format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\",\"timestamp\":\"2020-01-01T00:00:00Z\",\"cwd\":\"/work\",\"cli_version\":\"0.151.0\"}}}}\n");
        let path = home.write(&relative, line.as_bytes()).unwrap();
        let modified = SystemTime::UNIX_EPOCH
            + Duration::from_secs(if index == 2_496 {
                1_800_000_000
            } else {
                1_600_000_000
            });
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(modified))
            .unwrap();
    }
    let stale =
        FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000));
    for relative in [
        ".claude/projects/project/claude.jsonl",
        ".grok/sessions/%2Fwork/grok/summary.json",
    ] {
        let path = home.write(relative, b"content is never opened").unwrap();
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(stale)
            .unwrap();
    }
    let database = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL); INSERT INTO session_v2 VALUES ('opencode', '/work', '1.18.0', 1600000000000, 1600000000000);").unwrap();
    drop(connection);
    let mut query = request(Harness::Codex, root);
    let canonical_home = home.path().canonicalize().unwrap();
    query.harnesses = vec![
        Harness::ClaudeCode,
        Harness::Codex,
        Harness::Grok,
        Harness::OpenCode,
    ];
    query
        .source_roots
        .insert(Harness::ClaudeCode, canonical_home.join(".claude/projects"));
    query
        .source_roots
        .insert(Harness::Grok, canonical_home.join(".grok/sessions"));
    query.source_roots.insert(
        Harness::OpenCode,
        canonical_home.join(".local/share/opencode/opencode.db"),
    );
    query.limits.max_entries = 12_000;
    query.limits.max_metadata_bytes = 4_194_304;
    query.limits.max_results = 1;
    query.time.from_inclusive = Some("2026-09-01T00:00:00Z".to_owned());
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    let schema_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0");
    let session_schema: serde_json::Value =
        serde_json::from_slice(&fs::read(schema_root.join("session-record.schema.json")).unwrap())
            .unwrap();
    let failure_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(schema_root.join("recovery-census-failure.schema.json")).unwrap(),
    )
    .unwrap();
    let report_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(schema_root.join("recovery-census-report.schema.json")).unwrap(),
    )
    .unwrap();
    let validator = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(session_schema).unwrap(),
        )
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/recovery-census-failure.schema.json",
            jsonschema::Resource::from_contents(failure_schema).unwrap(),
        )
        .build(&report_schema)
        .unwrap();
    let value = serde_json::to_value(&report).unwrap();
    assert!(validator.is_valid(&value), "invalid report: {value}");
    assert!(
        report.examination_complete,
        "{:?}",
        report.coverage[0].reasons
    );
    assert!(!report.results_truncated);
    assert_eq!(report.matched_total, Some(1));
    assert_eq!(report.sessions[0].record.session_id, "target");
    assert_eq!(
        report
            .coverage
            .iter()
            .map(|item| item.candidates_examined)
            .sum::<usize>(),
        2_500
    );
    query.time.from_inclusive = None;
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(2_500));
    assert!(report.results_truncated);
    assert_eq!(report.sessions[0].record.session_id, "target");
}

#[test]
fn exact_entry_budget_is_complete_but_one_less_is_partial() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".claude/projects/project/one.jsonl",
        b"content is never opened",
    )
    .unwrap();
    let mut query = request(
        Harness::ClaudeCode,
        home.path().canonicalize().unwrap().join(".claude/projects"),
    );
    query.limits.max_entries = 2;
    let registry = DriverRegistry::with_default_drivers();
    let complete = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(
        complete.examination_complete,
        "{:?}",
        complete.coverage[0].reasons
    );
    assert_eq!(complete.matched_total, Some(1));
    query.limits.max_entries = 1;
    let partial = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!partial.examination_complete);
    assert_eq!(partial.matched_total, None);
    assert_eq!(partial.coverage[0].reasons, ["entries_limit"]);
}

#[test]
fn refuses_a_linked_root_and_rejects_malformed_request() {
    let home = FixtureHome::new().unwrap();
    home.write("real/one.jsonl", b"content").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(home.path().join("real"), home.path().join("linked")).unwrap();
        let query = request(Harness::ClaudeCode, home.path().join("linked"));
        let report = DriverRegistry::with_default_drivers()
            .recovery_census(&query, &Cancellation::default())
            .unwrap();
        assert!(!report.examination_complete);
        assert_eq!(report.coverage[0].reasons, ["source_refused"]);
    }
    let schema_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/v0/rejects");
    for name in [
        "recovery-census-missing-selected-root-semantic.json",
        "recovery-census-extra-root-semantic.json",
        "recovery-census-malformed-time-semantic.json",
        "recovery-census-inverted-time-semantic.json",
        "recovery-census-relative-cwd-semantic.json",
        "recovery-census-relative-root-semantic.json",
        "recovery-census-traversal-cwd-semantic.json",
        "recovery-census-traversal-semantic.json",
        "recovery-census-invalid-limit.json",
        "recovery-census-unknown-field.json",
        "recovery-census-unsupported-version.json",
    ] {
        assert!(
            RecoveryCensusRequest::from_json(&fs::read(schema_root.join(name)).unwrap()).is_err(),
            "{name}"
        );
    }
    let too_small = RecoveryCensusRequest::from_json(&fixture_json(
        schema_root.join("recovery-census-tiny-report-budget-semantic.json"),
    ))
    .unwrap();
    assert!(DriverRegistry::with_default_drivers()
        .recovery_census(&too_small, &Cancellation::default())
        .is_err());
}

#[test]
fn report_validator_rejects_inconsistent_total_and_selected_time() {
    let home = FixtureHome::new().unwrap();
    home.write(
        ".claude/projects/project/one.jsonl",
        b"content is never opened",
    )
    .unwrap();
    let query = request(
        Harness::ClaudeCode,
        home.path().canonicalize().unwrap().join(".claude/projects"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let mut report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    report.validate(&query, &registry).unwrap();
    RecoveryCensusReport::from_json(&serde_json::to_vec(&report).unwrap(), &query, &registry)
        .unwrap();
    report.matched_total = Some(2);
    assert!(report.validate(&query, &registry).is_err());
    report.matched_total = Some(1);
    report.sessions[0].selection_time = None;
    assert!(report.validate(&query, &registry).is_err());
    report.sessions[0].selection_time = report.sessions[0].record.updated_at.clone();
    report.output_limits.push("results_limit");
    assert!(report.validate(&query, &registry).is_err());
    report.output_limits.clear();
    let coverage = report.coverage.pop().unwrap();
    assert!(report.validate(&query, &registry).is_err());
    report.coverage.push(coverage);
    report.coverage[0].accepted_candidates += 1;
    assert!(report.validate(&query, &registry).is_err());
    report.coverage[0].accepted_candidates -= 1;
    report.coverage[0].reasons.push("entries_limit");
    assert!(report.validate(&query, &registry).is_err());
    report.coverage[0].reasons.pop();
    report.sessions[0].record.provenance.updated_at = None;
    assert!(report.validate(&query, &registry).is_err());
}

#[test]
fn invalid_epochs_are_normalized_with_uncapped_counters() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL); INSERT INTO session_v2 VALUES ('bad-time', '/work', '1.18.0', 0, -1);").unwrap();
    drop(connection);
    let mut query = request(
        Harness::OpenCode,
        home.path().canonicalize().unwrap().join("opencode.db"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let mut report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(1));
    assert_eq!(report.coverage[0].invalid_timestamps, 2);
    assert_eq!(report.coverage[0].unknown_time_included, 1);
    assert!(report.sessions[0].record.created_at.is_none());
    assert!(report.sessions[0].record.updated_at.is_none());
    report.sessions[0].record.created_at = Some("2020-09-13T12:26:40Z".to_owned());
    report.sessions[0].record.provenance.created_at =
        Some(crowprims_sessions::MetadataProvenance::HarnessMetadata);
    assert!(report.validate(&query, &registry).is_err());
    query.time.unknown = UnknownTimePolicy::Exclude;
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(0));
    assert_eq!(report.coverage[0].unknown_time_excluded, 1);
}

#[test]
fn warning_sample_is_capped_without_losing_normalization_counts() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);").unwrap();
    for index in 0..20 {
        connection
            .execute(
                "INSERT INTO session_v2 VALUES (?1, '/work', '1.18.0', 0, -1)",
                [format!("bad-{index}")],
            )
            .unwrap();
    }
    drop(connection);
    let mut query = request(
        Harness::OpenCode,
        home.path().canonicalize().unwrap().join("opencode.db"),
    );
    query.limits.max_warnings = 1;
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(20));
    assert_eq!(report.coverage[0].invalid_timestamps, 40);
    assert_eq!(report.failures.len(), 1);
    assert!(report.warnings_truncated);
}

#[test]
fn one_harness_exhaustion_does_not_steal_another_share() {
    let home = FixtureHome::new().unwrap();
    for index in 0..8 {
        home.write(
            format!("claude/project/irrelevant-{index}.jsonl"),
            b"content",
        )
        .unwrap();
    }
    home.write(
        format!("grok/{}/session/summary.json", encoded_work_path()),
        b"content",
    )
    .unwrap();
    let canonical = home.path().canonicalize().unwrap();
    let mut query = request(Harness::ClaudeCode, canonical.join("claude"));
    query.harnesses.push(Harness::Grok);
    query
        .source_roots
        .insert(Harness::Grok, canonical.join("grok"));
    query.limits.max_entries = 12;
    query.cwd = Some(CensusCwd {
        path: work_path().into(),
        mode: CensusCwdMode::Exact,
    });
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.matched_total, None);
    assert_eq!(report.coverage[0].allocated.entries, 6);
    assert_eq!(report.coverage[0].reasons, ["entries_limit"]);
    assert_eq!(report.coverage[0].accepted_candidates, 0);
    assert_eq!(report.coverage.len(), 2);
    assert!(report.coverage[1].complete);
    assert_eq!(report.coverage[1].accepted_candidates, 1);
}

#[test]
fn recovery_census_scans_grok_sqlite_root() {
    let home = FixtureHome::new().unwrap();
    let ah_root = home.path().join("grok-sqlite");
    fs::create_dir_all(ah_root.join("sessions/grok2-rec")).unwrap();
    let c_data = Connection::open(ah_root.join("data.sqlite")).unwrap();
    c_data
        .execute_batch(&format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:grok2-rec',
                 '{{\"workspacePaths\":[\"{}/proj\"]}}'
             );",
            work_path()
        ))
        .unwrap();
    drop(c_data);
    let c_sess = Connection::open(ah_root.join("sessions/grok2-rec/session.sqlite")).unwrap();
    c_sess
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHost:sessionManifest',
                 '{\"sessionId\":\"grok2-rec\",\"createdAtMs\":1788084000000}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHost:listingProjection',
                 '{\"title\":\"secret\",\"updatedAtMs\":1788087600000}'
             );",
        )
        .unwrap();
    drop(c_sess);

    let mut query = request(
        Harness::Grok,
        home.path().canonicalize().unwrap().join("grok-sqlite"),
    );
    query.cwd = Some(CensusCwd {
        path: work_path().into(),
        mode: CensusCwdMode::Subtree,
    });
    let registry = DriverRegistry::with_default_drivers();
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete, "{:?}", report.coverage);
    assert_eq!(report.matched_total, Some(1));
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].record.driver, "grok-sqlite-v1");
    assert_eq!(report.sessions[0].record.session_id, "grok2-rec");
    report.validate(&query, &registry).unwrap();
}

#[test]
fn recovery_census_includes_directory_only_grok_sqlite_sessions() {
    let home = FixtureHome::new().unwrap();
    let ah_root = home.path().join("grok-sqlite-dironly");
    fs::create_dir_all(ah_root.join("sessions/dir-only")).unwrap();
    let c_data = Connection::open(ah_root.join("data.sqlite")).unwrap();
    c_data
        .execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
        .unwrap();
    drop(c_data);
    let c_sess = Connection::open(ah_root.join("sessions/dir-only/session.sqlite")).unwrap();
    c_sess
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHost:sessionManifest',
                 '{\"sessionId\":\"dir-only\",\"createdAtMs\":1788084000000}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHost:listingProjection',
                 '{\"title\":\"secret\",\"updatedAtMs\":1788087600000}'
             );",
        )
        .unwrap();
    drop(c_sess);

    let query = request(
        Harness::Grok,
        home.path()
            .canonicalize()
            .unwrap()
            .join("grok-sqlite-dironly"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete, "{:?}", report.coverage);
    assert_eq!(report.matched_total, Some(1));
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].record.session_id, "dir-only");
    assert_eq!(report.sessions[0].record.driver, "grok-sqlite-v1");
    report.validate(&query, &registry).unwrap();
}

#[test]
fn recovery_census_does_not_halve_legacy_grok_budget_across_noop_sqlite_driver() {
    let home = FixtureHome::new().unwrap();
    for idx in 0..8 {
        home.write(
            format!(
                "legacy-grok/{}/sess-{idx}/summary.json",
                encoded_work_path()
            ),
            b"{}",
        )
        .unwrap();
    }
    let mut query = request(
        Harness::Grok,
        home.path().canonicalize().unwrap().join("legacy-grok"),
    );
    query.limits.max_candidates = 10;
    let registry = DriverRegistry::with_default_drivers();
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete, "{:?}", report.coverage);
    assert_eq!(report.matched_total, Some(8));
    assert_eq!(report.sessions.len(), 8);
    assert_eq!(report.coverage.len(), 1);
    assert_eq!(
        report.coverage[0].driver.as_deref(),
        Some("grok-session-directory-v1")
    );
    assert_eq!(report.coverage[0].allocated.candidates, 10);
    report.validate(&query, &registry).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovery_census_refuses_non_directory_entry_under_grok_sqlite_sessions_and_checks_per_driver_allocations(
) {
    let home = FixtureHome::new().unwrap();
    let ah_root = home.path().join("grok-sqlite-file");
    fs::create_dir_all(ah_root.join("sessions")).unwrap();
    let c_data = Connection::open(ah_root.join("data.sqlite")).unwrap();
    c_data
        .execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
        .unwrap();
    drop(c_data);
    fs::write(ah_root.join("sessions/not-a-dir"), b"stray file").unwrap();

    let query = request(
        Harness::Grok,
        home.path().canonicalize().unwrap().join("grok-sqlite-file"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!report.examination_complete, "{:?}", report.coverage);
    assert!(report.sessions.is_empty(), "{:?}", report.sessions);
    assert_eq!(report.matched_total, None);
    assert!(report.coverage[0].reasons.contains(&"source_refused"));
    report.validate(&query, &registry).unwrap();

    // Also verify dual-store Grok root (~/.grok with both agent-host/ and sessions/)
    // enforces exact per-driver allocated equality in from_json (rejecting sum-preserving rewrites).
    let dual_root = home.path().join("dual-grok");
    fs::create_dir_all(dual_root.join("agent-host")).unwrap();
    fs::create_dir_all(dual_root.join("sessions")).unwrap();
    let dual_db = Connection::open(dual_root.join("agent-host/data.sqlite")).unwrap();
    dual_db
        .execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
        .unwrap();
    drop(dual_db);
    let dual_query = request(
        Harness::Grok,
        home.path().canonicalize().unwrap().join("dual-grok"),
    );
    let dual_report = registry
        .recovery_census(&dual_query, &Cancellation::default())
        .unwrap();
    assert_eq!(dual_report.coverage.len(), 2);
    let mut json_val: serde_json::Value =
        serde_json::from_slice(&serde_json::to_vec(&dual_report).unwrap()).unwrap();
    let total_cand = dual_query.limits.max_candidates;
    json_val["coverage"][0]["allocated"]["candidates"] = serde_json::json!(total_cand - 1);
    json_val["coverage"][1]["allocated"]["candidates"] = serde_json::json!(1);
    assert!(
        RecoveryCensusReport::from_json(
            &serde_json::to_vec(&json_val).unwrap(),
            &dual_query,
            &registry,
        )
        .is_err(),
        "sum-preserving per-driver allocation rewrite must fail validation"
    );

    // Zero-share second driver on a dual-store Grok root stays executed=false / budget_unallocated.
    let mut zero_share_query = dual_query.clone();
    zero_share_query.limits.max_candidates = 1;
    let zero_report = registry
        .recovery_census(&zero_share_query, &Cancellation::default())
        .unwrap();
    assert_eq!(zero_report.coverage.len(), 2);
    assert!(zero_report.coverage[0].executed);
    assert!(!zero_report.coverage[1].executed);
    assert!(!zero_report.coverage[1].complete);
    assert_eq!(zero_report.coverage[1].reasons, ["budget_unallocated"]);
    assert!(!zero_report.examination_complete);
    zero_report.validate(&zero_share_query, &registry).unwrap();

    // Stored single-driver report bytes remain valid under from_json even after
    // the source root is deleted or reshaped on disk (stateless validation).
    let single_bytes = serde_json::to_vec(&report).unwrap();
    fs::remove_dir_all(&ah_root).unwrap();
    RecoveryCensusReport::from_json(&single_bytes, &query, &registry).unwrap();
    fs::create_dir_all(ah_root.join("sessions")).unwrap();
    RecoveryCensusReport::from_json(&single_bytes, &query, &registry).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)] // End-to-end 5-harness admission, execution, and schema proof.
fn recovery_census_scans_agy_sqlite_root_and_accepts_all_five_harnesses() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-store");
    fs::create_dir_all(agy_root.join("conversations")).unwrap();
    let sum_db = agy_root.join("conversation_summaries.db");
    let conn = Connection::open(&sum_db).unwrap();
    let raw_blob = encode_agy_raw_summary_blob(5_000, 1_788_084_000);
    conn.execute_batch(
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
    let agy_ws = format!("[\"{}/agy\"]", work_file_uri_prefix());
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-rec-1', ?1, '2026-08-30 11:00:00+00:00', 0, '', ?2)",
        rusqlite::params![agy_ws, raw_blob],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-sub-skip', ?1, '2026-08-30 11:05:00+00:00', 1, 'agy-rec-1', NULL)",
        rusqlite::params![agy_ws],
    )
    .unwrap();
    drop(conn);

    home.write(
        ".claude/projects/project/claude-five.jsonl",
        format!(
            "{{\"type\":\"user\",\"cwd\":\"{}/claude\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"version\":\"2.1.0\"}}\n",
            work_path()
        )
        .as_bytes(),
    )
    .unwrap();
    home.write(
        ".codex/sessions/2026/08/30/rollout-five.jsonl",
        format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"codex-five\",\"timestamp\":\"2026-08-30T10:00:00Z\",\"cwd\":\"{}/codex\",\"cli_version\":\"0.151.0\"}}}}\n",
            work_path()
        )
        .as_bytes(),
    )
    .unwrap();
    let grok_encoded = work_path().replace('/', "%2F").replace(':', "%3A");
    home.write(
        format!(".grok/sessions/{grok_encoded}%2Fgrok/grok-five/summary.json"),
        b"{\"ignored\":true}",
    )
    .unwrap();
    let oc_db = home
        .write(".local/share/opencode/opencode.db", b"")
        .unwrap();
    fs::remove_file(&oc_db).unwrap();
    let oc_conn = Connection::open(&oc_db).unwrap();
    oc_conn
        .execute_batch(&format!(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);
             INSERT INTO session_v2 VALUES ('opencode-five', '{}/opencode', '1.18.0', 1788084000000, 1788085000000);",
            work_path()
        ))
        .unwrap();
    drop(oc_conn);

    let canonical = home.path().canonicalize().unwrap();
    let mut query = request(Harness::Agy, canonical.join("agy-store"));
    query.harnesses = vec![
        Harness::Agy,
        Harness::ClaudeCode,
        Harness::Codex,
        Harness::Grok,
        Harness::OpenCode,
    ];
    query
        .source_roots
        .insert(Harness::ClaudeCode, canonical.join(".claude/projects"));
    query
        .source_roots
        .insert(Harness::Codex, canonical.join(".codex/sessions"));
    query
        .source_roots
        .insert(Harness::Grok, canonical.join(".grok/sessions"));
    query.source_roots.insert(
        Harness::OpenCode,
        canonical.join(".local/share/opencode/opencode.db"),
    );
    query.limits.max_metadata_bytes = 256_000;
    query.cwd = Some(CensusCwd {
        path: work_path().into(),
        mode: CensusCwdMode::Subtree,
    });

    // Verify 5-harness request JSON round-trip and schema validation.
    let req_bytes = serde_json::to_vec(&query).unwrap();
    let admitted_query = RecoveryCensusRequest::from_json(&req_bytes).unwrap();
    let schema_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0");
    let req_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(schema_root.join("recovery-census-request.schema.json")).unwrap(),
    )
    .unwrap();
    let req_validator = jsonschema::options().build(&req_schema).unwrap();
    assert!(req_validator.is_valid(&serde_json::to_value(&admitted_query).unwrap()));

    let registry = DriverRegistry::with_default_drivers();
    let report = registry
        .recovery_census(&admitted_query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete, "{:?}", report.coverage);
    assert_eq!(report.coverage.len(), 5);
    assert_eq!(report.matched_total, Some(5));
    assert_eq!(report.sessions.len(), 5);
    let agy_row = report
        .sessions
        .iter()
        .find(|s| s.record.harness == Harness::Agy)
        .unwrap();
    assert_eq!(agy_row.record.driver, "agy-sqlite-v1");
    assert_eq!(agy_row.record.session_id, "agy-rec-1");
    assert_eq!(
        agy_row.record.created_at.as_deref(),
        Some("2026-08-30T10:00:00Z")
    );
    report.validate(&admitted_query, &registry).unwrap();
}

#[test]
fn a_first_ranked_row_that_cannot_fit_is_a_typed_failure() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);").unwrap();
    let directory = format!("/{}\\\"界", "x".repeat(3_000));
    connection
        .execute(
            "INSERT INTO session_v2 VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                "wide",
                directory,
                "1.18.0",
                1_600_000_000_000i64,
                1_600_000_000_000i64
            ],
        )
        .unwrap();
    drop(connection);
    let mut query = request(
        Harness::OpenCode,
        home.path().canonicalize().unwrap().join("opencode.db"),
    );
    query.limits.max_report_bytes = 2_000;
    let error = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap_err();
    assert_eq!(serde_json::to_value(error).unwrap()["code"], "report_limit");
}

#[test]
fn report_byte_limit_returns_a_valid_ranked_prefix() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);").unwrap();
    for id in ["first", "second"] {
        connection
            .execute(
                "INSERT INTO session_v2 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    id,
                    format!("/{}界\\\"", "x".repeat(1_400)),
                    "1.18.0",
                    1_600_000_000_000i64,
                    1_600_000_000_000i64
                ],
            )
            .unwrap();
    }
    drop(connection);
    let mut query = request(
        Harness::OpenCode,
        home.path().canonicalize().unwrap().join("opencode.db"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let full = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert_eq!(full.sessions.len(), 2);
    query.limits.max_report_bytes = serde_json::to_vec(&full).unwrap().len() - 500;
    let bounded = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(bounded.examination_complete);
    assert_eq!(bounded.matched_total, Some(2));
    assert_eq!(bounded.sessions.len(), 1);
    assert_eq!(bounded.output_limits, ["report_bytes_limit"]);
    bounded.validate(&query, &registry).unwrap();
}

#[test]
fn duplicate_observations_tie_by_locator_without_deduplication() {
    let home = FixtureHome::new().unwrap();
    let line = b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"same\",\"timestamp\":\"2020-01-01T00:00:00Z\",\"cwd\":\"/work\",\"cli_version\":\"0.151.0\"}}\n";
    let modified =
        FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000));
    for name in ["a", "b"] {
        let path = home
            .write(format!("codex/2020/01/01/rollout-{name}.jsonl"), line)
            .unwrap();
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(modified)
            .unwrap();
    }
    let query = request(
        Harness::Codex,
        home.path().canonicalize().unwrap().join("codex"),
    );
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(2));
    assert_eq!(report.sessions.len(), 2);
    assert_eq!(report.sessions[0].record.session_id, "same");
    assert!(report.sessions[0].record.source.locator < report.sessions[1].record.source.locator);
}

#[test]
fn cancelled_scan_and_linked_leaf_are_explicit_gaps() {
    let home = FixtureHome::new().unwrap();
    home.write("claude/project/kept.jsonl", b"content").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        home.path().join("claude/project/kept.jsonl"),
        home.path().join("claude/project/linked.jsonl"),
    )
    .unwrap();
    let query = request(
        Harness::ClaudeCode,
        home.path().canonicalize().unwrap().join("claude"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let cancelled = Cancellation::default();
    cancelled.cancel();
    let report = registry.recovery_census(&query, &cancelled).unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.coverage[0].reasons, ["cancelled"]);
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert_eq!(report.sessions.len(), 1);
    #[cfg(unix)]
    {
        assert!(!report.examination_complete);
        assert!(report.coverage[0].reasons.contains(&"source_refused"));
    }
}

#[test]
fn subtree_cwd_is_component_aware() {
    let home = FixtureHome::new().unwrap();
    for (suffix, id) in [
        ("%2Fproject", "exact"),
        ("%2Fproject%2Fchild", "child"),
        ("%2Fproject2", "sibling"),
    ] {
        home.write(
            format!("grok/{}{suffix}/{id}/summary.json", encoded_work_path()),
            b"content",
        )
        .unwrap();
    }
    let mut query = request(
        Harness::Grok,
        home.path().canonicalize().unwrap().join("grok"),
    );
    query.cwd = Some(CensusCwd {
        path: format!("{}/project", work_path()).into(),
        mode: CensusCwdMode::Subtree,
    });
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(2));
    assert!(!report
        .sessions
        .iter()
        .any(|session| session.record.session_id == "sibling"));
}

#[test]
fn giant_codex_metadata_line_stops_at_record_byte_limit() {
    let home = FixtureHome::new().unwrap();
    let line = format!(
        "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"giant\",\"cwd\":\"/{}\"}}}}\n",
        "x".repeat(2_000)
    );
    home.write("codex/2020/01/01/rollout-giant.jsonl", line.as_bytes())
        .unwrap();
    let mut query = request(
        Harness::Codex,
        home.path().canonicalize().unwrap().join("codex"),
    );
    query.limits.max_record_bytes = 512;
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.coverage[0].reasons, ["record_bytes_limit"]);
    assert_eq!(report.coverage[0].metadata_bytes_read, 512);
    assert_eq!(report.matched_total, None);
}

#[test]
fn missing_opencode_table_and_wrong_root_kind_are_partial() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch("CREATE TABLE unrelated (id TEXT);")
        .unwrap();
    drop(connection);
    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();
    let report = registry
        .recovery_census(
            &request(Harness::OpenCode, canonical.join("opencode.db")),
            &Cancellation::default(),
        )
        .unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.coverage[0].reasons, ["source_unreadable"]);
    let report = registry
        .recovery_census(
            &request(Harness::ClaudeCode, canonical.join("opencode.db")),
            &Cancellation::default(),
        )
        .unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.coverage[0].reasons, ["source_refused"]);
}

#[test]
fn mandatory_envelope_exact_fit_admits_and_one_under_refuses() {
    let home = FixtureHome::new().unwrap();
    let mut query = request(
        Harness::ClaudeCode,
        home.path().canonicalize().unwrap().join("absent"),
    );
    let registry = DriverRegistry::with_default_drivers();
    let mut low = 1usize;
    let mut high = 8_192usize;
    while low < high {
        let middle = usize::midpoint(low, high);
        query.limits.max_report_bytes = middle;
        if registry
            .recovery_census(&query, &Cancellation::default())
            .is_ok()
        {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    query.limits.max_report_bytes = low;
    assert!(registry
        .recovery_census(&query, &Cancellation::default())
        .is_ok());
    query.limits.max_report_bytes = low - 1;
    let failure = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap_err();
    assert_eq!(
        serde_json::to_value(failure).unwrap()["code"],
        "invalid_request"
    );
}

#[test]
fn unknown_harness_root_key_is_rejected_before_access() {
    let schema_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/v0/examples");
    let json =
        String::from_utf8(fs::read(schema_root.join("recovery-census-request.json")).unwrap())
            .unwrap();
    let unknown = json.replacen("\"codex\":", "\"unknown-harness\":", 1);
    assert!(RecoveryCensusRequest::from_json(unknown.as_bytes()).is_err());
}

#[test]
fn retained_shortlist_stays_within_byte_budget_and_keeps_newest() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);").unwrap();
    for index in 0..20 {
        connection
            .execute(
                "INSERT INTO session_v2 VALUES (?1, ?2, '1.18.0', ?3, ?4)",
                rusqlite::params![
                    format!("session-{index:02}"),
                    format!("/{}", "x".repeat(600)),
                    1_600_000_000_000i64,
                    1_600_000_000_000i64 + index
                ],
            )
            .unwrap();
    }
    drop(connection);
    let mut query = request(
        Harness::OpenCode,
        home.path().canonicalize().unwrap().join("opencode.db"),
    );
    query.limits.max_results = 100;
    query.limits.max_report_bytes = 2_600;
    let report = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete);
    assert_eq!(report.matched_total, Some(20));
    assert_eq!(report.sessions[0].record.session_id, "session-19");
    assert_eq!(report.output_limits, ["report_bytes_limit"]);
    assert!(serde_json::to_vec(&report).unwrap().len() <= query.limits.max_report_bytes);
}

#[test]
fn oversized_best_row_blocks_a_smaller_lower_ranked_row() {
    let home = FixtureHome::new().unwrap();
    let database = home.write("opencode.db", b"").unwrap();
    fs::remove_file(&database).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL);").unwrap();
    connection.execute("INSERT INTO session_v2 VALUES ('old', '/work', '1.18.0', 1600000000000, 1600000000000)", []).unwrap();
    connection
        .execute(
            "INSERT INTO session_v2 VALUES ('new', ?1, '1.18.0', 1600000000000, 1800000000000)",
            [format!("/{}", "x".repeat(3_000))],
        )
        .unwrap();
    drop(connection);
    let mut query = request(
        Harness::OpenCode,
        home.path().canonicalize().unwrap().join("opencode.db"),
    );
    query.limits.max_report_bytes = 2_000;
    let failure = DriverRegistry::with_default_drivers()
        .recovery_census(&query, &Cancellation::default())
        .unwrap_err();
    assert_eq!(
        serde_json::to_value(failure).unwrap()["code"],
        "report_limit"
    );
}

#[cfg(windows)]
#[test]
fn windows_absolute_request_round_trips() {
    let schema_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/v0/examples");
    let bytes = fs::read(schema_root.join("recovery-census-windows-request.json")).unwrap();
    let request = RecoveryCensusRequest::from_json(&bytes).unwrap();
    let round_trip = serde_json::to_vec(&request).unwrap();
    RecoveryCensusRequest::from_json(&round_trip).unwrap();
}

#[cfg(not(windows))]
#[test]
fn windows_paths_are_not_native_absolute_paths_on_unix() {
    let schema_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/v0/examples");
    let bytes = fs::read(schema_root.join("recovery-census-windows-request.json")).unwrap();
    assert!(RecoveryCensusRequest::from_json(&bytes).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovery_grok_sqlite_enforces_single_file_scope_and_missing_index_consistency() {
    let home = FixtureHome::new().unwrap();
    let dot_grok = home.path().join("dot-grok");
    let ah_root = dot_grok.join("agent-host");
    fs::create_dir_all(ah_root.join("sessions/idx-sess")).unwrap();
    fs::create_dir_all(ah_root.join("sessions/dir-only")).unwrap();

    let data_db = ah_root.join("data.sqlite");
    let c_data = Connection::open(&data_db).unwrap();
    c_data
        .execute_batch(&format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:idx-sess',
                 '{{\"workspacePaths\":[\"{}/idx\"]}}'
             );",
            work_path()
        ))
        .unwrap();
    drop(c_data);

    for (sid, created_ms, updated_ms) in [
        ("idx-sess", 1_788_084_000_000_i64, 1_788_087_600_000_i64),
        ("dir-only", 1_788_085_000_000_i64, 1_788_088_600_000_i64),
    ] {
        let c_sess =
            Connection::open(ah_root.join(format!("sessions/{sid}/session.sqlite"))).unwrap();
        c_sess
            .execute_batch(&format!(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
                 INSERT INTO ItemTable VALUES (
                     'agentHost:sessionManifest',
                     '{{\"sessionId\":\"{sid}\",\"createdAtMs\":{created_ms}}}'
                 );
                 INSERT INTO ItemTable VALUES (
                     'agentHost:listingProjection',
                     '{{\"title\":\"secret\",\"updatedAtMs\":{updated_ms}}}'
                 );"
            ))
            .unwrap();
        drop(c_sess);
    }

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // 1) File-shaped `source_roots[Grok] = .../data.sqlite`: strictly single-file scope!
    // Never opens sibling `sessions/<sid>/session.sqlite` (so `dir-only` is omitted and
    // `idx-sess` has no per-session timestamps and locator == `data.sqlite`).
    let file_query = request(
        Harness::Grok,
        canonical.join("dot-grok/agent-host/data.sqlite"),
    );
    let file_report = registry
        .recovery_census(&file_query, &Cancellation::default())
        .unwrap();
    assert!(
        file_report.examination_complete,
        "{:?}",
        file_report.coverage
    );
    assert_eq!(file_report.sessions.len(), 1);
    assert_eq!(file_report.sessions[0].record.session_id, "idx-sess");
    assert!(file_report.sessions[0].record.created_at.is_none());
    assert!(file_report.sessions[0].record.updated_at.is_none());
    assert_eq!(
        file_report.sessions[0].record.source.locator,
        canonical.join("dot-grok/agent-host/data.sqlite")
    );
    file_report.validate(&file_query, &registry).unwrap();

    // 2) Directory-shaped `source_roots[Grok] = .../agent-host`: compound scope recovers both!
    let dir_query = request(Harness::Grok, canonical.join("dot-grok/agent-host"));
    let dir_report = registry
        .recovery_census(&dir_query, &Cancellation::default())
        .unwrap();
    assert!(dir_report.examination_complete);
    assert_eq!(dir_report.sessions.len(), 2);
    assert!(dir_report.sessions[0].record.updated_at.is_some());

    // 3) Remove `data.sqlite`: BOTH direct `.../agent-host` AND parent `.../dot-grok` must select
    // `grok-sqlite-v1`, report `examination_complete == false` (`source_missing`), and recover `dir-only`!
    fs::remove_file(&data_db).unwrap();
    for root in [
        canonical.join("dot-grok/agent-host"),
        canonical.join("dot-grok"),
    ] {
        let q = request(Harness::Grok, root.clone());
        let r = registry
            .recovery_census(&q, &Cancellation::default())
            .unwrap();
        assert!(
            !r.examination_complete,
            "missing data.sqlite on {} must not claim complete: {:?}",
            root.display(),
            r.coverage
        );
        assert_eq!(r.coverage.len(), 1);
        assert_eq!(r.coverage[0].driver.as_deref(), Some("grok-sqlite-v1"));
        assert_eq!(r.coverage[0].reasons, ["source_missing"]);
        assert_eq!(r.sessions.len(), 2);
        assert_eq!(r.sessions[0].record.session_id, "dir-only");
        assert_eq!(r.sessions[1].record.session_id, "idx-sess");
        r.validate(&q, &registry).unwrap();
    }
}

#[test]
fn mixed_grok_root_report_decodes_statelessly_after_root_move_and_exposes_driver_set_coverage() {
    let home = FixtureHome::new().unwrap();
    let mixed = home.path().join("mixed-grok");
    fs::create_dir_all(mixed.join("agent-host/sessions/g2")).unwrap();
    home.write(
        format!(
            "mixed-grok/sessions/{}/g1/summary.json",
            encoded_work_path()
        ),
        b"{}",
    )
    .unwrap();
    let c_data = Connection::open(mixed.join("agent-host/data.sqlite")).unwrap();
    c_data
        .execute_batch(&format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:g2',
                 '{{\"workspacePaths\":[\"{}/g2\"]}}'
             );",
            work_path()
        ))
        .unwrap();
    drop(c_data);
    let c_sess = Connection::open(mixed.join("agent-host/sessions/g2/session.sqlite")).unwrap();
    c_sess
        .execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHost:listingProjection',
                 '{\"updatedAtMs\":1788087600000}'
             );",
        )
        .unwrap();
    drop(c_sess);

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();
    let query = request(Harness::Grok, canonical.join("mixed-grok"));
    let mixed_report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(mixed_report.examination_complete);
    assert_eq!(mixed_report.sessions.len(), 2);
    assert_eq!(mixed_report.coverage.len(), 2);
    let mixed_bytes = serde_json::to_vec(&mixed_report).unwrap();

    // Also emit a genuine single-driver legacy-only report after moving `agent-host` away,
    // then move the entire `mixed-grok` root to an archive location.
    let single_only_dir = home.path().join("moved-agent-host");
    fs::rename(mixed.join("agent-host"), &single_only_dir).unwrap();
    let single_driver_report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert_eq!(single_driver_report.coverage.len(), 1);
    let single_driver_bytes = serde_json::to_vec(&single_driver_report).unwrap();

    fs::rename(&mixed, home.path().join("archived-mixed-grok")).unwrap();

    // Both stored reports decode statelessly after `mixed-grok` no longer exists on disk,
    // and comparing `coverage` driver IDs distinguishes the 2-driver scan from the 1-driver subset.
    let decoded_mixed = RecoveryCensusReport::from_json(&mixed_bytes, &query, &registry).unwrap();
    let expected_drivers = BTreeSet::from(["grok-sqlite-v1", "grok-session-directory-v1"]);
    let actual_mixed_drivers: BTreeSet<&str> = decoded_mixed
        .coverage
        .iter()
        .filter_map(|item| item.driver.as_deref())
        .collect();
    assert_eq!(actual_mixed_drivers, expected_drivers);

    let decoded_single =
        RecoveryCensusReport::from_json(&single_driver_bytes, &query, &registry).unwrap();
    let actual_single_drivers: BTreeSet<&str> = decoded_single
        .coverage
        .iter()
        .filter_map(|item| item.driver.as_deref())
        .collect();
    assert_ne!(actual_single_drivers, expected_drivers);
}

fn encode_varint_test(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(val & 0x7f).unwrap();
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

fn encode_agy_raw_summary_blob(summary_payload_len: usize, created_epoch_secs: u64) -> Vec<u8> {
    let mut ts = Vec::new();
    encode_varint_test(1 << 3, &mut ts);
    encode_varint_test(created_epoch_secs, &mut ts);

    let mut blob = Vec::new();
    encode_varint_test((1 << 3) | 2, &mut blob);
    encode_varint_test(u64::try_from(summary_payload_len).unwrap(), &mut blob);
    blob.resize(blob.len() + summary_payload_len, b'S');
    encode_varint_test((7 << 3) | 2, &mut blob);
    encode_varint_test(u64::try_from(ts.len()).unwrap(), &mut blob);
    blob.extend_from_slice(&ts);
    blob
}

fn encode_agy_trajectory_metadata_blob(
    uri: &[u8],
    padding_len: usize,
    is_subagent: bool,
) -> Vec<u8> {
    let mut ts = Vec::new();
    encode_varint_test(1 << 3, &mut ts);
    encode_varint_test(1_788_084_000, &mut ts);

    let mut blob = Vec::new();
    encode_varint_test((2 << 3) | 2, &mut blob);
    encode_varint_test(u64::try_from(ts.len()).unwrap(), &mut blob);
    blob.extend_from_slice(&ts);
    encode_varint_test((7 << 3) | 2, &mut blob);
    encode_varint_test(u64::try_from(uri.len()).unwrap(), &mut blob);
    blob.extend_from_slice(uri);
    if padding_len > 0 {
        // Unknown wire field 99 (length-delimited) wire-skipped by extract_trajectory_metadata.
        encode_varint_test((99 << 3) | 2, &mut blob);
        encode_varint_test(u64::try_from(padding_len).unwrap(), &mut blob);
        blob.resize(blob.len() + padding_len, b'P');
    }
    if is_subagent {
        encode_varint_test(17 << 3, &mut blob);
        encode_varint_test(1, &mut blob);
    }
    blob
}

#[test]
fn recovery_agy_allows_large_raw_summary_blobs_above_max_record_bytes_and_isolates_oversized_blob()
{
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-blobs");
    fs::create_dir_all(&agy_root).unwrap();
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
         );",
    )
    .unwrap();
    let ws = format!("[\"{}/agy\"]", work_file_uri_prefix());
    let blob_5k = encode_agy_raw_summary_blob(5_000, 1_788_084_000);
    let blob_70k = encode_agy_raw_summary_blob(70_000, 1_788_084_000);
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-5k', ?1, '2026-08-30 11:10:00+00:00', 0, '', ?2)",
        rusqlite::params![ws, blob_5k],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-70k', ?1, '2026-08-30 11:05:00+00:00', 0, '', ?2)",
        rusqlite::params![ws, blob_70k],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-null', ?1, '2026-08-30 11:00:00+00:00', 0, '', NULL)",
        rusqlite::params![ws],
    )
    .unwrap();
    drop(conn);

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // Test default max_record_bytes = 4_096 with 5 KB and 70 KB raw_summary blobs!
    let mut query = request(Harness::Agy, canonical.join("agy-blobs"));
    query.limits.max_metadata_bytes = 512_000;
    query.limits.max_record_bytes = 4_096;
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete, "{:?}", report.coverage);
    assert_eq!(report.matched_total, Some(3));
    assert_eq!(report.sessions.len(), 3);
    assert_eq!(
        report.sessions[0].record.created_at.as_deref(),
        Some("2026-08-30T10:00:00Z")
    );
    report.validate(&query, &registry).unwrap();

    // Add a > 262,144-byte raw_summary row: only that row fails with source_unreadable, keeping siblings.
    let conn = Connection::open(&sum_db).unwrap();
    let blob_300k = encode_agy_raw_summary_blob(300_000, 1_788_084_000);
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-oversized', ?1, '2026-08-30 11:20:00+00:00', 0, '', ?2)",
        rusqlite::params![ws, blob_300k],
    )
    .unwrap();
    drop(conn);

    query.limits.max_metadata_bytes = 1_048_576;
    let partial = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!partial.examination_complete);
    assert_eq!(partial.sessions.len(), 3);
    assert_eq!(partial.coverage[0].reasons, ["source_unreadable"]);
    partial.validate(&query, &registry).unwrap();
}

#[test]
fn recovery_agy_enforces_per_row_metadata_reads_subagent_accounting_and_invalid_timestamps() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-reads");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();
    let sum_db = agy_root.join("conversation_summaries.db");
    let conn = Connection::open(&sum_db).unwrap();
    let ws = format!("[\"{}/agy\"]", work_file_uri_prefix());
    conn.execute_batch(&format!(
        "CREATE TABLE conversation_summaries (
             conversation_id TEXT PRIMARY KEY,
             workspace_uris TEXT NOT NULL,
             last_modified_time DATETIME NOT NULL,
             nesting_depth INTEGER NOT NULL DEFAULT 0,
             parent_conversation_id TEXT NOT NULL DEFAULT '',
             raw_summary BLOB
         );
         INSERT INTO conversation_summaries VALUES
             ('agy-1', '{ws}', '2026-08-30 11:30:00+00:00', 0, '', NULL),
             ('agy-2', '{ws}', '2026-08-30 11:20:00+00:00', 0, '', NULL),
             ('agy-sub', '{ws}', '2026-08-30 11:10:00+00:00', 1, 'agy-1', NULL),
             ('agy-bad-ts', '{ws}', 'not-a-timestamp', 0, '', NULL);"
    ))
    .unwrap();
    drop(conn);

    // Sibling conversations/agy-sub.db WITHOUT trajectory_metadata_blob must NOT resurrect agy-sub in fallback!
    let sub_conn = Connection::open(conv_dir.join("agy-sub.db")).unwrap();
    sub_conn
        .execute_batch("CREATE TABLE steps (step_index INTEGER PRIMARY KEY, step_payload BLOB);")
        .unwrap();
    drop(sub_conn);

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // Tight max_metadata_reads = 2 stops after 2 summary rows.
    let mut tight = request(Harness::Agy, canonical.join("agy-reads"));
    tight.limits.max_metadata_reads = 2;
    let partial = registry
        .recovery_census(&tight, &Cancellation::default())
        .unwrap();
    assert!(!partial.examination_complete);
    assert_eq!(partial.coverage[0].metadata_reads, 2);
    assert_eq!(partial.coverage[0].reasons, ["metadata_reads_limit"]);
    assert_eq!(partial.sessions.len(), 2);
    partial.validate(&tight, &registry).unwrap();

    // Full budget examines all 4 summary rows (including subagent candidate accounting and invalid timestamp normalization)
    // and does NOT re-emit agy-sub from conversations/agy-sub.db.
    let full = request(Harness::Agy, canonical.join("agy-reads"));
    let report = registry
        .recovery_census(&full, &Cancellation::default())
        .unwrap();
    assert!(report.examination_complete, "{:?}", report.coverage);
    assert_eq!(report.coverage[0].metadata_reads, 4);
    assert_eq!(report.coverage[0].candidates_examined, 4);
    assert_eq!(report.coverage[0].invalid_timestamps, 1);
    assert_eq!(report.sessions.len(), 3);
    assert!(report
        .sessions
        .iter()
        .all(|s| s.record.session_id != "agy-sub"));
    let bad_ts_row = report
        .sessions
        .iter()
        .find(|s| s.record.session_id == "agy-bad-ts")
        .unwrap();
    assert!(bad_ts_row.record.updated_at.is_none());
    report.validate(&full, &registry).unwrap();
}

#[test]
fn recovery_agy_fallback_enforces_metadata_bytes_and_runs_after_missing_summaries_table() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-fallback");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    let uri = format!("{}/agy-fb", work_file_uri_prefix());
    let blob_top = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 200, false);
    let blob_sub = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 120, true);
    assert!(blob_top.len() >= 200);

    for (name, blob) in [("agy-orphan.db", &blob_top), ("agy-fb-sub.db", &blob_sub)] {
        let cdb = Connection::open(conv_dir.join(name)).unwrap();
        cdb.execute_batch(
            "CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        cdb.execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![blob],
        )
        .unwrap();
        drop(cdb);
    }

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // Case 1: fallback-only store with max_metadata_bytes = 1 stops with metadata_bytes_limit.
    let mut byte_tight = request(Harness::Agy, canonical.join("agy-fallback"));
    byte_tight.limits.max_metadata_bytes = 1;
    let stopped = registry
        .recovery_census(&byte_tight, &Cancellation::default())
        .unwrap();
    assert!(!stopped.examination_complete);
    assert!(stopped.sessions.is_empty());
    assert_eq!(stopped.coverage[0].reasons, ["metadata_bytes_limit"]);
    assert_eq!(stopped.coverage[0].metadata_bytes_read, 1);
    stopped.validate(&byte_tight, &registry).unwrap();

    // Case 2: fallback-only store with sufficient bytes charges BOTH excluded subagent and top-level DB blobs.
    let full_fb = request(Harness::Agy, canonical.join("agy-fallback"));
    let complete_fb = registry
        .recovery_census(&full_fb, &Cancellation::default())
        .unwrap();
    assert!(
        complete_fb.examination_complete,
        "{:?}",
        complete_fb.coverage
    );
    assert_eq!(complete_fb.sessions.len(), 1);
    assert_eq!(complete_fb.sessions[0].record.session_id, "agy-orphan");
    assert_eq!(
        complete_fb.coverage[0].metadata_bytes_read,
        blob_top.len() + blob_sub.len()
    );
    complete_fb.validate(&full_fb, &registry).unwrap();

    // Case 3: conversation_summaries.db present without conversation_summaries table still runs fallback
    // while keeping partial source_unreadable coverage.
    let bad_sum = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
    bad_sum
        .execute_batch("CREATE TABLE other (id TEXT PRIMARY KEY);")
        .unwrap();
    drop(bad_sum);

    let after_missing_table = registry
        .recovery_census(&full_fb, &Cancellation::default())
        .unwrap();
    assert!(!after_missing_table.examination_complete);
    assert_eq!(
        after_missing_table.coverage[0].reasons,
        ["source_unreadable"]
    );
    assert_eq!(after_missing_table.sessions.len(), 1);
    assert_eq!(
        after_missing_table.sessions[0].record.session_id,
        "agy-orphan"
    );
    after_missing_table.validate(&full_fb, &registry).unwrap();
}

#[test]
fn recovery_agy_fallback_allows_blobs_above_max_record_bytes_and_isolates_oversized_blob() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-fb-blobs");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    let uri = format!("{}/agy-fb-large", work_file_uri_prefix());
    let blob_5k = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 5_000, false);
    let blob_70k = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 70_000, false);
    assert!(blob_5k.len() > 4_096);
    assert!(blob_70k.len() > 65_536);

    for (name, blob) in [("bbb-5k.db", &blob_5k), ("ccc-70k.db", &blob_70k)] {
        let cdb = Connection::open(conv_dir.join(name)).unwrap();
        cdb.execute_batch(
            "CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        cdb.execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![blob],
        )
        .unwrap();
        drop(cdb);
    }

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // Both >4096-byte and >65536-byte fallback blobs succeed at max_record_bytes = 4096 and 65536!
    for rec_cap in [4_096_usize, 65_536_usize] {
        let mut query = request(Harness::Agy, canonical.join("agy-fb-blobs"));
        query.limits.max_metadata_bytes = 512_000;
        query.limits.max_record_bytes = rec_cap;
        let report = registry
            .recovery_census(&query, &Cancellation::default())
            .unwrap();
        assert!(report.examination_complete, "{:?}", report.coverage);
        assert_eq!(report.sessions.len(), 2);
        assert_eq!(
            report.coverage[0].metadata_bytes_read,
            blob_5k.len() + blob_70k.len()
        );
        report.validate(&query, &registry).unwrap();
    }

    // An oversized (> 262,144-byte) first fallback DB is isolated as source_unreadable without aborting later siblings!
    let blob_300k = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 300_000, false);
    let huge_cdb = Connection::open(conv_dir.join("aaa-oversized.db")).unwrap();
    huge_cdb
        .execute_batch("CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);")
        .unwrap();
    huge_cdb
        .execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![blob_300k],
        )
        .unwrap();
    drop(huge_cdb);

    let mut query = request(Harness::Agy, canonical.join("agy-fb-blobs"));
    query.limits.max_metadata_bytes = 1_048_576;
    query.limits.max_record_bytes = 4_096;
    let partial = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!partial.examination_complete);
    assert_eq!(partial.coverage[0].reasons, ["source_unreadable"]);
    assert_eq!(partial.sessions.len(), 2);
    partial.validate(&query, &registry).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovery_agy_column_conversion_failures_enforce_byte_limits_and_verified_fallback_rules() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-col-err");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    let sum_db = agy_root.join("conversation_summaries.db");
    let conn = Connection::open(&sum_db).unwrap();
    let ws = format!("[\"{}/agy\"]", work_file_uri_prefix());
    let summary_blob = encode_agy_raw_summary_blob(300, 1_788_084_000);
    let huge_bad_depth = "d".repeat(500);
    conn.execute_batch(
        "CREATE TABLE conversation_summaries (
             conversation_id TEXT PRIMARY KEY,
             workspace_uris TEXT NOT NULL,
             last_modified_time DATETIME NOT NULL,
             nesting_depth,
             parent_conversation_id TEXT NOT NULL DEFAULT '',
             raw_summary BLOB
         );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-bad-depth', ?1, '2026-08-30 11:20:00+00:00', ?2, '', ?3)",
        rusqlite::params![ws, huge_bad_depth, summary_blob],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-warn-valid-db', 'not-json', '2026-08-30 11:10:00+00:00', 0, '', NULL)",
        [],
    )
    .unwrap();
    drop(conn);

    // `agy-bad-depth` has a sibling DB WITHOUT trajectory_metadata_blob -> must NOT be resurrected!
    let unverified = Connection::open(conv_dir.join("agy-bad-depth.db")).unwrap();
    unverified
        .execute_batch("CREATE TABLE steps (step_index INTEGER PRIMARY KEY, step_payload BLOB);")
        .unwrap();
    drop(unverified);

    // `agy-warn-valid-db` has a sibling DB WITH valid top-level trajectory_metadata_blob -> MUST be recovered!
    let uri = format!("{}/agy-recovered", work_file_uri_prefix());
    let valid_blob = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 32, false);
    let verified = Connection::open(conv_dir.join("agy-warn-valid-db.db")).unwrap();
    verified
        .execute_batch("CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);")
        .unwrap();
    verified
        .execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![valid_blob],
        )
        .unwrap();
    drop(verified);

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // 1) Tight max_record_bytes = 100 stops on the 500-byte non-integer nesting_depth column!
    let mut rec_tight = request(Harness::Agy, canonical.join("agy-col-err"));
    rec_tight.limits.max_record_bytes = 100;
    let rec_stopped = registry
        .recovery_census(&rec_tight, &Cancellation::default())
        .unwrap();
    assert!(!rec_stopped.examination_complete);
    assert_eq!(rec_stopped.coverage[0].reasons, ["record_bytes_limit"]);
    assert!(rec_stopped.sessions.is_empty());
    rec_stopped.validate(&rec_tight, &registry).unwrap();

    // 2) Tight max_metadata_bytes = 200 (with max_record_bytes = 4096) stops on loaded_bytes (~850 > 200)!
    let mut meta_tight = request(Harness::Agy, canonical.join("agy-col-err"));
    meta_tight.limits.max_metadata_bytes = 200;
    let meta_stopped = registry
        .recovery_census(&meta_tight, &Cancellation::default())
        .unwrap();
    assert!(!meta_stopped.examination_complete);
    assert_eq!(meta_stopped.coverage[0].reasons, ["metadata_bytes_limit"]);
    assert_eq!(meta_stopped.coverage[0].metadata_bytes_read, 200);
    assert!(meta_stopped.sessions.is_empty());
    meta_stopped.validate(&meta_tight, &registry).unwrap();

    // 3) Full budget examines both candidate rows (`metadata_reads == 2`, inline verified fallback
    // charging all blob bytes), recovers `agy-warn-valid-db`, and refuses to resurrect unverified `agy-bad-depth`!
    let full = request(Harness::Agy, canonical.join("agy-col-err"));
    let report = registry
        .recovery_census(&full, &Cancellation::default())
        .unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.coverage[0].reasons, ["source_unreadable"]);
    assert_eq!(report.coverage[0].metadata_reads, 2);
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].record.session_id, "agy-warn-valid-db");
    report.validate(&full, &registry).unwrap();

    // 4) One-slot candidate/read bound (`max_candidates = 1`, `max_metadata_reads = 1`):
    // a single warned summary row + verified `conversations/<id>.db` still recovers that session!
    let one_slot_root = home.path().join("agy-one-slot");
    fs::create_dir_all(one_slot_root.join("conversations")).unwrap();
    let one_sum = Connection::open(one_slot_root.join("conversation_summaries.db")).unwrap();
    one_sum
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
                 ('agy-warn-one-slot', 'not-json', '2026-08-30 11:10:00+00:00', 0, '', NULL);",
        )
        .unwrap();
    drop(one_sum);
    fs::copy(
        conv_dir.join("agy-warn-valid-db.db"),
        one_slot_root.join("conversations/agy-warn-one-slot.db"),
    )
    .unwrap();

    let mut one_slot = request(Harness::Agy, canonical.join("agy-one-slot"));
    one_slot.limits.max_candidates = 1;
    one_slot.limits.max_metadata_reads = 1;
    let one_report = registry
        .recovery_census(&one_slot, &Cancellation::default())
        .unwrap();
    assert_eq!(one_report.sessions.len(), 1);
    assert_eq!(
        one_report.sessions[0].record.session_id,
        "agy-warn-one-slot"
    );
    assert_eq!(one_report.coverage[0].candidates_examined, 1);
    assert_eq!(one_report.coverage[0].metadata_reads, 1);
    assert!(
        one_report.coverage[0].metadata_bytes_read > valid_blob.len(),
        "compound candidate read must charge both summary row and per-session blob bytes"
    );
    assert_eq!(one_report.coverage[0].reasons, ["source_unreadable"]);
    one_report.validate(&one_slot, &registry).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovery_agy_enforces_single_file_scope_vs_directory_compound_scope() {
    let home = FixtureHome::new().unwrap();
    let agy_root = home.path().join("agy-single-vs-dir");
    let conv_dir = agy_root.join("conversations");
    fs::create_dir_all(&conv_dir).unwrap();

    let sum_db = agy_root.join("conversation_summaries.db");
    let conn = Connection::open(&sum_db).unwrap();
    let ws = format!("[\"{}/agy-scope\"]", work_file_uri_prefix());
    let idx_blob = encode_agy_raw_summary_blob(64, 1_788_084_000);
    conn.execute_batch(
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
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-idx', ?1, '2026-08-30 11:30:00+00:00', 0, '', ?2)",
        rusqlite::params![ws, idx_blob],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES ('agy-warn', 'not-json', '2026-08-30 11:20:00+00:00', 0, '', NULL)",
        [],
    )
    .unwrap();
    drop(conn);

    let uri = format!("{}/agy-scope", work_file_uri_prefix());
    let valid_blob = encode_agy_trajectory_metadata_blob(uri.as_bytes(), 32, false);
    for name in ["agy-idx.db", "agy-warn.db", "agy-orphan.db"] {
        let cdb = Connection::open(conv_dir.join(name)).unwrap();
        cdb.execute_batch(
            "CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        cdb.execute(
            "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
            rusqlite::params![valid_blob],
        )
        .unwrap();
        drop(cdb);
    }

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // 1) File-shaped `source_roots[Agy] = .../conversation_summaries.db`: strictly single-file scope!
    // Never touches sibling `conversations/*.db`, so `locator == conversation_summaries.db`,
    // `agy-orphan` is not walked, and warned `agy-warn` is not inline-recovered from `conversations/agy-warn.db`.
    let file_query = request(
        Harness::Agy,
        canonical.join("agy-single-vs-dir/conversation_summaries.db"),
    );
    let file_report = registry
        .recovery_census(&file_query, &Cancellation::default())
        .unwrap();
    assert!(!file_report.examination_complete);
    assert_eq!(file_report.coverage[0].reasons, ["source_unreadable"]);
    assert_eq!(file_report.sessions.len(), 1);
    assert_eq!(file_report.sessions[0].record.session_id, "agy-idx");
    assert_eq!(
        file_report.sessions[0].record.source.locator,
        canonical.join("agy-single-vs-dir/conversation_summaries.db")
    );
    file_report.validate(&file_query, &registry).unwrap();

    // 2) Directory-shaped `source_roots[Agy] = .../agy-single-vs-dir`: compound scope!
    // Resolves `conversations/agy-idx.db` locator, inline-recovers `agy-warn`, and walks `agy-orphan`.
    let dir_query = request(Harness::Agy, canonical.join("agy-single-vs-dir"));
    let dir_report = registry
        .recovery_census(&dir_query, &Cancellation::default())
        .unwrap();
    assert!(!dir_report.examination_complete);
    assert_eq!(dir_report.coverage[0].reasons, ["source_unreadable"]);
    let ids: BTreeSet<&str> = dir_report
        .sessions
        .iter()
        .map(|s| s.record.session_id.as_str())
        .collect();
    assert_eq!(ids, BTreeSet::from(["agy-idx", "agy-orphan", "agy-warn"]));
    let idx_row = dir_report
        .sessions
        .iter()
        .find(|s| s.record.session_id == "agy-idx")
        .unwrap();
    assert_eq!(
        idx_row.record.source.locator,
        canonical.join("agy-single-vs-dir/conversations/agy-idx.db")
    );
    dir_report.validate(&dir_query, &registry).unwrap();
}

fn set_file_mtime(path: &std::path::Path, mtime: std::time::SystemTime) {
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
}

fn seed_grok_mtime_session(
    c_data: &Connection,
    ah_root: &std::path::Path,
    ws: &str,
    sid: &str,
    updated_ms: i64,
) -> std::path::PathBuf {
    c_data
        .execute(
            "INSERT INTO ItemTable VALUES (?1, ?2)",
            rusqlite::params![
                format!("agentHostDaemon:execConfig:{sid}"),
                format!("{{\"workspacePaths\":[\"{ws}\"]}}")
            ],
        )
        .unwrap();
    let dir = ah_root.join("sessions").join(sid);
    fs::create_dir_all(&dir).unwrap();
    let db = dir.join("session.sqlite");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
         INSERT INTO ItemTable VALUES (
             'agentHost:sessionManifest',
             '{{\"sessionId\":\"{sid}\",\"createdAtMs\":1700000000000}}'
         );
         INSERT INTO ItemTable VALUES (
             'agentHost:listingProjection',
             '{{\"title\":\"redacted\",\"updatedAtMs\":{updated_ms}}}'
         );"
    ))
    .unwrap();
    drop(conn);
    db
}

#[test]
fn recovery_grok_sqlite_preorders_candidates_by_db_and_wal_mtime_under_tight_budget() {
    use std::time::{Duration, UNIX_EPOCH};

    let home = FixtureHome::new().unwrap();
    let ah_root = home.path().join("grok-sqlite-mtime");
    fs::create_dir_all(ah_root.join("sessions")).unwrap();

    let c_data = Connection::open(ah_root.join("data.sqlite")).unwrap();
    c_data
        .execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
        .unwrap();

    let ws = format!("{}/proj", work_path());
    let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let recent_db_time = UNIX_EPOCH + Duration::from_secs(1_780_000_000);
    let newest_wal_time = UNIX_EPOCH + Duration::from_secs(1_790_000_000);

    for idx in 0..6 {
        let db = seed_grok_mtime_session(
            &c_data,
            &ah_root,
            &ws,
            &format!("0000-old-{idx}"),
            1_700_000_000_000 + idx,
        );
        set_file_mtime(&db, old_time);
    }
    let recent_db =
        seed_grok_mtime_session(&c_data, &ah_root, &ws, "zzzz-recent-db", 1_780_000_000_000);
    set_file_mtime(&recent_db, recent_db_time);

    let wal_db =
        seed_grok_mtime_session(&c_data, &ah_root, &ws, "yyyy-recent-wal", 1_700_000_000_000);
    let live_writer = Connection::open(&wal_db).unwrap();
    live_writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0;
             UPDATE ItemTable
             SET value = '{\"title\":\"redacted\",\"updatedAtMs\":1790000000000}'
             WHERE key = 'agentHost:listingProjection';",
        )
        .unwrap();
    set_file_mtime(&wal_db, old_time);
    let wal_sidecar = ah_root.join("sessions/yyyy-recent-wal/session.sqlite-wal");
    assert!(wal_sidecar.exists());
    set_file_mtime(&wal_sidecar, newest_wal_time);
    drop(c_data);

    let canonical = home.path().canonicalize().unwrap();
    let registry = DriverRegistry::with_default_drivers();

    // 1) Candidate budget cap: recent WAL and recent closed DB win over lexically earlier old IDs.
    let mut query = request(Harness::Grok, canonical.join("grok-sqlite-mtime"));
    query.limits.max_candidates = 2;
    let report = registry
        .recovery_census(&query, &Cancellation::default())
        .unwrap();
    assert!(!report.examination_complete);
    assert_eq!(report.coverage[0].candidates_examined, 2);
    assert_eq!(report.coverage[0].reasons, ["candidates_limit"]);
    let returned: Vec<&str> = report
        .sessions
        .iter()
        .map(|s| s.record.session_id.as_str())
        .collect();
    assert_eq!(returned, vec!["yyyy-recent-wal", "zzzz-recent-db"]);
    report.validate(&query, &registry).unwrap();

    // 2) Metadata-reads DoS bound: pre-order mtime probes charge and obey max_metadata_reads.
    let mut meta_query = request(Harness::Grok, canonical.join("grok-sqlite-mtime"));
    meta_query.limits.max_entries = 100;
    meta_query.limits.max_metadata_reads = 2;
    meta_query.limits.max_candidates = 10;
    let meta_report = registry
        .recovery_census(&meta_query, &Cancellation::default())
        .unwrap();
    assert!(!meta_report.examination_complete);
    assert_eq!(meta_report.coverage[0].metadata_reads, 2);
    assert!(meta_report.coverage[0].candidates_examined <= 2);
    assert_eq!(meta_report.coverage[0].reasons, ["metadata_reads_limit"]);
    meta_report.validate(&meta_query, &registry).unwrap();
    drop(live_writer);
}
