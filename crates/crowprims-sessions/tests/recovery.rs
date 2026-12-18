use crowprims_sessions::{
    Cancellation, CensusCwd, CensusCwdMode, CensusLimits, CensusTime, DriverRegistry, Harness,
    RecoveryCensusReport, RecoveryCensusRequest, UnknownTimePolicy,
};
use crowprims_testkit::FixtureHome;
use rusqlite::Connection;
use std::collections::BTreeMap;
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
    use std::collections::BTreeSet;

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
