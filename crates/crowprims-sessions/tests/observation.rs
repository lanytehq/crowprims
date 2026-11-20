use crowprims_sessions::{
    Cancellation, CensusLimits, CensusTime, DriverRegistry, Harness, ObservationIdentity,
    ObservationLimits, RecoveryCensusRequest, RecoveryObservationRequest, SessionSource,
    SourceKind, UnknownTimePolicy,
};
use crowprims_testkit::FixtureHome;
use std::collections::BTreeMap;
use std::fs;
use std::path::Component;

fn expected_metadata_reads(path: &std::path::Path) -> usize {
    let component_reads = path
        .components()
        .filter(|component| !matches!(component, Component::Prefix(_)))
        .count();
    component_reads * 2 + 4
}

fn assert_contract(kind: &str, value: &impl serde::Serialize) {
    let root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0");
    let read = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&fs::read(root.join(name)).expect("contract document"))
            .expect("contract JSON")
    };
    let session = read("session-record.schema.json");
    let schema = read(&format!("recovery-observation-{kind}.schema.json"));
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(session).expect("session resource"),
        )
        .build(&schema)
        .expect("offline schema");
    let value = serde_json::to_value(value).expect("runtime JSON");
    assert!(
        validator.is_valid(&value),
        "invalid runtime {kind}: {value}"
    );
}

fn selected(request_root: &std::path::Path, session_id: &str) -> RecoveryObservationRequest {
    let root = request_root.canonicalize().expect("canonical fixture root");
    RecoveryObservationRequest {
        contract: "crowprims/recovery-observation-request/v0".into(),
        source_root: root.clone(),
        identity: ObservationIdentity {
            harness: Harness::Codex,
            driver: "codex-session-meta-v1".into(),
            session_id: session_id.into(),
            source: SessionSource {
                kind: SourceKind::Jsonl,
                locator: root.join("2020/01/01/rollout-target.jsonl"),
            },
        },
        limits: ObservationLimits {
            max_metadata_reads: 64,
            max_metadata_bytes: 65_536,
            max_record_bytes: 65_536,
            max_report_bytes: 8_192,
            max_elapsed_ms: 30_000,
        },
    }
}

#[test]
fn dense_directory_observes_only_selected_metadata_leaf() {
    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary
        .path()
        .canonicalize()
        .expect("canonical fixture root");
    let directory = root.join("2020/01/01");
    fs::create_dir_all(&directory).expect("fixture directory");
    for index in 0..2_500 {
        fs::write(
            directory.join(format!("rollout-sibling-{index:04}.jsonl")),
            b"\n",
        )
        .expect("sibling metadata leaf");
    }
    let locator = directory.join("rollout-target.jsonl");
    fs::write(
        &locator,
        b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"target\",\"timestamp\":\"2026-09-16T10:00:00Z\",\"cwd\":\"/synthetic/project\",\"cli_version\":\"0.151.0\"}}\n",
    )
    .expect("selected metadata leaf");
    let request = RecoveryObservationRequest {
        contract: "crowprims/recovery-observation-request/v0".into(),
        source_root: root,
        identity: ObservationIdentity {
            harness: Harness::Codex,
            driver: "codex-session-meta-v1".into(),
            session_id: "target".into(),
            source: SessionSource {
                kind: SourceKind::Jsonl,
                locator,
            },
        },
        limits: ObservationLimits {
            max_metadata_reads: 64,
            max_metadata_bytes: 65_536,
            max_record_bytes: 65_536,
            max_report_bytes: 8_192,
            max_elapsed_ms: 30_000,
        },
    };
    let report = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect("targeted observation");
    assert_eq!(report.record.session_id, "target");
    assert_eq!(report.work.entries_visited, 0);
    assert_eq!(
        report.work.metadata_reads,
        expected_metadata_reads(&report.record.source.locator)
    );
    assert!(report.work.metadata_bytes_read > 0);
    let encoded = serde_json::to_vec(&report).expect("report JSON");
    assert_eq!(report.work.report_bytes, encoded.len());
    assert_contract("report", &report);
}

#[test]
fn mismatch_and_malformed_record_charge_attempted_metadata() {
    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary.path().canonicalize().expect("fixture root");
    let directory = root.join("2020/01/01");
    fs::create_dir_all(&directory).expect("fixture directory");
    let path = directory.join("rollout-target.jsonl");
    let body = b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"target\"}}\n";
    fs::write(&path, body).expect("metadata leaf");
    let request = selected(&root, "forged-id");
    let registry = DriverRegistry::with_default_drivers();
    let failed = registry
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect_err("mismatched identity");
    assert_eq!(serde_json::to_value(failed.code).unwrap(), "source_changed");
    assert_eq!(failed.work.entries_visited, 0);
    assert_eq!(failed.work.metadata_bytes_read, body.len());
    assert_contract("failure", &failed);
    fs::write(&path, b"malformed\n").expect("malformed metadata leaf");
    let failed = registry
        .recovery_observe_identity(&selected(&root, "target"), &Cancellation::default())
        .expect_err("malformed first record");
    assert_eq!(
        serde_json::to_value(failed.code).unwrap(),
        "source_unreadable"
    );
    assert_eq!(failed.work.metadata_bytes_read, b"malformed\n".len());
}

#[test]
fn request_shape_and_metadata_budget_fail_before_content() {
    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary.path().canonicalize().expect("fixture root");
    let mut request = selected(&root, "target");
    let absent = DriverRegistry::new()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect_err("unregistered driver");
    assert_eq!(
        serde_json::to_value(absent.code).unwrap(),
        "unsupported_driver"
    );
    request.identity.source.locator = root.join("2020/01/01/not-a-rollout.jsonl");
    assert_eq!(
        serde_json::to_value(request.validate().unwrap_err().code).unwrap(),
        "unsupported_driver"
    );
    request.identity.source.locator = root.join("2020/01/01/rollout-target.jsonl");
    request.limits.max_metadata_reads = 1;
    let failed = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect_err("metadata read budget");
    assert_eq!(
        serde_json::to_value(failed.code).unwrap(),
        "budget_exhausted"
    );
    assert_eq!(failed.work.metadata_reads, 1);
    assert_eq!(failed.work.metadata_bytes_read, 0);
}

#[test]
fn grok_summary_content_is_neither_parsed_nor_read() {
    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary.path().canonicalize().expect("fixture root");
    let encoded_cwd = if cfg!(windows) {
        "C%3A%2Fsynthetic%2Fproject"
    } else {
        "%2Fsynthetic%2Fproject"
    };
    let directory = root.join(encoded_cwd).join("session-1");
    fs::create_dir_all(&directory).expect("Grok directory");
    fs::write(directory.join("summary.json"), b"intentionally not JSON").expect("summary leaf");
    let request = RecoveryObservationRequest {
        contract: "crowprims/recovery-observation-request/v0".into(),
        source_root: root.clone(),
        identity: ObservationIdentity {
            harness: Harness::Grok,
            driver: "grok-session-directory-v1".into(),
            session_id: "session-1".into(),
            source: SessionSource {
                kind: SourceKind::Json,
                locator: directory.join("summary.json"),
            },
        },
        limits: ObservationLimits {
            max_metadata_reads: 64,
            max_metadata_bytes: 1,
            max_record_bytes: 65_536,
            max_report_bytes: 8_192,
            max_elapsed_ms: 30_000,
        },
    };
    let report = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect("Grok path observation");
    assert_eq!(report.record.session_id, "session-1");
    let cwd = if cfg!(windows) {
        "C:/synthetic/project"
    } else {
        "/synthetic/project"
    };
    assert_eq!(
        report.record.working_directory.as_deref(),
        Some(std::path::Path::new(cwd))
    );
    assert_eq!(report.work.metadata_bytes_read, 0);
    assert_eq!(
        report.work.metadata_reads,
        expected_metadata_reads(&report.record.source.locator)
    );
}

#[test]
fn final_path_revalidation_is_charged_and_bounded() {
    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary.path().canonicalize().expect("fixture root");
    let directory = root.join("2020/01/01");
    fs::create_dir_all(&directory).expect("fixture directory");
    let body = b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"target\",\"timestamp\":\"2026-09-16T10:00:00Z\",\"cwd\":\"/synthetic/project\",\"cli_version\":\"0.151.0\"}}\n";
    fs::write(directory.join("rollout-target.jsonl"), body).expect("metadata leaf");
    let mut request = selected(&root, "target");
    let required = expected_metadata_reads(&request.identity.source.locator);
    request.limits.max_metadata_reads = required - 1;
    let failed = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect_err("post-read path validation must fit the shared read bound");
    assert_eq!(
        serde_json::to_value(failed.code).unwrap(),
        "budget_exhausted"
    );
    assert_eq!(failed.work.metadata_reads, required - 1);
    assert_eq!(failed.work.metadata_bytes_read, body.len());
    assert_contract("failure", &failed);
}

#[cfg(unix)]
#[test]
fn linked_parent_is_refused_before_selected_leaf_read() {
    use std::os::unix::fs::symlink;

    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary.path().canonicalize().expect("fixture root");
    let actual = root.join("actual/01/01");
    fs::create_dir_all(&actual).expect("actual directory");
    fs::write(actual.join("rollout-target.jsonl"), b"not observed").expect("metadata leaf");
    symlink(root.join("actual"), root.join("2020")).expect("linked parent");
    let failed = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&selected(&root, "target"), &Cancellation::default())
        .expect_err("linked parent refusal");
    assert_eq!(serde_json::to_value(failed.code).unwrap(), "source_refused");
    assert_eq!(failed.work.entries_visited, 0);
    assert_eq!(failed.work.metadata_bytes_read, 0);
}

#[cfg(unix)]
#[test]
fn linked_ancestor_above_source_root_is_refused() {
    use std::os::unix::fs::symlink;

    let temporary = FixtureHome::new().expect("temporary fixture");
    let base = temporary.path().canonicalize().expect("fixture root");
    let actual_root = base.join("actual/sessions");
    let directory = actual_root.join("2020/01/01");
    fs::create_dir_all(&directory).expect("actual directory");
    fs::write(
        directory.join("rollout-target.jsonl"),
        b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"target\"}}\n",
    )
    .expect("metadata leaf");
    symlink(base.join("actual"), base.join("alias")).expect("linked ancestor");
    let mut request = selected(&actual_root, "target");
    request.source_root = base.join("alias/sessions");
    request.identity.source.locator = request.source_root.join("2020/01/01/rollout-target.jsonl");
    let failed = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect_err("linked ancestor refusal");
    assert_eq!(serde_json::to_value(failed.code).unwrap(), "source_refused");
    assert_eq!(failed.work.entries_visited, 0);
    assert_eq!(failed.work.metadata_bytes_read, 0);
}

#[cfg(windows)]
#[test]
fn linked_ancestor_above_source_root_is_refused() {
    use std::os::windows::fs::symlink_dir;

    let temporary = FixtureHome::new().expect("temporary fixture");
    let base = temporary.path().canonicalize().expect("fixture root");
    let actual_root = base.join("actual/sessions");
    let directory = actual_root.join("2020/01/01");
    fs::create_dir_all(&directory).expect("actual directory");
    fs::write(
        directory.join("rollout-target.jsonl"),
        b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"target\"}}\n",
    )
    .expect("metadata leaf");
    symlink_dir(base.join("actual"), base.join("alias")).expect("linked ancestor");
    let mut request = selected(&actual_root, "target");
    request.source_root = base.join("alias/sessions");
    request.identity.source.locator = request.source_root.join("2020/01/01/rollout-target.jsonl");
    let failed = DriverRegistry::with_default_drivers()
        .recovery_observe_identity(&request, &Cancellation::default())
        .expect_err("linked ancestor refusal");
    assert_eq!(serde_json::to_value(failed.code).unwrap(), "source_refused");
    assert_eq!(failed.work.entries_visited, 0);
    assert_eq!(failed.work.metadata_bytes_read, 0);
}

#[test]
fn targeted_record_matches_census_normalization() {
    let temporary = FixtureHome::new().expect("temporary fixture");
    let root = temporary.path().canonicalize().expect("fixture root");
    let directory = root.join("2020/01/01");
    fs::create_dir_all(&directory).expect("fixture directory");
    fs::write(
        directory.join("rollout-target.jsonl"),
        b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"target\",\"timestamp\":\"2026-09-16T10:00:00Z\",\"cwd\":\"/synthetic/project\",\"cli_version\":\"0.151.0\"}}\n",
    )
    .expect("metadata leaf");
    let registry = DriverRegistry::with_default_drivers();
    let targeted = registry
        .recovery_observe_identity(&selected(&root, "target"), &Cancellation::default())
        .expect("targeted observation");
    let census = registry
        .recovery_census(
            &RecoveryCensusRequest {
                contract: "crowprims/recovery-census-request/v0".into(),
                harnesses: vec![Harness::Codex],
                source_roots: BTreeMap::from([(Harness::Codex, root)]),
                cwd: None,
                time: CensusTime {
                    from_inclusive: None,
                    before_exclusive: None,
                    unknown: UnknownTimePolicy::Include,
                },
                limits: CensusLimits {
                    max_results: 10,
                    max_entries: 100,
                    max_metadata_reads: 100,
                    max_candidates: 100,
                    max_metadata_bytes: 65_536,
                    max_record_bytes: 65_536,
                    max_report_bytes: 65_536,
                    max_warnings: 10,
                    max_elapsed_ms: 30_000,
                },
            },
            &Cancellation::default(),
        )
        .expect("census");
    assert_eq!(census.sessions.len(), 1);
    assert_eq!(
        serde_json::to_value(&targeted.record).unwrap(),
        serde_json::to_value(&census.sessions[0].record).unwrap()
    );
}
