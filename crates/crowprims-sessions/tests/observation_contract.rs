use std::fs;
use std::path::PathBuf;

fn schema_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/crowprims/v0")
}

fn document(name: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(schema_root().join(name)).expect("contract document"))
        .expect("JSON document")
}

#[test]
fn targeted_observation_examples_and_structural_rejects() {
    let session = document("session-record.schema.json");
    for (kind, rejects) in [
        (
            "request",
            vec![
                "recovery-observation-request-extra-authority.json",
                "recovery-observation-request-unsupported-version.json",
            ],
        ),
        (
            "report",
            vec!["recovery-observation-report-missing-work.json"],
        ),
        (
            "failure",
            vec![
                "recovery-observation-failure-leaks-locator.json",
                "recovery-observation-failure-embedded-locator.json",
                "recovery-observation-failure-wrong-retryability.json",
            ],
        ),
    ] {
        let schema = document(&format!("recovery-observation-{kind}.schema.json"));
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .with_resource(
                "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
                jsonschema::Resource::from_contents(session.clone()).expect("session resource"),
            )
            .build(&schema)
            .expect("offline observation schema");
        let example = document(&format!("examples/recovery-observation-{kind}.json"));
        assert!(
            validator.is_valid(&example),
            "invalid {kind} example: {example}"
        );
        for reject in rejects {
            let value = document(&format!("rejects/{reject}"));
            assert!(!validator.is_valid(&value), "accepted {reject}");
        }
    }
    let report = document("examples/recovery-observation-report.json");
    assert_eq!(
        report["work"]["report_bytes"],
        serde_json::to_vec(&report).expect("compact report").len()
    );
}
