use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

fn load_schema(rel: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims")
        .join(rel);
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn build_validators() -> (jsonschema::Validator, jsonschema::Validator) {
    let session_schema = load_schema("v0/session-record.schema.json");
    let page_schema = load_schema("transcripts/v0/session-transcript-page.schema.json");
    let search_schema = load_schema("transcripts/v0/session-text-search-report.schema.json");

    let page_validator = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(session_schema.clone()).unwrap(),
        )
        .build(&page_schema)
        .unwrap();

    let search_validator = jsonschema::options()
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/v0/session-record.schema.json",
            jsonschema::Resource::from_contents(session_schema).unwrap(),
        )
        .with_resource(
            "https://schemas.lanyte.dev/crowprims/transcripts/v0/session-transcript-page.schema.json",
            jsonschema::Resource::from_contents(page_schema).unwrap(),
        )
        .build(&search_schema)
        .unwrap();

    (page_validator, search_validator)
}

fn sample_session_record() -> Value {
    json!({
        "contract": "crowprims/session-record/v0",
        "driver": "agy-sqlite-v1",
        "harness": "agy",
        "session_id": "00000000-0000-4000-8000-000000000001",
        "harness_version": null,
        "working_directory": "/work/project",
        "created_at": "2026-12-21T12:00:00Z",
        "updated_at": "2026-12-21T12:05:00Z",
        "provenance": {
            "working_directory": "harness-metadata",
            "created_at": "harness-metadata",
            "updated_at": "harness-metadata"
        },
        "source": {
            "kind": "sqlite",
            "locator": "/work/fixtures/conversation_summaries.db"
        },
        "compatibility": "unknown-version",
        "observed_live": false,
        "pid": null
    })
}

fn valid_page() -> Value {
    json!({
        "contract": "crowprims/session-transcript-page/v0",
        "session": sample_session_record(),
        "title": "Caf\u{00e9} session review",
        "transcript_status": "available",
        "items": [
            {
                "kind": "user",
                "seq": 0,
                "timestamp": "2026-12-21T12:00:01Z",
                "text": "Check release manifest",
                "content_truncated": false
            },
            {
                "kind": "reasoning",
                "seq": 4096,
                "timestamp": "2026-12-21T12:00:02Z",
                "summary_text": null,
                "redacted": true,
                "content_truncated": false
            },
            {
                "kind": "assistant",
                "seq": 9_007_199_254_740_991_i64,
                "timestamp": "2026-12-21T12:00:03Z",
                "text": "Manifest verified.",
                "model": "model-v1",
                "content_truncated": false
            }
        ],
        "page_truncated": false,
        "has_more": false,
        "next_cursor": "v0.cursor",
        "target_seq_matched": null,
        "warnings": [],
        "warnings_truncated": false,
        "observed_at": "2026-12-21T12:06:00Z"
    })
}

fn valid_search_report() -> Value {
    json!({
        "contract": "crowprims/session-text-search-report/v0",
        "mode": "all_terms",
        "unicode_version": "18.0.0",
        "case_fold_mode": "unicode_simple",
        "include_snippets": false,
        "include_tool_payloads": false,
        "hits": [
            {
                "session": sample_session_record(),
                "title": null,
                "transcript_status": "available",
                "matched_turn_count": 2,
                "first_match_seq": 4096,
                "snippet": null,
                "scan_truncated": false
            }
        ],
        "coverage": [
            {
                "harness": "agy",
                "store_status": "ok",
                "eligible_sessions": 1,
                "inspected_sessions": 1,
                "skipped_budget_sessions": 0,
                "bytes_capped_sessions": 0,
                "unavailable_sessions": 0,
                "discovery_truncated": false
            }
        ],
        "sessions_truncated": false,
        "results_truncated": false,
        "elapsed_limit_reached": false,
        "cancelled": false,
        "warnings": [],
        "warnings_truncated": false,
        "observed_at": "2026-12-21T12:06:00Z"
    })
}

#[test]
fn transcript_page_schema_accepts_valid_instances_and_rejects_boundary_violations() {
    let (page_validator, _) = build_validators();
    let base = valid_page();
    assert!(page_validator.is_valid(&base), "{base}");

    // Null title is permitted.
    let mut null_title = base.clone();
    null_title["title"] = Value::Null;
    assert!(page_validator.is_valid(&null_title));

    // > 256 Unicode scalar values in title is rejected (even when UTF-8 bytes <= 1024).
    let mut over_title = base.clone();
    over_title["title"] = Value::String("\u{00e9}".repeat(257));
    assert!(!page_validator.is_valid(&over_title));

    // Newline in single-line title is rejected.
    let mut multiline_title = base.clone();
    multiline_title["title"] = Value::String("line1\nline2".to_owned());
    assert!(!page_validator.is_valid(&multiline_title));

    // seq > 2^53 - 1 is rejected.
    let mut over_seq = base.clone();
    over_seq["items"][0]["seq"] = json!(9_007_199_254_740_992_u64);
    assert!(!page_validator.is_valid(&over_seq));

    // Null reasoning summary_text with redacted=false or content_truncated=true is rejected.
    let mut unredacted_null = base.clone();
    unredacted_null["items"][1]["redacted"] = json!(false);
    assert!(!page_validator.is_valid(&unredacted_null));

    // stale_cursor with non-empty items, page_truncated=true, or target_seq_matched=true is rejected.
    let mut bad_stale = base.clone();
    bad_stale["transcript_status"] = json!("stale_cursor");
    assert!(!page_validator.is_valid(&bad_stale));
    bad_stale["items"] = json!([]);
    bad_stale["has_more"] = json!(false);
    bad_stale["next_cursor"] = Value::Null;
    bad_stale["page_truncated"] = json!(true);
    assert!(!page_validator.is_valid(&bad_stale));
    bad_stale["page_truncated"] = json!(false);
    assert!(page_validator.is_valid(&bad_stale));

    // Empty items cannot claim target_seq_matched=true.
    let mut empty_matched = base;
    empty_matched["items"] = json!([]);
    empty_matched["target_seq_matched"] = json!(true);
    assert!(!page_validator.is_valid(&empty_matched));
}

#[test]
fn text_search_report_schema_enforces_hit_snippet_browse_and_unavailable_invariants() {
    let (_, search_validator) = build_validators();
    let base = valid_search_report();
    assert!(search_validator.is_valid(&base), "{base}");

    // Missing or mismatched unicode_version / case_fold_mode are rejected.
    let mut missing_unicode = base.clone();
    missing_unicode
        .as_object_mut()
        .unwrap()
        .remove("unicode_version");
    assert!(!search_validator.is_valid(&missing_unicode));
    let mut wrong_unicode = base.clone();
    wrong_unicode["unicode_version"] = json!("17.0.0");
    assert!(!search_validator.is_valid(&wrong_unicode));
    let mut missing_fold = base.clone();
    missing_fold
        .as_object_mut()
        .unwrap()
        .remove("case_fold_mode");
    assert!(!search_validator.is_valid(&missing_fold));
    let mut wrong_fold = base.clone();
    wrong_fold["case_fold_mode"] = json!("ascii");
    assert!(!search_validator.is_valid(&wrong_fold));

    // Non-null snippet when include_snippets=false is rejected.
    let mut unsolicited_snippet = base.clone();
    unsolicited_snippet["hits"][0]["snippet"] = json!("matched excerpt");
    assert!(!search_validator.is_valid(&unsolicited_snippet));

    // When include_snippets=true, <= 240 single-line Unicode scalars pass, > 240 or multiline fail.
    let mut with_snippet = base.clone();
    with_snippet["include_snippets"] = json!(true);
    with_snippet["hits"][0]["snippet"] = Value::String("\u{00fc}".repeat(240));
    assert!(search_validator.is_valid(&with_snippet));
    with_snippet["hits"][0]["snippet"] = Value::String("\u{00fc}".repeat(241));
    assert!(!search_validator.is_valid(&with_snippet));
    with_snippet["hits"][0]["snippet"] = json!("bad\rsnippet");
    assert!(!search_validator.is_valid(&with_snippet));

    // matched_turn_count=0 with non-null first_match_seq (and vice versa) is rejected.
    let mut zero_with_seq = base.clone();
    zero_with_seq["hits"][0]["matched_turn_count"] = json!(0);
    assert!(!search_validator.is_valid(&zero_with_seq));
    let mut nonzero_without_seq = base.clone();
    nonzero_without_seq["hits"][0]["first_match_seq"] = Value::Null;
    assert!(!search_validator.is_valid(&nonzero_without_seq));

    // transcript_unavailable cannot claim matched turns or scan_truncated=true.
    let mut bad_unavail = base.clone();
    bad_unavail["hits"][0]["transcript_status"] = json!("transcript_unavailable");
    bad_unavail["hits"][0]["matched_turn_count"] = json!(0);
    bad_unavail["hits"][0]["first_match_seq"] = Value::Null;
    bad_unavail["hits"][0]["scan_truncated"] = json!(true);
    assert!(!search_validator.is_valid(&bad_unavail));
    bad_unavail["hits"][0]["scan_truncated"] = json!(false);
    assert!(search_validator.is_valid(&bad_unavail));

    // browse mode requires matched_turn_count=0, first_match_seq=null, snippet=null, scan_truncated=false.
    let mut bad_browse = base;
    bad_browse["mode"] = json!("browse");
    bad_browse["hits"][0]["matched_turn_count"] = json!(0);
    bad_browse["hits"][0]["first_match_seq"] = Value::Null;
    bad_browse["hits"][0]["scan_truncated"] = json!(true);
    assert!(!search_validator.is_valid(&bad_browse));
    bad_browse["hits"][0]["scan_truncated"] = json!(false);
    assert!(search_validator.is_valid(&bad_browse));
}
