use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn family_root() -> PathBuf {
    repo_root().join("schemas/crowprims/controllers/v0")
}

fn load_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("read fixture/schema file")).expect("valid JSON")
}

fn load_dialect_pins() -> BTreeMap<String, Value> {
    let mut pins = BTreeMap::new();
    let dir = family_root().join("packet-v1/dialect-pins");
    for entry in fs::read_dir(&dir).expect("dialect-pins dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let doc = load_json(&path);
        let id = doc["dialect_id"].as_str().expect("dialect_id").to_string();
        pins.insert(id, doc);
    }
    pins
}

fn has_forbidden_method(method_val: Option<&str>) -> bool {
    const FORBIDDEN: [&str; 5] = [
        "turn/steer",
        "command/exec",
        "thread/shellcommand",
        "config/batchwrite",
        "config/value/write",
    ];
    let Some(raw) = method_val else {
        return false;
    };
    raw.split('+')
        .any(|part| FORBIDDEN.contains(&part.trim().to_ascii_lowercase().as_str()))
}

#[test]
fn controllers_v0_schemas_and_fixtures_conform() {
    assert_eq!(crowprims_controllers::CONTRACT_VERSION, "controllers/v0");
    assert_eq!(
        crowprims_controllers::SEMANTIC_LAYER_ID,
        "controllers/v0-semantics"
    );

    let root = family_root();
    let schemas = [
        "attachment-handle",
        "operation-request",
        "operation-outcome",
        "observation-record",
        "callback-request",
        "callback-answer",
        "capability-report",
        "evidence-export",
    ];

    for name in schemas {
        let schema_path = root.join(format!("{name}.schema.json"));
        let schema = load_json(&schema_path);
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap_or_else(|e| panic!("compile schema {name}: {e}"));

        let conf_dir = root.join("fixtures").join(name).join("conforming");
        let mut conf_count = 0usize;
        for entry in fs::read_dir(&conf_dir).expect("conforming dir") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            conf_count += 1;
            let doc = load_json(&path);
            assert!(
                validator.is_valid(&doc),
                "{name} conforming fixture {} failed validation",
                path.display()
            );
        }
        assert!(conf_count > 0, "{name} has no conforming fixtures");

        let neg_dir = root.join("fixtures").join(name).join("negative");
        let expected: BTreeMap<String, Value> = serde_json::from_slice(
            &fs::read(neg_dir.join("expected.json")).expect("expected.json"),
        )
        .expect("parse expected.json");
        for (file_name, exp) in &expected {
            let path = neg_dir.join(file_name);
            let doc = load_json(&path);
            let errors: Vec<_> = validator.iter_errors(&doc).collect();
            assert!(
                !errors.is_empty(),
                "{name} negative fixture {file_name} unexpectedly passed validation"
            );
            let mentions = exp["mentions"].as_str().expect("mentions string");
            let matched = errors.iter().any(|err| {
                err.instance_path.to_string().contains(mentions)
                    || err.schema_path.to_string().contains(mentions)
                    || err.to_string().contains(mentions)
            });
            assert!(
                matched,
                "{name} negative fixture {file_name} failed, but did not mention {mentions}: {errors:?}"
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_violations(fix: &Value) -> Vec<&'static str> {
    let mut v = Vec::new();
    let att = &fix["attachment"];
    let cap = &fix["capability"];
    let req = &fix["request"];
    let out = &fix["outcome"];
    let op = req["operation"].as_str().expect("operation");
    let op_key = match op {
        "start-turn" => "start_turn",
        "queue-turn" => "queue_turn",
        "modify-in-progress-turn" => "modify_in_progress_turn",
        "interrupt" => "interrupt",
        "reconcile-target-state" => "reconcile_target_state",
        "rejoin-owned-attachment" => "rejoin_owned_attachment",
        _ => panic!("unknown operation {op}"),
    };
    let op_desc = &cap["operations"][op_key];
    let inp = &req["input"];
    let corr = &out["native_correlation"];

    // SEM-C01: outcome<->request binding + target identity & attachment_id binding pre-I/O
    let mut outcome_bound = out["request_id"] == req["request_id"]
        && out["attachment_id"] == req["attachment_id"]
        && out["attachment_generation"] == req["attachment_generation"]
        && out["operation"] == op;
    if !corr.is_null() {
        if corr["thread_id"] != req["target_id"] {
            outcome_bound = false;
        }
        let expected_corr_id = if inp.is_null() {
            &Value::Null
        } else {
            &inp["client_correlation_id"]
        };
        if &corr["client_correlation_id"] != expected_corr_id {
            outcome_bound = false;
        }
    }
    let target_ok = req["attachment_id"] == att["attachment_id"]
        && req["target_id"] == att["target_identity"]["native_target_id"];
    let rejected_target_mismatch = out["outcome"] == "not-sent"
        && out["native_io_performed"] == false
        && out["reason_code"] == "target-mismatch-pre-io";
    if !outcome_bound || (!target_ok && !rejected_target_mismatch) {
        v.push("SEM-C01");
    }

    // SEM-C02: generation binding for all ops + authorization fence + UDS remote_control_status
    if req["attachment_generation"] != att["owner_generation"] {
        let rejected_gen_mismatch = out["outcome"] == "not-sent"
            && out["native_io_performed"] == false
            && out["reason_code"] == "generation-mismatch-pre-io";
        if !rejected_gen_mismatch {
            v.push("SEM-C02");
        }
    } else if op != "reconcile-target-state" {
        let auth = &req["authorization"];
        let gen_ok = !auth.is_null()
            && auth["attachment_generation"] == att["owner_generation"]
            && auth["operation_grant"] == op
            && auth["durable_fence_committed"] == true;
        let digest_ok = !auth.is_null()
            && ((op == "rejoin-owned-attachment" && inp.is_null())
                || (!inp.is_null() && auth["content_sha256"] == inp["content_sha256"]));
        let fence_ok = gen_ok && digest_ok;
        let rc_status = fix["remote_control_status"].as_str();
        let rc_ok = att["transport"] != "unix-socket" || rc_status == Some("disabled");
        let rejected_fence_mismatch = out["outcome"] == "not-sent"
            && out["native_io_performed"] == false
            && (out["reason_code"] == "digest-mismatch-pre-io"
                || out["reason_code"] == "generation-mismatch-pre-io");
        let rejected_rc_active = out["outcome"] == "not-sent"
            && out["native_io_performed"] == false
            && out["reason_code"] == "remote-control-active-pre-io";
        if !fence_ok {
            if !rejected_fence_mismatch {
                v.push("SEM-C02");
            }
        } else if !rc_ok && !rejected_rc_active {
            v.push("SEM-C02");
        }
    }

    // SEM-C03: start-turn requires exclusive_writer == true, dialect pin allowing start-turn, and verified idle target
    let pins = load_dialect_pins();
    let pin = cap["protocol_pin"]
        .as_str()
        .and_then(|pin_id| pins.get(pin_id));
    let pin_sup_ops = pin.and_then(|p| p["supported_operations"].as_object());
    let pin_unsup_ops = pin.and_then(|p| p["unsupported_operations"].as_object());
    if op == "start-turn" {
        let exclusive_ok = att["exclusive_writer"]
            .as_bool()
            .unwrap_or_else(|| att["endpoint"]["kind"] == "owned-child-stdio");
        let pin_allows_start_turn = pin.is_some_and(|p| p["exclusive_writer_required"] == true)
            && pin_sup_ops.is_some_and(|m| m.contains_key("start-turn"))
            && !pin_unsup_ops.is_some_and(|m| m.contains_key("start-turn"));
        let req_idle = req["precondition"]["requires_verified_idle"].as_bool() == Some(true);
        let state = req["precondition"]["observed_target_state"]
            .as_str()
            .unwrap_or("");
        let busy_or_non_excl = !exclusive_ok
            || !pin_allows_start_turn
            || !req_idle
            || state == "in-progress"
            || state == "not-applicable";
        let busy_refused = out["outcome"] == "not-sent"
            && out["native_io_performed"] == false
            && (out["reason_code"] == "target-not-idle-pre-io"
                || out["reason_code"] == "experimental-surface-disabled-pre-io");
        let unknown_preserved = out["outcome"] == "unknown"
            && out["native_io_performed"] == false
            && out["reason_code"] == "unreconciled-in-progress-state";
        if busy_or_non_excl {
            if !busy_refused {
                v.push("SEM-C03");
            }
        } else if state == "unknown" && !unknown_preserved {
            v.push("SEM-C03");
        }
    }

    // SEM-C04: native method mapping, origin restriction, and compound forbidden-method denylist
    let illegal_wake_origin =
        req["origin"] == "signal-wake" && op != "start-turn" && op != "queue-turn";
    let missing_corr_on_io = out["native_io_performed"] == true && corr.is_null();
    let mut bad_method = has_forbidden_method(op_desc["native_method"].as_str());
    if !corr.is_null() {
        let native_method = corr["native_method"].as_str().unwrap_or("");
        let expected_method = op_desc["native_method"].as_str().unwrap_or("");
        if native_method != expected_method || has_forbidden_method(Some(native_method)) {
            bad_method = true;
        }
    }
    if illegal_wake_origin || missing_corr_on_io || bad_method {
        v.push("SEM-C04");
    }

    // SEM-C05: transport anomaly forces unknown outcome
    let anomaly = fix["transport_anomaly"].as_str().unwrap_or("none");
    let anomaly_recorded = out["outcome"] == "unknown" && out["reason_code"] == anomaly;
    if anomaly != "none" && !anomaly_recorded {
        v.push("SEM-C05");
    }

    // SEM-C06: no blind retry without reconciliation on non-deduplicating protocol
    let server_dedup = cap["correlation_semantics"]["server_side_deduplication"]
        .as_bool()
        .unwrap_or(false);
    let has_prior_unknown_field = fix
        .as_object()
        .is_some_and(|m| m.contains_key("prior_unknown_correlation_id"));
    let repeats_unknown = !has_prior_unknown_field
        || (!server_dedup
            && !fix["prior_unknown_correlation_id"].is_null()
            && !inp.is_null()
            && inp["client_correlation_id"] == fix["prior_unknown_correlation_id"]);
    let refused_blind_retry = out["outcome"] == "not-sent"
        && out["native_io_performed"] == false
        && out["reason_code"] == "unreconciled-prior-unknown-pre-io";
    if repeats_unknown && !refused_blind_retry {
        v.push("SEM-C06");
    }

    // SEM-C10: attachment<->capability & dialect-pin binding, confidence (incl. drift-or-stale), supported flag, & experimental gate
    let att_cap_bound = att["harness"] == cap["harness"]
        && att["transport"] == cap["transport"]
        && att["seat_class"] == cap["seat_class"]
        && att["control_surface"] == cap["control_surface"]
        && cap["control_surface"] != "unknown"
        && cap["control_surface"] != "interactive-ui"
        && cap["seat_class"] != "unknown"
        && cap["transport"] != "unknown";
    let pin_supports_op = pin.is_some_and(|p| {
        p["harness"] == cap["harness"]
            && p["transport"] == cap["transport"]
            && (op != "start-turn" || p["exclusive_writer_required"] == true)
    }) && pin_sup_ops.is_some_and(|m| m.contains_key(op))
        && !pin_unsup_ops.is_some_and(|m| m.contains_key(op));
    let conf = cap["adapter_confidence"].as_str().unwrap_or("unknown");
    let op_conf = op_desc["confidence"].as_str().unwrap_or("unknown");
    let op_supported = op_desc["supported"].as_bool() == Some(true);
    let allow_exp = fix["allow_experimental"].as_bool().unwrap_or(false);
    let gated_by_confidence_or_exp = !att_cap_bound
        || !pin_supports_op
        || conf == "unknown"
        || conf == "known-broken"
        || conf == "drift-or-stale"
        || op_conf == "unknown"
        || op_conf == "known-broken"
        || op_conf == "drift-or-stale"
        || !op_supported
        || ((cap["surface_stability"] == "experimental"
            || op_desc["surface_stability"] == "experimental")
            && !allow_exp);
    let refused_exp = out["outcome"] == "not-sent"
        && out["native_io_performed"] == false
        && out["reason_code"] == "experimental-surface-disabled-pre-io";
    if gated_by_confidence_or_exp && !refused_exp {
        v.push("SEM-C10");
    }

    v
}

fn callback_violations(fix: &Value) -> Vec<&'static str> {
    let mut v = Vec::new();
    let req = &fix["callback_request"];
    let ans = &fix["callback_answer"];

    // SEM-C07: exact callback binding + grant decision<->resolution consistency
    let mut bound = ans["callback_id"] == req["callback_id"]
        && ans["attachment_id"] == req["attachment_id"]
        && ans["attachment_generation"] == req["attachment_generation"]
        && ans["turn_id"] == req["turn_id"]
        && ans["native_request_id"] == req["native_request_id"];
    if !ans["grant"].is_null() && ans["grant"]["policy_handle"] != fix["attachment_policy_handle"] {
        bound = false;
    }
    if ans["resolution"] == "host-approved" {
        if ans["grant"].is_null() || ans["grant"]["decision"] != "approve" {
            bound = false;
        }
    } else if ans["resolution"] == "host-denied"
        && (ans["grant"].is_null() || ans["grant"]["decision"] != "deny")
    {
        bound = false;
    }
    if !bound {
        v.push("SEM-C07");
    }

    // SEM-C08: late-answer rejection without native I/O (parsed RFC 3339 UTC instant comparison, terminal precedence)
    let presented_dt = OffsetDateTime::parse(
        ans["presented_at"].as_str().expect("presented_at"),
        &Rfc3339,
    )
    .expect("valid RFC 3339 presented_at");
    let deadline_dt =
        OffsetDateTime::parse(req["deadline_at"].as_str().expect("deadline_at"), &Rfc3339)
            .expect("valid RFC 3339 deadline_at");
    let is_late = presented_dt > deadline_dt
        || fix["request_cancelled"].as_bool().unwrap_or(false)
        || fix["request_completed"].as_bool().unwrap_or(false)
        || fix["current_attachment_generation"] != req["attachment_generation"];
    let late_rejected =
        ans["resolution"] == "late-answer-rejected" && ans["native_io_performed"] == false;
    if is_late {
        if !late_rejected {
            v.push("SEM-C08");
        }
    } else if !req["handler_registered"].as_bool().unwrap_or(true) {
        // SEM-C09: absent handler never approves (when callback is not already terminal under SEM-C08)
        let receipt = &ans["refusal_receipt"];
        let anomaly = fix["transport_anomaly"].as_str().unwrap_or("none");
        let expected_failure = match anomaly {
            "disconnect-after-send" => "disconnect",
            "transport-timeout" => "timeout",
            other => other,
        };
        let base_refused = ans["resolution"] == "absent-handler-refused"
            && !receipt.is_null()
            && receipt["pinned_refusal_method"] == req["pinned_refusal_method"]
            && !has_forbidden_method(req["native_method"].as_str())
            && !has_forbidden_method(req["pinned_refusal_method"].as_str())
            && !has_forbidden_method(receipt["pinned_refusal_method"].as_str());
        let anomaly_ok = anomaly == "none"
            || (receipt["native_ack_status"] == "unknown"
                && receipt["failure_reason"] == expected_failure);
        if !base_refused || !anomaly_ok {
            v.push("SEM-C09");
        }
    }

    v
}

fn semantic_violations(fix: &Value) -> Vec<&'static str> {
    match fix["kind"].as_str().unwrap_or("") {
        "dispatch-exchange" => dispatch_violations(fix),
        "callback-exchange" => callback_violations(fix),
        other => panic!("unknown semantic fixture kind: {other}"),
    }
}

fn assert_semantic_constituents_valid(
    name: &str,
    fix: &Value,
    validators: &BTreeMap<&'static str, jsonschema::Validator>,
    is_negative: bool,
) {
    let pairs: &[(&str, &str)] = match fix["kind"].as_str().unwrap_or("") {
        "dispatch-exchange" => &[
            ("attachment", "attachment-handle"),
            ("capability", "capability-report"),
            ("request", "operation-request"),
            ("outcome", "operation-outcome"),
        ],
        "callback-exchange" => &[
            ("callback_request", "callback-request"),
            ("callback_answer", "callback-answer"),
        ],
        other => panic!("unknown semantic fixture kind: {other}"),
    };
    let expected_schema_reject_fields: &[&str] = if is_negative {
        match name {
            "start-turn-mapped-to-steer.json" => &["outcome"],
            "compound-forbidden-native-method.json" => &["capability", "outcome"],
            "callback-refusal-uses-forbidden-method.json" => {
                &["callback_request", "callback_answer"]
            }
            _ => &[],
        }
    } else {
        &[]
    };
    for (field, schema_name) in pairs {
        let validator = &validators[schema_name];
        let valid = validator.is_valid(&fix[*field]);
        if expected_schema_reject_fields.contains(field) {
            assert!(
                !valid,
                "semantic fixture {name}.{field} unexpectedly passed {schema_name}.schema.json"
            );
        } else {
            assert!(
                valid,
                "semantic fixture {name}.{field} failed {schema_name}.schema.json validation"
            );
        }
    }
}

#[test]
fn controllers_v0_semantic_manifest_conforms() {
    let root = family_root();
    let schema_names = [
        "attachment-handle",
        "operation-request",
        "operation-outcome",
        "callback-request",
        "callback-answer",
        "capability-report",
    ];
    let mut validators = BTreeMap::new();
    for s in schema_names {
        let schema = load_json(&root.join(format!("{s}.schema.json")));
        let compiled = jsonschema::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("compile constituent schema");
        validators.insert(s, compiled);
    }

    let sem_dir = root.join("fixtures/semantic");
    let manifest = load_json(&sem_dir.join("manifest.json"));
    assert_eq!(
        manifest["semantic_layer"]["id"],
        crowprims_controllers::SEMANTIC_LAYER_ID
    );
    assert_eq!(
        manifest["semantic_layer"]["version"],
        crowprims_controllers::SEMANTIC_LAYER_VERSION
    );

    for item in manifest["conforming"].as_array().expect("conforming array") {
        let name = item.as_str().expect("fixture name");
        let fix = load_json(&sem_dir.join("conforming").join(name));
        assert_semantic_constituents_valid(name, &fix, &validators, false);
        let violations = semantic_violations(&fix);
        assert!(
            violations.is_empty(),
            "semantic conforming {name} had violations: {violations:?}"
        );
    }

    for (name, rule_val) in manifest["negative"].as_object().expect("negative map") {
        let rule = rule_val.as_str().expect("rule string");
        let fix = load_json(&sem_dir.join("negative").join(name));
        assert_semantic_constituents_valid(name, &fix, &validators, true);
        let violations = semantic_violations(&fix);
        assert!(
            violations.contains(&rule),
            "semantic negative {name} expected {rule}, got {violations:?}"
        );
    }

    // Verify dialect pins obey non-exclusive start-turn prohibition
    let pins_dir = root.join("packet-v1/dialect-pins");
    for entry in fs::read_dir(&pins_dir).expect("dialect-pins dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let pin = load_json(&path);
        let non_excl =
            pin["exclusive_writer_required"] == false || pin["transport"] == "unix-socket";
        let has_start_turn = pin["supported_operations"]
            .as_object()
            .is_some_and(|m| m.contains_key("start-turn"));
        assert!(
            !(non_excl && has_start_turn),
            "dialect pin {} must not support start-turn when non-exclusive or unix-socket",
            path.display()
        );
    }
}

#[cfg(feature = "opencode-http")]
#[test]
#[allow(clippy::too_many_lines)]
fn opencode_adapter_capability_report_passes_semantic_dispatch_evaluator() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crowprims_controllers::contract::{
        AgentAdapterConfidence, AttachmentHandle, AuthorizationFence, ControllerOperation,
        EndpointCoordinate, EndpointKind, NarrowInput, ObservedTargetState, OperationOrigin,
        OperationPrecondition, OperationRequest, OutcomeStatus,
    };
    use crowprims_controllers::opencode::{
        build_capability_report, EstablishedConnectionVerifier, OpencodeClientConfig,
        OpencodeControllerClient,
    };
    use sha2::{Digest, Sha256};

    struct LoopbackVerifier;
    impl EstablishedConnectionVerifier for LoopbackVerifier {
        fn verify_established_connection(
            &self,
            local_addr: SocketAddr,
            peer_addr: SocketAddr,
            _expected_listener_pid: u32,
        ) -> Result<(), String> {
            if local_addr.ip().is_loopback() && peer_addr.ip().is_loopback() {
                Ok(())
            } else {
                Err("non-loopback".to_string())
            }
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        let d = h.finalize();
        let mut out = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn read_http_req(s: &mut TcpStream) -> Vec<u8> {
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let n = r.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            r.read_exact(&mut body).unwrap();
        }
        body
    }

    let root = family_root();
    let base_fix = load_json(
        &root.join("fixtures/semantic/conforming/opencode-http-start-turn-accepted.json"),
    );
    let mut att: AttachmentHandle =
        serde_json::from_value(base_fix["attachment"].clone()).expect("valid AttachmentHandle");
    let cap = build_capability_report(&att, AgentAdapterConfidence::Qualified, None)
        .expect("build_capability_report");
    let mut live_exchange = base_fix.clone();
    live_exchange["attachment"] = serde_json::to_value(&att).unwrap();
    live_exchange["capability"] = serde_json::to_value(&cap).unwrap();
    let violations = semantic_violations(&live_exchange);
    assert!(
        violations.is_empty(),
        "live OpenCode capability report + accepted exchange produced semantic violations: {violations:?}"
    );

    // Also run actual `OpencodeControllerClient` StartTurn and Interrupt outcomes through `semantic_violations`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    att.endpoint = EndpointCoordinate {
        kind: EndpointKind::LoopbackHttp,
        locator_handle: format!("loopback-http:127.0.0.1:{port}"),
        shared_daemon_opt_in: false,
    };
    let sid = att.target_identity.native_target_id.clone();
    let sid_srv = sid.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let prompt = "semantic conformance turn";

    let srv = std::thread::spawn(move || {
        // 1. GET /api/session
        let (mut s0, _) = listener.accept().unwrap();
        let _ = read_http_req(&mut s0);
        let b0 = serde_json::to_vec(&serde_json::json!({ "data": [{ "id": sid_srv }] })).unwrap();
        let h0 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b0.len()
        );
        s0.write_all(h0.as_bytes()).unwrap();
        s0.write_all(&b0).unwrap();

        // 2. GET /api/session/active
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_http_req(&mut s1);
        let b1 = b"{\"data\":{}}";
        let h1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b1.len()
        );
        s1.write_all(h1.as_bytes()).unwrap();
        s1.write_all(b1).unwrap();

        // 3. GET /api/event SSE
        let (mut sse, _) = listener.accept().unwrap();
        let _ = read_http_req(&mut sse);
        sse.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        sse.write_all(b"data: {\"id\":\"e0\",\"type\":\"server.connected\",\"data\":{}}\n\n")
            .unwrap();
        sse.flush().unwrap();

        // 4. POST /api/session/{id}/prompt
        let (mut sp, _) = listener.accept().unwrap();
        let req_body = read_http_req(&mut sp);
        let rj: Value = serde_json::from_slice(&req_body).unwrap();
        let cid = rj["metadata"]["client_correlation"].as_str().unwrap();
        let bp = serde_json::to_vec(&serde_json::json!({
            "data": {
                "id": "msg_sem_1",
                "sessionID": sid_srv,
                "payload": { "text": prompt, "metadata": { "client_correlation": cid } }
            }
        }))
        .unwrap();
        let hp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bp.len()
        );
        sp.write_all(hp.as_bytes()).unwrap();
        sp.write_all(&bp).unwrap();

        for ev in [
            serde_json::json!({
                "id": "e1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": sid_srv,
                    "inboxID": "msg_sem_1",
                    "item": { "id": "msg_sem_1", "sessionID": sid_srv, "payload": { "text": prompt, "metadata": { "client_correlation": cid } } }
                }
            }),
            serde_json::json!({
                "id": "e2",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": sid_srv,
                    "inboxID": "msg_sem_1",
                    "item": { "id": "msg_sem_1", "sessionID": sid_srv, "payload": { "text": prompt, "metadata": { "client_correlation": cid } } }
                }
            }),
            serde_json::json!({
                "id": "e3",
                "type": "session.step.started",
                "data": { "sessionID": sid_srv, "assistantMessageID": "msg_asst_sem_1" }
            }),
        ] {
            let line = format!("data: {ev}\n\n");
            sse.write_all(line.as_bytes()).unwrap();
        }
        sse.flush().unwrap();

        // 5. POST /api/session/{id}/interrupt
        let (mut si, _) = listener.accept().unwrap();
        let _ = read_http_req(&mut si);
        let bi = b"{\"interrupted\":true}";
        let hi = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bi.len()
        );
        si.write_all(hi.as_bytes()).unwrap();
        si.write_all(bi).unwrap();
        let done_ev = serde_json::json!({
            "id": "e4",
            "type": "session.execution.succeeded",
            "data": { "sessionID": sid_srv }
        });
        sse.write_all(format!("data: {done_ev}\n\n").as_bytes())
            .unwrap();
        sse.flush().unwrap();

        while !stop_srv.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new("sem-pw", 4242);
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    cfg.connection_verifier = Arc::new(LoopbackVerifier);
    let client = OpencodeControllerClient::new(att.clone(), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let p_sha = sha256_hex(prompt.as_bytes());
    let start_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-sem-start".to_string(),
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: sid.clone(),
        operation: ControllerOperation::StartTurn,
        origin: OperationOrigin::SignalWake,
        authorization: Some(AuthorizationFence {
            claim_id: "claim-sem-1".to_string(),
            delivery_id: "del-sem-1".to_string(),
            content_sha256: p_sha.clone(),
            attachment_generation: att.owner_generation,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::StartTurn,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: true,
            observed_target_state: ObservedTargetState::Idle,
        },
        input: Some(NarrowInput {
            client_correlation_id: "corr-sem-start".to_string(),
            content_sha256: p_sha,
            text_bytes: prompt.len(),
            interrupt_turn_id: None,
        }),
    };
    let start_out = client.dispatch(&start_req, Some(prompt));
    assert_eq!(start_out.outcome, OutcomeStatus::Accepted);

    let mut actual_start_fix = base_fix.clone();
    actual_start_fix["attachment"] = serde_json::to_value(&att).unwrap();
    actual_start_fix["capability"] = serde_json::to_value(client.capability_report()).unwrap();
    actual_start_fix["request"] = serde_json::to_value(&start_req).unwrap();
    actual_start_fix["outcome"] = serde_json::to_value(&start_out).unwrap();
    assert!(
        semantic_violations(&actual_start_fix).is_empty(),
        "actual OpenCode StartTurn outcome failed semantic_violations: {:?}",
        semantic_violations(&actual_start_fix)
    );

    let i_sha = sha256_hex(b"msg_sem_1");
    let int_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-sem-int".to_string(),
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: sid,
        operation: ControllerOperation::Interrupt,
        origin: OperationOrigin::HostCommand,
        authorization: Some(AuthorizationFence {
            claim_id: "claim-sem-int".to_string(),
            delivery_id: "del-sem-int".to_string(),
            content_sha256: i_sha.clone(),
            attachment_generation: att.owner_generation,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::Interrupt,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::InProgress,
        },
        input: Some(NarrowInput {
            client_correlation_id: "corr-sem-int".to_string(),
            content_sha256: i_sha,
            text_bytes: "msg_sem_1".len(),
            interrupt_turn_id: Some("msg_sem_1".to_string()),
        }),
    };
    let int_out = client.dispatch(&int_req, None);
    assert_eq!(int_out.outcome, OutcomeStatus::Accepted);

    let mut actual_int_fix = base_fix;
    actual_int_fix["attachment"] = serde_json::to_value(&att).unwrap();
    actual_int_fix["capability"] = serde_json::to_value(client.capability_report()).unwrap();
    actual_int_fix["request"] = serde_json::to_value(&int_req).unwrap();
    actual_int_fix["outcome"] = serde_json::to_value(&int_out).unwrap();
    assert!(
        semantic_violations(&actual_int_fix).is_empty(),
        "actual OpenCode Interrupt outcome failed semantic_violations: {:?}",
        semantic_violations(&actual_int_fix)
    );

    stop.store(true, Ordering::SeqCst);
    srv.join().unwrap();
}

#[cfg(feature = "claude-stream-json")]
#[test]
#[allow(clippy::too_many_lines)]
fn claude_adapter_capability_report_passes_semantic_dispatch_evaluator() {
    use std::io::{self, BufReader, Read, Write};
    use std::sync::{mpsc, Arc, Mutex};

    use crowprims_controllers::claude::{
        build_capability_report, ClaudeClientConfig, ClaudeControllerClient,
    };
    use crowprims_controllers::contract::{
        AgentAdapterConfidence, AttachmentHandle, AuthorizationFence, ControllerOperation,
        NarrowInput, ObservedTargetState, OperationOrigin, OperationPrecondition, OperationRequest,
        OutcomeStatus,
    };
    use sha2::{Digest, Sha256};

    struct ChanReader {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }
    impl Read for ChanReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.buf = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[derive(Clone)]
    struct ChanWriter {
        tx: mpsc::Sender<String>,
        buf: Arc<Mutex<Vec<u8>>>,
    }
    impl Write for ChanWriter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let mut g = self.buf.lock().unwrap();
            for &ch in b {
                if ch == b'\n' {
                    let s = String::from_utf8_lossy(&g).to_string();
                    g.clear();
                    let _ = self.tx.send(s);
                } else {
                    g.push(ch);
                }
            }
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        let d = h.finalize();
        let mut out = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    let root = family_root();
    let base_fix =
        load_json(&root.join("fixtures/semantic/conforming/claude-stdio-start-turn-accepted.json"));
    let att: AttachmentHandle =
        serde_json::from_value(base_fix["attachment"].clone()).expect("valid AttachmentHandle");
    let cap = build_capability_report(&att, AgentAdapterConfidence::Qualified, None)
        .expect("build_capability_report");
    let mut live_exchange = base_fix.clone();
    live_exchange["attachment"] = serde_json::to_value(&att).unwrap();
    live_exchange["capability"] = serde_json::to_value(&cap).unwrap();
    let violations = semantic_violations(&live_exchange);
    assert!(
        violations.is_empty(),
        "live Claude capability report + accepted exchange produced semantic violations: {violations:?}"
    );

    // Also run actual `ClaudeControllerClient` StartTurn and Interrupt outcomes through `semantic_violations`.
    let sid = att.target_identity.native_target_id.clone();
    let sid_srv = sid.clone();
    let prompt = "semantic claude prompt";
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let writer = ChanWriter {
        tx: c2s_tx,
        buf: Arc::new(Mutex::new(Vec::new())),
    };
    let reader = BufReader::new(ChanReader {
        rx: s2c_rx,
        buf: Vec::new(),
        pos: 0,
    });
    let cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..Default::default()
    };
    let client =
        ClaudeControllerClient::from_stdio_streams(att.clone(), cfg, reader, writer).unwrap();

    let peer = std::thread::spawn(move || {
        // 1. StartTurn user frame
        let _ = c2s_rx.recv().unwrap();
        for ev in [
            serde_json::json!({
                "type": "command_lifecycle",
                "command_uuid": "corr-claude-sem-start",
                "state": "started",
                "uuid": "lc-claude-sem-1",
                "session_id": sid_srv
            }),
            serde_json::json!({
                "type": "user",
                "uuid": "corr-claude-sem-start",
                "session_id": sid_srv,
                "isReplay": true,
                "message": { "role": "user", "content": prompt }
            }),
        ] {
            let mut l = serde_json::to_vec(&ev).unwrap();
            l.push(b'\n');
            s2c_tx.send(l).unwrap();
        }

        // 2. Interrupt control_request frame
        let _ = c2s_rx.recv().unwrap();
        for ev in [
            serde_json::json!({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": "req-claude-sem-int",
                    "response": { "still_queued": [] }
                }
            }),
            serde_json::json!({
                "type": "result",
                "subtype": "error_during_execution",
                "is_error": true,
                "terminal_reason": "aborted_streaming",
                "session_id": sid_srv,
                "user_message_uuid": "corr-claude-sem-start",
                "uuid": "res-claude-sem-1"
            }),
        ] {
            let mut l = serde_json::to_vec(&ev).unwrap();
            l.push(b'\n');
            s2c_tx.send(l).unwrap();
        }
    });

    let p_sha = sha256_hex(prompt.as_bytes());
    let start_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-claude-sem-start".to_string(),
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: sid.clone(),
        operation: ControllerOperation::StartTurn,
        origin: OperationOrigin::SignalWake,
        authorization: Some(AuthorizationFence {
            claim_id: "claim-claude-sem-1".to_string(),
            delivery_id: "del-claude-sem-1".to_string(),
            content_sha256: p_sha.clone(),
            attachment_generation: att.owner_generation,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::StartTurn,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: true,
            observed_target_state: ObservedTargetState::Idle,
        },
        input: Some(NarrowInput {
            client_correlation_id: "corr-claude-sem-start".to_string(),
            content_sha256: p_sha,
            text_bytes: prompt.len(),
            interrupt_turn_id: None,
        }),
    };
    let start_out = client.dispatch(&start_req, Some(prompt));
    assert_eq!(start_out.outcome, OutcomeStatus::Accepted);

    let mut actual_start_fix = base_fix.clone();
    actual_start_fix["attachment"] = serde_json::to_value(&att).unwrap();
    actual_start_fix["capability"] = serde_json::to_value(client.capability_report()).unwrap();
    actual_start_fix["request"] = serde_json::to_value(&start_req).unwrap();
    actual_start_fix["outcome"] = serde_json::to_value(&start_out).unwrap();
    assert!(
        semantic_violations(&actual_start_fix).is_empty(),
        "actual Claude StartTurn outcome failed semantic_violations: {:?}",
        semantic_violations(&actual_start_fix)
    );

    let i_sha = sha256_hex(b"corr-claude-sem-start");
    let int_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-claude-sem-int".to_string(),
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: sid,
        operation: ControllerOperation::Interrupt,
        origin: OperationOrigin::HostCommand,
        authorization: Some(AuthorizationFence {
            claim_id: "claim-claude-sem-int".to_string(),
            delivery_id: "del-claude-sem-int".to_string(),
            content_sha256: i_sha.clone(),
            attachment_generation: att.owner_generation,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::Interrupt,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::InProgress,
        },
        input: Some(NarrowInput {
            client_correlation_id: "corr-claude-sem-int".to_string(),
            content_sha256: i_sha,
            text_bytes: "corr-claude-sem-start".len(),
            interrupt_turn_id: Some("corr-claude-sem-start".to_string()),
        }),
    };
    let int_out = client.dispatch(&int_req, None);
    assert_eq!(int_out.outcome, OutcomeStatus::Accepted);

    let mut actual_int_fix = base_fix;
    actual_int_fix["attachment"] = serde_json::to_value(&att).unwrap();
    actual_int_fix["capability"] = serde_json::to_value(client.capability_report()).unwrap();
    actual_int_fix["request"] = serde_json::to_value(&int_req).unwrap();
    actual_int_fix["outcome"] = serde_json::to_value(&int_out).unwrap();
    assert!(
        semantic_violations(&actual_int_fix).is_empty(),
        "actual Claude Interrupt outcome failed semantic_violations: {:?}",
        semantic_violations(&actual_int_fix)
    );

    peer.join().unwrap();
}
