#![cfg(feature = "opencode-http")]
//! Integration and capture-replay tests for the `OpenCode` v2 HTTP `/api/*` + SSE `/api/event`
//! controller adapter (`crowprims_controllers::opencode`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;

use crowprims_controllers::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    AuthorizationFence, CallbackKind, CallbackResolution, ControllerOperation, CoverageGapReason,
    EndpointCoordinate, EndpointKind, EventAttribution, ExportedRefusalAckStatus, HarnessKind,
    LateReason, NarrowInput, NativeAckStatus, ObservationEventKind, ObservedTargetState,
    ObservedTurnStatus, OperationOrigin, OperationPrecondition, OperationRequest,
    OutcomeReasonCode, OutcomeStatus, ReconciledTargetState, TargetIdentity, TargetKind,
};
use crowprims_controllers::opencode::{
    build_capability_report, parse_loopback_http_port, validate_opencode_attachment,
    verify_process_incarnation_with, EstablishedConnectionVerifier, OpencodeAdapterError,
    OpencodeClientConfig, OpencodeControllerClient, OsLsofConnectionVerifier,
    OPENCODE_HTTP_V2_BINARY_SHA256, OPENCODE_HTTP_V2_PINNED_REFUSAL_METHOD,
};
use crowprims_controllers::ws_uds::sha256_hex;

const TEST_SESSION_ID: &str = "ses_ID_1";
const TEST_PASSWORD: &str = "oc-test-secret-pw-99";
const TEST_CHILD_PID: u32 = 42424;

#[derive(Clone)]
struct MockConnectionVerifier {
    actual_listener_pid: Arc<AtomicU32>,
}

impl MockConnectionVerifier {
    fn new(pid: u32) -> Self {
        Self {
            actual_listener_pid: Arc::new(AtomicU32::new(pid)),
        }
    }

    fn set_actual_pid(&self, pid: u32) {
        self.actual_listener_pid.store(pid, Ordering::SeqCst);
    }
}

impl EstablishedConnectionVerifier for MockConnectionVerifier {
    fn verify_established_connection(
        &self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        expected_listener_pid: u32,
    ) -> Result<(), String> {
        if !local_addr.ip().is_loopback() || !peer_addr.ip().is_loopback() {
            return Err("non-loopback address".to_string());
        }
        let current = self.actual_listener_pid.load(Ordering::SeqCst);
        if current != expected_listener_pid {
            return Err(format!(
                "listener PID mismatch on {peer_addr}: expected {expected_listener_pid}, actual {current}"
            ));
        }
        Ok(())
    }
}

fn sample_attachment(port: u16) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "att-opencode-test-1".to_string(),
        harness: HarnessKind::Opencode,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Tcp,
        owner_generation: 1,
        exclusive_writer: true,
        policy_handle: "pol-opencode-1".to_string(),
        credentials_handle: "cred-opencode-1".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: TEST_SESSION_ID.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::LoopbackHttp,
            locator_handle: format!("loopback-http:127.0.0.1:{port}"),
            shared_daemon_opt_in: false,
        },
    }
}

fn make_start_turn_request(
    req_id: &str,
    claim_id: &str,
    delivery_id: &str,
    corr_id: &str,
    text: &str,
) -> OperationRequest {
    let sha = sha256_hex(text.as_bytes());
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: "att-opencode-test-1".to_string(),
        attachment_generation: 1,
        target_id: TEST_SESSION_ID.to_string(),
        operation: ControllerOperation::StartTurn,
        origin: OperationOrigin::SignalWake,
        authorization: Some(AuthorizationFence {
            claim_id: claim_id.to_string(),
            delivery_id: delivery_id.to_string(),
            content_sha256: sha.clone(),
            attachment_generation: 1,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::StartTurn,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: true,
            observed_target_state: ObservedTargetState::Idle,
        },
        input: Some(NarrowInput {
            client_correlation_id: corr_id.to_string(),
            content_sha256: sha,
            text_bytes: text.len(),
            interrupt_turn_id: None,
        }),
    }
}

fn make_interrupt_request(req_id: &str, claim_id: &str, turn_id: &str) -> OperationRequest {
    let sha = sha256_hex(turn_id.as_bytes());
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: "att-opencode-test-1".to_string(),
        attachment_generation: 1,
        target_id: TEST_SESSION_ID.to_string(),
        operation: ControllerOperation::Interrupt,
        origin: OperationOrigin::HostCommand,
        authorization: Some(AuthorizationFence {
            claim_id: claim_id.to_string(),
            delivery_id: format!("del-{claim_id}"),
            content_sha256: sha.clone(),
            attachment_generation: 1,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::Interrupt,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::InProgress,
        },
        input: Some(NarrowInput {
            client_correlation_id: format!("corr-{req_id}"),
            content_sha256: sha,
            text_bytes: turn_id.len(),
            interrupt_turn_id: Some(turn_id.to_string()),
        }),
    }
}

fn make_reconcile_request(req_id: &str) -> OperationRequest {
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: "att-opencode-test-1".to_string(),
        attachment_generation: 1,
        target_id: TEST_SESSION_ID.to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::NotApplicable,
        },
        input: None,
    }
}

fn load_capture_frames(case_dir: &str) -> Vec<Value> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("docs/evidence/opencode-http-v2-serve/captures");
    path.push(case_dir);
    path.push("wire.ndjson");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let normalized = l
                .replace("<ID_2>", TEST_SESSION_ID)
                .replace("<ID_6>", TEST_SESSION_ID)
                .replace("<ID_41>", TEST_SESSION_ID)
                .replace("<ID_65>", TEST_SESSION_ID)
                .replace("<ID_116>", TEST_SESSION_ID);
            serde_json::from_str::<Value>(&normalized).expect("valid JSON frame in wire.ndjson")
        })
        .collect()
}

fn read_raw_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line).ok()?;
    if n == 0 {
        return None;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("").to_string();
    let path = parts.get(1).copied().unwrap_or("").to_string();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let c = reader.read_line(&mut line).ok()?;
        if c == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some((method, path, body))
}

fn write_json_response(stream: &mut TcpStream, status: u16, body: &Value) {
    let bytes = serde_json::to_vec(body).expect("serialize JSON");
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn write_sse_frame(stream: &mut TcpStream, ev: &Value) {
    let line = format!("data: {}\n\n", serde_json::to_string(ev).unwrap());
    let _ = stream.write_all(line.as_bytes());
    let _ = stream.flush();
}

fn accept_session_and_active_idle(listener: &TcpListener) {
    let (mut s1, _) = listener.accept().unwrap();
    let (m1, p1, _) = read_raw_http_request(&mut s1).unwrap();
    assert_eq!((m1.as_str(), p1.as_str()), ("GET", "/api/session"));
    write_json_response(
        &mut s1,
        200,
        &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
    );
    drop(s1);

    let (mut s2, _) = listener.accept().unwrap();
    let (m2, p2, _) = read_raw_http_request(&mut s2).unwrap();
    assert_eq!((m2.as_str(), p2.as_str()), ("GET", "/api/session/active"));
    write_json_response(&mut s2, 200, &serde_json::json!({ "data": {} }));
    drop(s2);
}

#[test]
fn attachment_validation_and_capability_report_enforce_invariants() {
    let att = sample_attachment(54321);
    assert_eq!(validate_opencode_attachment(&att).unwrap(), 54321);

    let report = build_capability_report(&att, AgentAdapterConfidence::Qualified, None).unwrap();
    assert_eq!(report.adapter_confidence, AgentAdapterConfidence::Qualified);
    assert_eq!(
        report.runtime_executable_sha256,
        OPENCODE_HTTP_V2_BINARY_SHA256
    );
    assert!(report.operations.start_turn.supported);
    assert!(report.operations.interrupt.supported);
    assert!(report.operations.reconcile_target_state.supported);
    assert!(!report.operations.queue_turn.supported);

    // Measured runtime binary SHA-256 mismatch marks adapter_confidence as DriftOrStale.
    let drifted = build_capability_report(
        &att,
        AgentAdapterConfidence::Qualified,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
    )
    .unwrap();
    assert_eq!(
        drifted.adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );

    // Reject shared_daemon_opt_in=true, exclusive_writer=false, interactive seat, non-loopback locators.
    let mut shared = att.clone();
    shared.endpoint.shared_daemon_opt_in = true;
    assert!(validate_opencode_attachment(&shared).is_err());

    let mut non_exclusive = att.clone();
    non_exclusive.exclusive_writer = false;
    assert!(validate_opencode_attachment(&non_exclusive).is_err());

    let mut live_seat = att.clone();
    live_seat.seat_class = AgentSeatClass::Live;
    assert!(validate_opencode_attachment(&live_seat).is_err());

    for bad_locator in [
        "loopback-http:0.0.0.0:8080",
        "loopback-http:localhost:8080",
        "loopback-http:127.0.0.1:0",
        "loopback-http:127.0.0.1:08080",
        "loopback-http:127.0.0.1:99999",
        "http://127.0.0.1:8080",
    ] {
        assert!(
            parse_loopback_http_port(bad_locator).is_err(),
            "expected {bad_locator} to fail"
        );
    }

    let mut bad_sid = att.clone();
    bad_sid.target_identity.native_target_id = "../escape".to_string();
    assert!(validate_opencode_attachment(&bad_sid).is_err());
}

#[test]
fn initial_listener_pid_mismatch_writes_zero_bytes_to_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let bytes_received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let bytes_clone = Arc::clone(&bytes_received);

    let server_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            *bytes_clone.lock().unwrap() = buf;
        }
    });

    let verifier = MockConnectionVerifier::new(99999); // squatter PID != TEST_CHILD_PID
    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();

    let res = client.verify_owned_session();
    assert!(matches!(
        res,
        Err(OpencodeAdapterError::ListenerOwnershipFailed(_))
    ));
    server_thread.join().unwrap();

    // Zero bytes (and zero Basic Auth secret bytes) reached the squatter socket!
    assert!(
        bytes_received.lock().unwrap().is_empty(),
        "expected 0 bytes written on PID mismatch, got {:?}",
        bytes_received.lock().unwrap()
    );
}

#[test]
fn post_verification_listener_replacement_writes_zero_bytes_and_refuses_pre_io() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let verifier_for_server = verifier.clone();
    let replacement_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
    let replacement_bytes_clone = Arc::clone(&replacement_bytes);

    let server_thread = std::thread::spawn(move || {
        // 1. Accept GET /api/session and GET /api/session/active under owned child PID.
        accept_session_and_active_idle(&listener);

        // 2. Accept GET /api/event SSE under owned child PID.
        let (mut s2, _) = listener.accept().unwrap();
        let (m2, p2, _) = read_raw_http_request(&mut s2).unwrap();
        assert_eq!((m2.as_str(), p2.as_str()), ("GET", "/api/event"));
        let sse_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        s2.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut s2,
            &serde_json::json!({
                "id": "evt_init",
                "type": "server.connected",
                "data": {}
            }),
        );

        // 3. Simulate owned child disappearing and replacement squatter PID (88888) taking the next connection!
        verifier_for_server.set_actual_pid(88888);
        let (mut s3, _) = listener.accept().unwrap();
        s3.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut captured = Vec::new();
        let _ = s3.read_to_end(&mut captured);
        *replacement_bytes_clone.lock().unwrap() = captured;
        drop(s2);
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    // Now dispatch `start-turn`; the post-connect / pre-write check sees PID 88888 != TEST_CHILD_PID!
    let req = make_start_turn_request(
        "req-replace-1",
        "claim-replace-1",
        "del-replace-1",
        "corr-replace-1",
        "Reply with PONG.",
    );
    let outcome = client.dispatch(&req, Some("Reply with PONG."));
    server_thread.join().unwrap();

    assert_eq!(outcome.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        outcome.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!outcome.native_io_performed);
    assert!(
        replacement_bytes.lock().unwrap().is_empty(),
        "replacement listener must receive 0 bytes, got {:?}",
        replacement_bytes.lock().unwrap()
    );
}

#[test]
fn static_html_shell_200_response_is_never_treated_as_valid_api_evidence() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);

    let server_thread = std::thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s1);
        let html = b"<!doctype html><html><body>static shell</body></html>";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            html.len()
        );
        s1.write_all(head.as_bytes()).unwrap();
        s1.write_all(html).unwrap();
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    let res = client.verify_owned_session();
    server_thread.join().unwrap();
    let err = res.expect_err("static HTML shell 200 OK must be rejected");
    assert!(
        err.to_string().contains("text/html"),
        "expected Content-Type rejection, got {err}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn replay_case_03_prompt_to_completion_and_case_06_continuity_with_reconcile() {
    let case01 = load_capture_frames("01-auth-gate-and-readiness");
    let case02 = load_capture_frames("02-session-create");
    let case03 = load_capture_frames("03-prompt-to-completion");
    let case06 = load_capture_frames("06-second-turn-continuity");
    assert!(!case06.is_empty());

    let session_list_resp = case02
        .iter()
        .find(|f| {
            f.get("kind").and_then(Value::as_str) == Some("http_response")
                && f.get("method").and_then(Value::as_str) == Some("GET")
                && f.get("path").and_then(Value::as_str) == Some("/api/session")
        })
        .and_then(|f| f.get("body"))
        .cloned()
        .expect("GET /api/session body from capture 02");
    let active_idle_resp = case01
        .iter()
        .find(|f| {
            f.get("kind").and_then(Value::as_str) == Some("http_response")
                && f.get("path").and_then(Value::as_str) == Some("/api/session/active")
        })
        .and_then(|f| f.get("body"))
        .cloned()
        .expect("GET /api/session/active body from capture 01");
    let prompt_resp_03 = case03
        .iter()
        .find(|f| {
            f.get("kind").and_then(Value::as_str) == Some("http_response")
                && f.get("method").and_then(Value::as_str) == Some("POST")
                && f.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.ends_with("/prompt"))
        })
        .and_then(|f| f.get("body"))
        .cloned()
        .expect("POST /api/session/{id}/prompt body from capture 03");
    let messages_resp_03 = case03
        .iter()
        .find(|f| {
            f.get("kind").and_then(Value::as_str) == Some("http_response")
                && f.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.contains("/message?order=asc"))
        })
        .and_then(|f| f.get("body"))
        .cloned()
        .expect("GET /api/session/{id}/message?order=asc body from capture 03");

    let sse_events_03: Vec<Value> = case03
        .iter()
        .filter(|f| f.get("kind").and_then(Value::as_str) == Some("sse_event"))
        .map(|f| f.get("event").cloned().unwrap())
        .collect();
    assert!(
        sse_events_03.len() >= 8,
        "expected SSE events from capture 03"
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt_text = "Reply with the single word: ok";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session (exact capture 02 response body) + GET /api/session/active (exact capture 01 body)
        let (mut s1, _) = listener.accept().unwrap();
        let (m1, p1, _) = read_raw_http_request(&mut s1).unwrap();
        assert_eq!((m1.as_str(), p1.as_str()), ("GET", "/api/session"));
        write_json_response(&mut s1, 200, &session_list_resp);
        drop(s1);

        let (mut s1b, _) = listener.accept().unwrap();
        let (m1b, p1b, _) = read_raw_http_request(&mut s1b).unwrap();
        assert_eq!((m1b.as_str(), p1b.as_str()), ("GET", "/api/session/active"));
        write_json_response(&mut s1b, 200, &active_idle_resp);
        drop(s1b);

        // 2. GET /api/event SSE
        let (mut sse_stream, _) = listener.accept().unwrap();
        let (m2, p2, _) = read_raw_http_request(&mut sse_stream).unwrap();
        assert_eq!((m2.as_str(), p2.as_str()), ("GET", "/api/event"));
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(&mut sse_stream, &sse_events_03[0]); // server.connected

        // 3. POST /api/session/{id}/prompt (exact capture 03 response body with corr-turn-1)
        let (mut s3, _) = listener.accept().unwrap();
        let (m3, p3, b3) = read_raw_http_request(&mut s3).unwrap();
        assert_eq!(
            (m3.as_str(), p3.as_str()),
            ("POST", "/api/session/ses_ID_1/prompt")
        );
        let req_json: Value = serde_json::from_slice(&b3).unwrap();
        assert_eq!(
            req_json["metadata"]["client_correlation"].as_str(),
            Some("corr-turn-1")
        );
        write_json_response(&mut s3, 200, &prompt_resp_03);
        drop(s3);

        // Stream the remaining SSE events from Case 03 verbatim.
        for ev in sse_events_03.iter().skip(1) {
            write_sse_frame(&mut sse_stream, ev);
        }

        // 4. Reconcile: GET /api/session/active (exact capture 01 `{"data":{}}`) and
        // GET /api/session/{id}/message?order=asc (exact capture 03 response body).
        let (mut s4, _) = listener.accept().unwrap();
        let (m4, p4, _) = read_raw_http_request(&mut s4).unwrap();
        assert_eq!((m4.as_str(), p4.as_str()), ("GET", "/api/session/active"));
        write_json_response(&mut s4, 200, &active_idle_resp);
        drop(s4);

        let (mut s5, _) = listener.accept().unwrap();
        let (m5, p5, _) = read_raw_http_request(&mut s5).unwrap();
        assert_eq!(
            (m5.as_str(), p5.as_str()),
            ("GET", "/api/session/ses_ID_1/message?order=asc")
        );
        write_json_response(&mut s5, 200, &messages_resp_03);
        drop(s5);

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let req = make_start_turn_request("req-test-1", "claim-1", "del-1", "corr-turn-1", prompt_text);
    let out = client.dispatch(&req, Some(prompt_text));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);
    assert_eq!(out.reason_code, OutcomeReasonCode::None);
    assert!(out.native_io_performed);
    let mut pin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    pin_path.pop();
    pin_path.pop();
    pin_path.push(
        "schemas/crowprims/controllers/v0/packet-v1/dialect-pins/opencode-http-v2-2.2.5.json",
    );
    let pin_doc: Value = serde_json::from_slice(&std::fs::read(&pin_path).unwrap()).unwrap();
    let cap_json = serde_json::to_value(client.capability_report()).unwrap();
    assert_eq!(cap_json["protocol_pin"], pin_doc["dialect_id"]);
    assert_eq!(cap_json["harness"], pin_doc["harness"]);
    assert_eq!(
        cap_json["runtime_executable_sha256"],
        pin_doc["runtime_executable_sha256"]
    );
    let nc = out.native_correlation.expect("native correlation");
    assert_eq!(nc.turn_id.as_deref(), Some("<ID_10>"));

    // Drain observations and verify both TurnStarted (`proves_new_turn == true`) and TurnCompleted were recorded.
    std::thread::sleep(Duration::from_millis(30));
    let obs = client.drain_observations();
    assert!(obs.iter().any(|o| {
        o.event_kind == ObservationEventKind::TurnStarted
            && o.turn_status == ObservedTurnStatus::InProgress
            && o.correlation.turn_id.as_deref() == Some("<ID_10>")
            && o.proves_new_turn
    }));
    assert!(obs.iter().any(|o| {
        o.event_kind == ObservationEventKind::TurnCompleted
            && o.turn_status == ObservedTurnStatus::Completed
    }));

    // Exercise reconcile-target-state against exact capture 01 + capture 03 wire bodies.
    let rec_req = make_reconcile_request("req-reconcile-1");
    let rec_out = client.dispatch(&rec_req, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);
    let snap = rec_out.reconciliation_snapshot.expect("snapshot");
    assert_eq!(snap.thread_status, ReconciledTargetState::Idle);
    assert_eq!(snap.observed_turn_client_ids, vec!["corr-turn-1"]);

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn replay_case_04_prompt_interrupt_and_case_05_permission_refusal() {
    let case04 = load_capture_frames("04-prompt-interrupt");
    let case05 = load_capture_frames("05-permission-or-tool-refusal");
    assert!(!case04.is_empty() && !case05.is_empty());

    let prompt_resp_05 = case05
        .iter()
        .find(|f| {
            f.get("kind").and_then(Value::as_str) == Some("http_response")
                && f.get("method").and_then(Value::as_str) == Some("POST")
                && f.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.ends_with("/prompt"))
        })
        .and_then(|f| f.get("body"))
        .cloned()
        .expect("POST /api/session/{id}/prompt body from capture 05");
    let sse_events_05: Vec<Value> = case05
        .iter()
        .filter(|f| f.get("kind").and_then(Value::as_str) == Some("sse_event"))
        .map(|f| f.get("event").cloned().unwrap())
        .collect();
    let sse_interrupted_04 = case04
        .iter()
        .find(|f| {
            f.get("kind").and_then(Value::as_str) == Some("sse_event")
                && f.get("event_type").and_then(Value::as_str)
                    == Some("session.execution.interrupted")
        })
        .and_then(|f| f.get("event"))
        .cloned()
        .expect("session.execution.interrupted from capture 04");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt_text =
        "Use the bash tool to run: echo hello_perm_test. Do not ask in text, invoke the bash tool directly.";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        accept_session_and_active_idle(&listener);

        // 2. GET /api/event SSE
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(&mut sse_stream, &sse_events_05[0]); // server.connected

        // 3. POST /api/session/{id}/prompt (exact capture 05 response body)
        let (mut s3, _) = listener.accept().unwrap();
        let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
        let req_json: Value = serde_json::from_slice(&b3).unwrap();
        assert_eq!(
            req_json["metadata"]["client_correlation"].as_str(),
            Some("corr-perm-1")
        );
        write_json_response(&mut s3, 200, &prompt_resp_05);
        drop(s3);

        // Stream capture 05 SSE frames up to and including `permission.asked` (`<ID_95>`).
        let perm_asked_idx = sse_events_05
            .iter()
            .position(|ev| ev.get("type").and_then(Value::as_str) == Some("permission.asked"))
            .expect("permission.asked in capture 05");
        for ev in &sse_events_05[1..=perm_asked_idx] {
            write_sse_frame(&mut sse_stream, ev);
        }

        // 4. Expect POST /api/session/{id}/permission/<ID_95>/reply with decision=reject
        let (mut s4, _) = listener.accept().unwrap();
        let (m4, p4, b4) = read_raw_http_request(&mut s4).unwrap();
        assert_eq!(
            (m4.as_str(), p4.as_str()),
            ("POST", "/api/session/ses_ID_1/permission/<ID_95>/reply")
        );
        let reply_json: Value = serde_json::from_slice(&b4).unwrap();
        assert_eq!(reply_json["decision"].as_str(), Some("reject"));
        s4.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        drop(s4);

        // Emit exact capture 05 `permission.replied` (`data.requestID == "<ID_95>"`, `data.reply == "reject"`).
        let perm_replied = sse_events_05
            .iter()
            .find(|ev| ev.get("type").and_then(Value::as_str) == Some("permission.replied"))
            .expect("permission.replied in capture 05");
        write_sse_frame(&mut sse_stream, perm_replied);

        // 5. Expect POST /api/session/{id}/interrupt (from Case 04 shape)
        let (mut s5, _) = listener.accept().unwrap();
        let (m5, p5, _) = read_raw_http_request(&mut s5).unwrap();
        assert_eq!(
            (m5.as_str(), p5.as_str()),
            ("POST", "/api/session/ses_ID_1/interrupt")
        );
        write_json_response(&mut s5, 200, &serde_json::json!({ "interrupted": true }));
        drop(s5);

        write_sse_frame(&mut sse_stream, &sse_interrupted_04);

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let req = make_start_turn_request(
        "req-perm-1",
        "claim-perm-1",
        "del-perm-1",
        "corr-perm-1",
        prompt_text,
    );
    let out = client.dispatch(&req, Some(prompt_text));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);

    // Wait briefly for `permission.asked` SSE frame and resolve via absent-handler refusal.
    std::thread::sleep(Duration::from_millis(30));
    let pending = client.pending_callbacks();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].callback_kind, CallbackKind::CommandApproval);
    assert_eq!(pending[0].native_request_id, "<ID_95>");

    let answer = client
        .resolve_callback(&pending[0].callback_id, None, None)
        .unwrap();
    assert_eq!(answer.resolution, CallbackResolution::AbsentHandlerRefused);
    let receipt = answer.refusal_receipt.expect("refusal receipt");
    assert_eq!(
        receipt.pinned_refusal_method,
        OPENCODE_HTTP_V2_PINNED_REFUSAL_METHOD
    );
    assert_eq!(receipt.native_ack_status, NativeAckStatus::ConfirmedDenial);

    // Now interrupt the in-progress turn (`<ID_69>`).
    let int_req = make_interrupt_request("req-int-1", "claim-int-1", "<ID_69>");
    let int_out = client.dispatch(&int_req, None);
    assert_eq!(int_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(int_out.reason_code, OutcomeReasonCode::None);

    let export = client.export_evidence("fixture-opencode-interrupt-perm");
    assert_eq!(export.callbacks_recorded.len(), 1);
    assert_eq!(
        export.callbacks_recorded[0].refusal_ack_status,
        ExportedRefusalAckStatus::ConfirmedDenial
    );

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
fn correlation_guards_reject_unverified_terminal_and_conflicting_turn_ids() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let server_thread = std::thread::spawn(move || {
        accept_session_and_active_idle(&listener);

        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_0",
                "type": "server.connected",
                "data": {}
            }),
        );

        // Emit an unprompted `session.execution.succeeded` when no turn is active.
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_unprompted",
                "type": "session.execution.succeeded",
                "data": {
                    "sessionID": TEST_SESSION_ID
                }
            }),
        );

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    std::thread::sleep(Duration::from_millis(30));
    let obs = client.drain_observations();
    assert!(obs.iter().any(|o| {
        o.event_kind == ObservationEventKind::CoverageGap
            && o.attribution == EventAttribution::SessionScopedUnattributed
            && o.coverage_gaps
                .contains(&CoverageGapReason::UnattributedNotification)
    }));

    // Subsequent `start-turn` is refused pre-I/O because `unreconciled_unknown_present` is latched!
    let req = make_start_turn_request(
        "req-after-gap",
        "claim-after-gap",
        "del-after-gap",
        "corr-after-gap",
        "Hello",
    );
    let out = client.dispatch(&req, Some("Hello"));
    assert_eq!(out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!out.native_io_performed);

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn historical_turn_id_and_conflicting_inbox_id_and_digest_mismatch_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt1 = "First turn prompt";
    let prompt2 = "Second turn prompt";

    let server_thread = std::thread::spawn(move || {
        accept_session_and_active_idle(&listener);

        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_0",
                "type": "server.connected",
                "data": {}
            }),
        );

        // Turn 1: normal completion with id = "msg_hist_1".
        let (mut s2, _) = listener.accept().unwrap();
        let (_, _, b2) = read_raw_http_request(&mut s2).unwrap();
        let req1: Value = serde_json::from_slice(&b2).unwrap();
        let corr1 = req1["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s2,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_hist_1",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt1,
                        "metadata": { "client_correlation": corr1 }
                    }
                }
            }),
        );
        drop(s2);

        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_hist_1",
                    "item": {
                        "payload": {
                            "text": prompt1,
                            "metadata": { "client_correlation": corr1 }
                        }
                    }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_hist_1"
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "assistantMessageID": "asst_hist_1"
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_4",
                "type": "session.execution.succeeded",
                "data": {
                    "sessionID": TEST_SESSION_ID
                }
            }),
        );

        // Turn 2: server maliciously/buggily reuses historical turn ID "msg_hist_1".
        let (mut s3, _) = listener.accept().unwrap();
        let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
        let req2: Value = serde_json::from_slice(&b3).unwrap();
        let corr2 = req2["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s3,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_hist_1",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt2,
                        "metadata": { "client_correlation": corr2 }
                    }
                }
            }),
        );
        drop(s3);

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    // Turn 1 succeeds and completes.
    let r1 = make_start_turn_request(
        "req-case1",
        "claim-case1",
        "del-case1",
        "corr-case1",
        prompt1,
    );
    let out1 = client.dispatch(&r1, Some(prompt1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    std::thread::sleep(Duration::from_millis(30));
    let _ = client.drain_observations();

    // Turn 2 reuses completed ID `msg_hist_1` -> must fail closed as Unknown (`LostAcknowledgement`).
    let r2 = make_start_turn_request(
        "req-case2",
        "claim-case2",
        "del-case2",
        "corr-case2",
        prompt2,
    );
    let out2 = client.dispatch(&r2, Some(prompt2));
    assert_eq!(out2.outcome, OutcomeStatus::Unknown);
    assert_eq!(out2.reason_code, OutcomeReasonCode::LostAcknowledgement);

    // Pre-I/O replay of `claim-case1` must also be refused with zero I/O.
    let r_replay = make_start_turn_request(
        "req-case3",
        "claim-case1",
        "del-case3",
        "corr-case3",
        prompt1,
    );
    let out_replay = client.dispatch(&r_replay, Some(prompt1));
    assert_eq!(out_replay.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        out_replay.reason_code,
        OutcomeReasonCode::DigestMismatchPreIo
    );
    assert!(!out_replay.native_io_performed);

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn sse_digest_mismatch_and_unverified_assistant_id_and_historical_inbox_id_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt1 = "Valid turn 1";
    let prompt2 = "Turn 2 with SSE digest mismatch";
    let prompt3 = "Turn 3 with unverified assistantMessageID";
    let prompt4 = "Turn 4 with SSE historical inboxID";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        accept_session_and_active_idle(&listener);

        // 2. GET /api/event SSE
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_0",
                "type": "server.connected",
                "data": {}
            }),
        );

        // Turn 1: normal completion with inboxID = "msg_ok_1".
        let (mut s2, _) = listener.accept().unwrap();
        let (_, _, b2) = read_raw_http_request(&mut s2).unwrap();
        let req1: Value = serde_json::from_slice(&b2).unwrap();
        let corr1 = req1["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s2,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_ok_1",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt1,
                        "metadata": { "client_correlation": corr1 }
                    }
                }
            }),
        );
        drop(s2);
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_ok_1",
                    "item": { "payload": { "text": prompt1, "metadata": { "client_correlation": corr1 } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_ok_1" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_ok_1" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_4",
                "type": "session.execution.succeeded",
                "data": { "sessionID": TEST_SESSION_ID }
            }),
        );

        // Turn 2: HTTP response matches, but SSE `session.inbox.enqueued` has tampered `item.payload.text`.
        let (mut s3, _) = listener.accept().unwrap();
        let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
        let req2: Value = serde_json::from_slice(&b3).unwrap();
        let corr2 = req2["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s3,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_digest_bad",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt2,
                        "metadata": { "client_correlation": corr2 }
                    }
                }
            }),
        );
        drop(s3);
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_5",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_digest_bad",
                    "item": { "payload": { "text": "TAMPERED TEXT", "metadata": { "client_correlation": corr2 } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_5b",
                "type": "session.inbox.delivered",
                "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_digest_bad" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_5c",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_digest_bad" }
            }),
        );

        // Reconcile 1 (after digest mismatch)
        let (mut s4, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s4).unwrap();
        write_json_response(&mut s4, 200, &serde_json::json!({ "data": [] }));
        drop(s4);
        let (mut s5, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s5).unwrap();
        write_json_response(
            &mut s5,
            200,
            &serde_json::json!({ "data": [{ "id": "idle_1", "sessionID": TEST_SESSION_ID, "type": "idle" }] }),
        );
        drop(s5);

        // Turn 3: `session.text.delta` arrives with an unverified `assistantMessageID`.
        let (mut s6, _) = listener.accept().unwrap();
        let (_, _, b6) = read_raw_http_request(&mut s6).unwrap();
        let req3: Value = serde_json::from_slice(&b6).unwrap();
        let corr3 = req3["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s6,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_unv_bad",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt3,
                        "metadata": { "client_correlation": corr3 }
                    }
                }
            }),
        );
        drop(s6);
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_6",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_unv_bad",
                    "item": { "payload": { "text": prompt3, "metadata": { "client_correlation": corr3 } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_7",
                "type": "session.text.delta",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "assistantMessageID": "unverified_asst_999",
                    "delta": "foreign delta"
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_7b",
                "type": "session.inbox.delivered",
                "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_unv_bad" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_7c",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_unv_bad" }
            }),
        );

        // Reconcile 2 (after unverified assistantMessageID)
        let (mut s7, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s7).unwrap();
        write_json_response(&mut s7, 200, &serde_json::json!({ "data": [] }));
        drop(s7);
        let (mut s8, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s8).unwrap();
        write_json_response(
            &mut s8,
            200,
            &serde_json::json!({ "data": [{ "id": "idle_2", "sessionID": TEST_SESSION_ID, "type": "idle" }] }),
        );
        drop(s8);

        // Turn 4: HTTP response has new ID "msg_t4", but SSE `session.inbox.enqueued` emits conflicting "msg_conflict_99".
        let (mut s9, _) = listener.accept().unwrap();
        let (_, _, b9) = read_raw_http_request(&mut s9).unwrap();
        let req4: Value = serde_json::from_slice(&b9).unwrap();
        let corr4 = req4["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s9,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_t4",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt4,
                        "metadata": { "client_correlation": corr4 }
                    }
                }
            }),
        );
        drop(s9);
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_8",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_conflict_99",
                    "item": { "payload": { "text": prompt4, "metadata": { "client_correlation": corr4 } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_8b",
                "type": "session.inbox.delivered",
                "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_t4" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_8c",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_t4" }
            }),
        );

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    // Turn 1 succeeds.
    let r1 = make_start_turn_request("req-m1", "claim-m1", "del-m1", "corr-m1", prompt1);
    assert_eq!(
        client.dispatch(&r1, Some(prompt1)).outcome,
        OutcomeStatus::Accepted
    );
    std::thread::sleep(Duration::from_millis(30));
    let _ = client.drain_observations();

    // Turn 2 fails closed on SSE digest mismatch.
    let r2 = make_start_turn_request("req-m2", "claim-m2", "del-m2", "corr-m2", prompt2);
    assert_eq!(
        client.dispatch(&r2, Some(prompt2)).outcome,
        OutcomeStatus::Unknown
    );
    std::thread::sleep(Duration::from_millis(20));

    // Reconcile back to Idle.
    let rec1 = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-rec-1".to_string(),
        attachment_id: "att-opencode-test-1".to_string(),
        attachment_generation: 1,
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        target_id: TEST_SESSION_ID.to_string(),
        authorization: None,
        precondition: OperationPrecondition {
            observed_target_state: ObservedTargetState::Unknown,
            requires_verified_idle: false,
        },
        input: None,
    };
    assert_eq!(
        client.dispatch(&rec1, None).outcome,
        OutcomeStatus::Accepted
    );

    // Turn 3 fails closed on unverified `assistantMessageID`.
    let r3 = make_start_turn_request("req-m3", "claim-m3", "del-m3", "corr-m3", prompt3);
    assert_eq!(
        client.dispatch(&r3, Some(prompt3)).outcome,
        OutcomeStatus::Unknown
    );
    std::thread::sleep(Duration::from_millis(20));

    // Reconcile back to Idle.
    let mut rec2 = rec1.clone();
    rec2.request_id = "req-rec-2".to_string();
    assert_eq!(
        client.dispatch(&rec2, None).outcome,
        OutcomeStatus::Accepted
    );

    // Turn 4 fails closed on SSE historical inboxID.
    let r4 = make_start_turn_request("req-m4", "claim-m4", "del-m4", "corr-m4", prompt4);
    assert_eq!(
        client.dispatch(&r4, Some(prompt4)).outcome,
        OutcomeStatus::Unknown
    );

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
fn os_lsof_verifier_accepts_same_process_and_rejects_foreign_reverse_four_tuple() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let self_pid = std::process::id();

    // 1. Positive check: both LISTEN and accepted ESTABLISHED reverse four-tuple owned by self_pid.
    let verifier = OsLsofConnectionVerifier::new();
    let client_ok = TcpStream::connect(listen_addr).unwrap();
    let (_accepted_ok, _) = listener.accept().unwrap();
    let res_ok = verifier.verify_established_connection(
        client_ok.local_addr().unwrap(),
        client_ok.peer_addr().unwrap(),
        self_pid,
    );
    assert!(
        res_ok.is_ok(),
        "expected same-process established connection to verify cleanly: {res_ok:?}"
    );
    drop(client_ok);

    // 2. Negative check: self_pid still owns the sole LISTEN socket on `listen_addr`, but the
    // reverse ESTABLISHED four-tuple is not owned by `self_pid` (aLISTEN-only check would pass,
    // whereas reverse four-tuple verification rejects).
    let other_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let other_client = TcpStream::connect(other_listener.local_addr().unwrap()).unwrap();
    let (_other_accepted, _) = other_listener.accept().unwrap();
    let res_unmatched_tuple = verifier.verify_established_connection(
        other_client.local_addr().unwrap(),
        listen_addr,
        self_pid,
    );
    assert!(
        res_unmatched_tuple.is_err(),
        "OsLsofConnectionVerifier must reject when self_pid owns LISTEN on listen_addr but not the ESTABLISHED reverse four-tuple"
    );

    // 3. Negative check: connection owned by self_pid verified against a foreign PID.
    let client_bad_pid = TcpStream::connect(listen_addr).unwrap();
    let (_accepted_bad_pid, _) = listener.accept().unwrap();
    let res_bad_pid = OsLsofConnectionVerifier::new().verify_established_connection(
        client_bad_pid.local_addr().unwrap(),
        client_bad_pid.peer_addr().unwrap(),
        self_pid.saturating_add(99_999),
    );
    assert!(
        res_bad_pid.is_err(),
        "OsLsofConnectionVerifier must reject foreign PID"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn absent_and_registered_handler_late_callbacks_perform_zero_io() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);
    let reply_posts = Arc::new(AtomicU32::new(0));
    let reply_posts_clone = Arc::clone(&reply_posts);

    let prompt_text = "Trigger permission callbacks.";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        accept_session_and_active_idle(&listener);

        // 2. GET /api/event SSE
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        // 3. POST /api/session/{id}/prompt
        let (mut s3, _) = listener.accept().unwrap();
        let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
        let req_json: Value = serde_json::from_slice(&b3).unwrap();
        let corr_id = req_json["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s3,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_late_1",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt_text,
                        "metadata": { "client_correlation": corr_id }
                    }
                }
            }),
        );
        drop(s3);

        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_late_1",
                    "item": { "payload": { "text": prompt_text, "metadata": { "client_correlation": corr_id } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_late_1" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_late_1" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_4",
                "type": "permission.asked",
                "data": {
                    "id": "per_expired_1",
                    "sessionID": TEST_SESSION_ID,
                    "action": "bash",
                    "source": { "type": "tool", "messageID": "asst_late_1", "id": "t1" }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_5",
                "type": "permission.asked",
                "data": {
                    "id": "per_cancelled_2",
                    "sessionID": TEST_SESSION_ID,
                    "action": "edit",
                    "source": { "type": "tool", "messageID": "asst_late_1", "id": "t2" }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_6",
                "type": "permission.asked",
                "data": {
                    "id": "per_completed_3",
                    "sessionID": TEST_SESSION_ID,
                    "action": "bash",
                    "source": { "type": "tool", "messageID": "asst_late_1", "id": "t3" }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_7",
                "type": "permission.asked",
                "data": {
                    "id": "per_gen_stale_4",
                    "sessionID": TEST_SESSION_ID,
                    "action": "bash",
                    "source": { "type": "tool", "messageID": "asst_late_1", "id": "t4" }
                }
            }),
        );

        let _ = listener.set_nonblocking(true);
        while !stop_sse_clone.load(Ordering::SeqCst) {
            if let Ok((mut s, _)) = listener.accept() {
                if let Some((_, path, _)) = read_raw_http_request(&mut s) {
                    if path.contains("/permission/") {
                        reply_posts_clone.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    cfg.callback_handler_registered = false;
    cfg.callback_ttl = Duration::ZERO;
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let req = make_start_turn_request(
        "req-late-1",
        "claim-late-1",
        "del-late-1",
        "corr-late-1",
        prompt_text,
    );
    assert_eq!(
        client.dispatch(&req, Some(prompt_text)).outcome,
        OutcomeStatus::Accepted
    );

    std::thread::sleep(Duration::from_millis(30));
    let pending = client.pending_callbacks();
    assert_eq!(pending.len(), 4);

    // 1. Expired callback (`callback_ttl == 0`) on absent handler must return `DeadlineExpired` with 0 I/O.
    let cb_exp = pending
        .iter()
        .find(|c| c.native_request_id == "per_expired_1")
        .unwrap();
    let ans_exp = client
        .resolve_callback(&cb_exp.callback_id, None, None)
        .unwrap();
    assert_eq!(ans_exp.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(ans_exp.late_reason, LateReason::DeadlineExpired);
    assert!(!ans_exp.native_io_performed);

    // 2. Cancelled callback takes precedence over `DeadlineExpired` (`SEM-C08`).
    let cb_can = pending
        .iter()
        .find(|c| c.native_request_id == "per_cancelled_2")
        .unwrap();
    client.cancel_callback(&cb_can.cancellation_token);
    let ans_can = client
        .resolve_callback(&cb_can.callback_id, None, None)
        .unwrap();
    assert_eq!(ans_can.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(ans_can.late_reason, LateReason::RequestCancelled);
    assert!(!ans_can.native_io_performed);

    // 3. Generation change takes highest precedence (`GenerationStale`).
    let cb_gen = pending
        .iter()
        .find(|c| c.native_request_id == "per_gen_stale_4")
        .unwrap();
    client.set_current_attachment_generation(2);
    let ans_gen = client
        .resolve_callback(&cb_gen.callback_id, None, None)
        .unwrap();
    assert_eq!(ans_gen.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(ans_gen.late_reason, LateReason::GenerationStale);
    assert!(!ans_gen.native_io_performed);

    assert_eq!(reply_posts.load(Ordering::SeqCst), 0);
    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn foreign_session_permission_replied_and_unverified_permission_asked_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt_text = "Run tool.";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        accept_session_and_active_idle(&listener);

        // 2. GET /api/event SSE
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        // 3. POST /api/session/{id}/prompt
        let (mut s3, _) = listener.accept().unwrap();
        let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
        let req_json: Value = serde_json::from_slice(&b3).unwrap();
        let corr_id = req_json["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s3,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_for_1",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt_text,
                        "metadata": { "client_correlation": corr_id }
                    }
                }
            }),
        );
        drop(s3);

        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_for_1",
                    "item": { "payload": { "text": prompt_text, "metadata": { "client_correlation": corr_id } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_for_1" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_for_1" }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_4",
                "type": "permission.asked",
                "data": {
                    "id": "per_for_1",
                    "sessionID": TEST_SESSION_ID,
                    "action": "bash",
                    "source": { "type": "tool", "messageID": "asst_for_1", "id": "t1" }
                }
            }),
        );

        // 4. Reply POST returns 204, but SSE `permission.replied` carries a FOREIGN sessionID!
        let (mut s4, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s4).unwrap();
        s4.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        drop(s4);

        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_5",
                "type": "permission.replied",
                "data": {
                    "id": "per_for_1",
                    "requestID": "per_for_1",
                    "sessionID": "ses_FOREIGN99999999",
                    "reply": "reject"
                }
            }),
        );

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let req = make_start_turn_request(
        "req-for-1",
        "claim-for-1",
        "del-for-1",
        "corr-for-1",
        prompt_text,
    );
    assert_eq!(
        client.dispatch(&req, Some(prompt_text)).outcome,
        OutcomeStatus::Accepted
    );

    std::thread::sleep(Duration::from_millis(30));
    let pending = client.pending_callbacks();
    assert_eq!(pending.len(), 1);

    let answer = client
        .resolve_callback(&pending[0].callback_id, None, None)
        .unwrap();
    let receipt = answer.refusal_receipt.expect("refusal receipt");
    assert_eq!(
        receipt.native_ack_status,
        NativeAckStatus::Unknown,
        "foreign-session permission.replied must not produce ConfirmedDenial"
    );

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn turn_start_requires_enqueued_and_delivered_before_step_started_and_execution_succeeded() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt1 = "Turn 1 skips enqueued/delivered";
    let prompt2 = "Turn 2 skips delivered before execution.succeeded";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        accept_session_and_active_idle(&listener);

        // 2. GET /api/event SSE
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        // Turn 1: POST succeeds, but server emits `session.step.started` directly without
        // `session.inbox.enqueued` or `session.inbox.delivered`.
        let (mut s3, _) = listener.accept().unwrap();
        let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
        let req1: Value = serde_json::from_slice(&b3).unwrap();
        let corr1 = req1["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s3,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_skip_1",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt1,
                        "metadata": { "client_correlation": corr1 }
                    }
                }
            }),
        );
        drop(s3);
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_skip_1",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_skip_1" }
            }),
        );

        // Second verify_owned_session() call while Unknown is latched.
        accept_session_and_active_idle(&listener);

        // Reconcile 1 back to Idle (no user messages committed on server).
        let (mut s4, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s4).unwrap();
        write_json_response(&mut s4, 200, &serde_json::json!({ "data": {} }));
        drop(s4);
        let (mut s5, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s5).unwrap();
        write_json_response(
            &mut s5,
            200,
            &serde_json::json!({ "data": [{ "id": "idle_1", "type": "idle" }] }),
        );
        drop(s5);

        // Turn 2: `session.inbox.enqueued` arrives, followed directly by `session.execution.succeeded`
        // without `session.inbox.delivered` (kills surviving mutant on `!st.verified_inbox_ids.contains(&turn_id)`).
        let (mut s6, _) = listener.accept().unwrap();
        let (_, _, b6) = read_raw_http_request(&mut s6).unwrap();
        let req2: Value = serde_json::from_slice(&b6).unwrap();
        let corr2 = req2["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s6,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_skip_2",
                    "sessionID": TEST_SESSION_ID,
                    "type": "user",
                    "payload": {
                        "text": prompt2,
                        "metadata": { "client_correlation": corr2 }
                    }
                }
            }),
        );
        drop(s6);
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_enq_2",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_skip_2",
                    "item": { "payload": { "text": prompt2, "metadata": { "client_correlation": corr2 } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_succ_2",
                "type": "session.execution.succeeded",
                "data": { "sessionID": TEST_SESSION_ID }
            }),
        );

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    // Turn 1 must fail closed as Unknown because `session.inbox.enqueued` + `session.inbox.delivered` never arrived.
    let r1 = make_start_turn_request(
        "req-order-1",
        "claim-order-1",
        "del-order-1",
        "corr-order-1",
        prompt1,
    );
    assert_eq!(
        client.dispatch(&r1, Some(prompt1)).outcome,
        OutcomeStatus::Unknown
    );
    let obs1 = client.drain_observations();
    assert!(
        !obs1
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnStarted),
        "TurnStarted must not be emitted without session.inbox.enqueued + session.inbox.delivered"
    );

    // Calling verify_owned_session() while Unknown is latched must NOT reset state to Idle.
    client.verify_owned_session().unwrap();
    let r_blocked = make_start_turn_request(
        "req-order-1b",
        "claim-order-1b",
        "del-order-1b",
        "corr-order-1b",
        prompt1,
    );
    assert_eq!(
        client.dispatch(&r_blocked, Some(prompt1)).outcome,
        OutcomeStatus::NotSent
    );

    // Reconcile back to Idle.
    let rec = make_reconcile_request("req-order-rec");
    assert_eq!(client.dispatch(&rec, None).outcome, OutcomeStatus::Accepted);

    // Turn 2 must fail closed as Unknown when `session.execution.succeeded` arrives before `session.inbox.delivered`.
    let r2 = make_start_turn_request(
        "req-order-2",
        "claim-order-2",
        "del-order-2",
        "corr-order-2",
        prompt2,
    );
    assert_eq!(
        client.dispatch(&r2, Some(prompt2)).outcome,
        OutcomeStatus::Unknown
    );
    let obs2 = client.drain_observations();
    assert!(
        !obs2
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnCompleted),
        "TurnCompleted must not be emitted when session.inbox.delivered was never observed"
    );

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn chunked_sse_and_reconcile_digest_validation_and_bounded_http_limits() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt_text = "Chunked SSE and reconcile digest validation";

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        accept_session_and_active_idle(&listener);

        // 2. GET /api/event SSE using `Transfer-Encoding: chunked` with 3-byte chunks!
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        let sse_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        sse_stream.write_all(sse_head.as_bytes()).unwrap();
        let connected_payload =
            b"data: {\"id\":\"evt_0\",\"type\":\"server.connected\",\"data\":{}}\n\n";
        for chunk in connected_payload.chunks(3) {
            let chunk_header = format!("{:x}\r\n", chunk.len());
            sse_stream.write_all(chunk_header.as_bytes()).unwrap();
            sse_stream.write_all(chunk).unwrap();
            sse_stream.write_all(b"\r\n").unwrap();
            sse_stream.flush().unwrap();
        }

        // 3. POST /api/session/{id}/prompt returns an oversized Content-Length (> 4 MiB).
        let (mut s3, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s3).unwrap();
        let bad_head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n{}";
        let _ = s3.write_all(bad_head.as_bytes());
        drop(s3);

        // 4. Reconcile attempt where user message in history has TAMPERED text: must fail!
        let (mut s4, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s4).unwrap();
        write_json_response(&mut s4, 200, &serde_json::json!({ "data": {} }));
        drop(s4);
        let (mut s5, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s5).unwrap();
        write_json_response(
            &mut s5,
            200,
            &serde_json::json!({
                "data": [
                    {
                        "id": "msg_tampered_1",
                        "type": "user",
                        "text": "WRONG PROMPT TEXT ON SERVER",
                        "metadata": { "client_correlation": "corr-chunk-1" }
                    },
                    { "id": "idle_1", "type": "idle" }
                ]
            }),
        );
        drop(s5);

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    // Verifies 3-byte chunked SSE `server.connected` decodes cleanly!
    client.verify_owned_session().unwrap();

    // Oversized Content-Length fails closed as Unknown (`DisconnectAfterSend`) without allocating 999 MB.
    let r1 = make_start_turn_request(
        "req-chunk-1",
        "claim-chunk-1",
        "del-chunk-1",
        "corr-chunk-1",
        prompt_text,
    );
    let out1 = client.dispatch(&r1, Some(prompt_text));
    assert_eq!(out1.outcome, OutcomeStatus::Unknown);
    assert_eq!(out1.reason_code, OutcomeReasonCode::DisconnectAfterSend);

    // Reconcile rejects history whose user message text SHA-256 does not match dispatched digest.
    let rec = make_reconcile_request("req-chunk-rec");
    let rec_out = client.dispatch(&rec, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Unknown);
    assert_eq!(rec_out.reason_code, OutcomeReasonCode::LostAcknowledgement);

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn missing_or_empty_source_message_id_and_failed_registered_callback_reply_fail_closed() {
    use crowprims_controllers::contract::{CallbackAuthorizationGrant, GrantDecision};

    let prompt_text = "Permission attribution and callback reply failure probe";

    // Subcase A: missing `source.messageID` and empty `source.messageID: ""`
    // while `verified_assistant_message_ids` is non-empty MUST fail closed (`Unknown` latched,
    // callback never enqueued).
    for (label, bad_source) in [
        (
            "missing_message_id",
            serde_json::json!({ "type": "tool", "id": "t-missing" }),
        ),
        (
            "empty_message_id",
            serde_json::json!({ "type": "tool", "messageID": "", "id": "t-empty" }),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_sse_clone = Arc::clone(&stop_sse);

        let server_thread = std::thread::spawn(move || {
            accept_session_and_active_idle(&listener);

            let (mut sse_stream, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse_stream).unwrap();
            sse_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            let (mut s3, _) = listener.accept().unwrap();
            let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
            let req_json: Value = serde_json::from_slice(&b3).unwrap();
            let corr_id = req_json["metadata"]["client_correlation"]
                .as_str()
                .unwrap()
                .to_string();
            write_json_response(
                &mut s3,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_case1_user",
                        "sessionID": TEST_SESSION_ID,
                        "type": "user",
                        "payload": {
                            "text": prompt_text,
                            "metadata": { "client_correlation": corr_id }
                        }
                    }
                }),
            );
            drop(s3);

            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_1",
                    "type": "session.inbox.enqueued",
                    "data": {
                        "inboxID": "msg_case1_user",
                        "sessionID": TEST_SESSION_ID,
                        "item": {
                            "type": "user",
                            "payload": {
                                "text": prompt_text,
                                "metadata": { "client_correlation": corr_id }
                            }
                        }
                    }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_2",
                    "type": "session.inbox.delivered",
                    "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_case1_user" }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_3",
                    "type": "session.step.started",
                    "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_verified_case1" }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_4",
                    "type": "permission.asked",
                    "data": {
                        "id": "per_bad_src",
                        "sessionID": TEST_SESSION_ID,
                        "action": "bash",
                        "source": bad_source
                    }
                }),
            );

            while !stop_sse_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.callback_handler_registered = true;
        cfg.connection_verifier = Arc::new(verifier);
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let req = make_start_turn_request(
            "req-sec-case1",
            "claim-sec-case1",
            "del-sec-case1",
            "corr-sec-case1",
            prompt_text,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt_text)).outcome,
            OutcomeStatus::Accepted,
            "{label}: start-turn should succeed"
        );

        std::thread::sleep(Duration::from_millis(35));
        assert!(
            client.pending_callbacks().is_empty(),
            "{label}: permission.asked with missing/empty source.messageID must never be enqueued"
        );
        let obs = client.drain_observations();
        assert!(
            obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap),
            "{label}: must emit CoverageGap"
        );
        let req2 = make_start_turn_request(
            "req-sec-case1-next",
            "claim-sec-case1-next",
            "del-sec-case1-next",
            "corr-sec-case1-next",
            prompt_text,
        );
        let out2 = client.dispatch(&req2, Some(prompt_text));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out2.native_io_performed);

        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }

    // Subcase B: registered-handler callback reply that performs I/O and fails
    // (non-204 HTTP 500 or mid-reply connection reset) latches `Unknown`, removes the callback
    // from `pending_callbacks`, and refuses any second `resolve_callback` or next `StartTurn` pre-I/O.
    for fail_with_eof in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_sse_clone = Arc::clone(&stop_sse);
        let reply_requests = Arc::new(AtomicU32::new(0));
        let reply_requests_clone = Arc::clone(&reply_requests);

        let server_thread = std::thread::spawn(move || {
            accept_session_and_active_idle(&listener);

            let (mut sse_stream, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse_stream).unwrap();
            sse_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            let (mut s3, _) = listener.accept().unwrap();
            let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
            let req_json: Value = serde_json::from_slice(&b3).unwrap();
            let corr_id = req_json["metadata"]["client_correlation"]
                .as_str()
                .unwrap()
                .to_string();
            write_json_response(
                &mut s3,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_case2_user",
                        "sessionID": TEST_SESSION_ID,
                        "type": "user",
                        "payload": {
                            "text": prompt_text,
                            "metadata": { "client_correlation": corr_id }
                        }
                    }
                }),
            );
            drop(s3);

            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_1",
                    "type": "session.inbox.enqueued",
                    "data": {
                        "inboxID": "msg_case2_user",
                        "sessionID": TEST_SESSION_ID,
                        "item": {
                            "type": "user",
                            "payload": {
                                "text": prompt_text,
                                "metadata": { "client_correlation": corr_id }
                            }
                        }
                    }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_2",
                    "type": "session.inbox.delivered",
                    "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_case2_user" }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_3",
                    "type": "session.step.started",
                    "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_verified_case2" }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_4",
                    "type": "permission.asked",
                    "data": {
                        "id": "per_case2_1",
                        "sessionID": TEST_SESSION_ID,
                        "action": "bash",
                        "source": { "type": "tool", "messageID": "asst_verified_case2", "id": "t-case2" }
                    }
                }),
            );

            let (mut s4, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s4).unwrap();
            reply_requests_clone.fetch_add(1, Ordering::SeqCst);
            if fail_with_eof {
                drop(s4);
            } else {
                write_json_response(&mut s4, 500, &serde_json::json!({ "error": "boom" }));
                drop(s4);
            }

            while !stop_sse_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.callback_handler_registered = true;
        cfg.connection_verifier = Arc::new(verifier);
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let req = make_start_turn_request(
            "req-sec-case2",
            "claim-sec-case2",
            "del-sec-case2",
            "corr-sec-case2",
            prompt_text,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt_text)).outcome,
            OutcomeStatus::Accepted
        );

        std::thread::sleep(Duration::from_millis(35));
        let pending = client.pending_callbacks();
        assert_eq!(pending.len(), 1);
        let cb_id = pending[0].callback_id.clone();

        let err1 = client
            .resolve_callback(
                &cb_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-sec-case2-1".to_string(),
                    policy_handle: "pol-opencode-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .unwrap_err();
        assert!(err1.native_io_performed);
        assert!(client.pending_callbacks().is_empty());

        // Second `resolve_callback` on the same callback MUST fail pre-I/O with zero network I/O.
        let err2 = client
            .resolve_callback(
                &cb_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-sec-case2-2".to_string(),
                    policy_handle: "pol-opencode-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .unwrap_err();
        assert!(!err2.native_io_performed);
        assert_eq!(reply_requests.load(Ordering::SeqCst), 1);

        // Next `StartTurn` MUST be refused pre-I/O because `Unknown` is latched.
        let req2 = make_start_turn_request(
            "req-sec-case2-next",
            "claim-sec-case2-next",
            "del-sec-case2-next",
            "corr-sec-case2-next",
            prompt_text,
        );
        let out2 = client.dispatch(&req2, Some(prompt_text));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out2.native_io_performed);

        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }
}

#[derive(Clone)]
struct DelayedOnNthConnectionVerifier {
    expected_pid: u32,
    delay_from_call: u32,
    sleep_duration: Duration,
    calls: Arc<AtomicU32>,
}

impl EstablishedConnectionVerifier for DelayedOnNthConnectionVerifier {
    fn verify_established_connection(
        &self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        expected_listener_pid: u32,
    ) -> Result<(), String> {
        if !local_addr.ip().is_loopback() || !peer_addr.ip().is_loopback() {
            return Err("non-loopback address".to_string());
        }
        if expected_listener_pid != self.expected_pid {
            return Err("pid mismatch".to_string());
        }
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= self.delay_from_call {
            std::thread::sleep(self.sleep_duration);
        }
        Ok(())
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn generation_revocation_and_callback_connect_expiry_and_active_probe_and_reconcile_settlement_guards(
) {
    use crowprims_controllers::contract::{CallbackAuthorizationGrant, GrantDecision};

    // 1. Initial native idle check: `GET /api/session` omits `active`/`status`, while
    // `GET /api/session/active` reports the session active -> must latch `Unknown` and refuse `StartTurn`.
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_sse_clone = Arc::clone(&stop_sse);

        let server_thread = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let (m1, p1, _) = read_raw_http_request(&mut s1).unwrap();
            assert_eq!((m1.as_str(), p1.as_str()), ("GET", "/api/session"));
            write_json_response(
                &mut s1,
                200,
                &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
            );
            drop(s1);

            let (mut s2, _) = listener.accept().unwrap();
            let (m2, p2, _) = read_raw_http_request(&mut s2).unwrap();
            assert_eq!((m2.as_str(), p2.as_str()), ("GET", "/api/session/active"));
            write_json_response(
                &mut s2,
                200,
                &serde_json::json!({
                    "data": { TEST_SESSION_ID: { "id": TEST_SESSION_ID } }
                }),
            );
            drop(s2);

            let (mut sse_stream, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse_stream).unwrap();
            sse_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );
            while !stop_sse_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.connection_verifier = Arc::new(verifier);
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let obs = client.drain_observations();
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap));

        let req = make_start_turn_request("req-busy-init", "c-b1", "d-b1", "corr-b1", "ping");
        let out = client.dispatch(&req, Some("ping"));
        assert_eq!(out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out.native_io_performed);

        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }

    // 2. Owner-generation revocation + callback deadline expiry during `connect_verified_stream()`
    // + reconcile rejecting unrecognized correlation and locally-cancelled unsettled callback.
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_sse_clone = Arc::clone(&stop_sse);
        let callback_reply_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
        let callback_reply_bytes_clone = Arc::clone(&callback_reply_bytes);

        let prompt_text = "Trigger callback and test connect-time expiry";

        // Calls 1..=4 are: GET /api/session, GET /api/session/active, GET /api/event, POST /prompt.
        // Call 5 is the callback reply connection, which sleeps 180ms past the 80ms callback TTL!
        let slow_verifier = DelayedOnNthConnectionVerifier {
            expected_pid: TEST_CHILD_PID,
            delay_from_call: 5,
            sleep_duration: Duration::from_millis(180),
            calls: Arc::new(AtomicU32::new(0)),
        };

        let server_thread = std::thread::spawn(move || {
            accept_session_and_active_idle(&listener);

            let (mut sse_stream, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse_stream).unwrap();
            sse_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            // POST /api/session/{id}/prompt
            let (mut s3, _) = listener.accept().unwrap();
            let (_, _, b3) = read_raw_http_request(&mut s3).unwrap();
            let req_json: Value = serde_json::from_slice(&b3).unwrap();
            let corr_id = req_json["metadata"]["client_correlation"]
                .as_str()
                .unwrap()
                .to_string();
            write_json_response(
                &mut s3,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_exp_u1",
                        "sessionID": TEST_SESSION_ID,
                        "type": "user",
                        "payload": {
                            "text": prompt_text,
                            "metadata": { "client_correlation": corr_id }
                        }
                    }
                }),
            );
            drop(s3);

            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_1",
                    "type": "session.inbox.enqueued",
                    "data": {
                        "inboxID": "msg_exp_u1",
                        "sessionID": TEST_SESSION_ID,
                        "item": {
                            "type": "user",
                            "payload": {
                                "text": prompt_text,
                                "metadata": { "client_correlation": corr_id }
                            }
                        }
                    }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_2",
                    "type": "session.inbox.delivered",
                    "data": { "sessionID": TEST_SESSION_ID, "inboxID": "msg_exp_u1" }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_3",
                    "type": "session.step.started",
                    "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_exp_1" }
                }),
            );
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_4",
                    "type": "permission.asked",
                    "data": {
                        "id": "per_exp_connect_1",
                        "sessionID": TEST_SESSION_ID,
                        "action": "bash",
                        "source": { "type": "tool", "messageID": "asst_exp_1", "id": "t-exp-1" }
                    }
                }),
            );

            // Callback reply TCP connection: verifier sleeps past TTL, so client must drop stream
            // before writing a single byte!
            let (mut s_cb, _) = listener.accept().unwrap();
            s_cb.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut captured = Vec::new();
            let _ = s_cb.read_to_end(&mut captured);
            *callback_reply_bytes_clone.lock().unwrap() = captured;
            drop(s_cb);

            // Reconcile attempt 1: unsettled callback still not natively settled -> must return Unknown!
            let (mut s_rec1_active, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s_rec1_active).unwrap();
            write_json_response(&mut s_rec1_active, 200, &serde_json::json!({ "data": {} }));
            drop(s_rec1_active);
            let (mut s_rec1_msgs, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s_rec1_msgs).unwrap();
            write_json_response(
                &mut s_rec1_msgs,
                200,
                &serde_json::json!({
                    "data": [
                        {
                            "id": "msg_exp_u1",
                            "type": "user",
                            "text": prompt_text,
                            "metadata": { "client_correlation": corr_id }
                        }
                    ]
                }),
            );
            drop(s_rec1_msgs);

            // Now emit native `permission.replied` SSE settlement, then serve Reconcile attempt 2
            // with an UNRECOGNIZED `client_correlation` -> must still fail closed into Unknown!
            write_sse_frame(
                &mut sse_stream,
                &serde_json::json!({
                    "id": "evt_5",
                    "type": "permission.replied",
                    "data": {
                        "id": "per_exp_connect_1",
                        "requestID": "per_exp_connect_1",
                        "sessionID": TEST_SESSION_ID,
                        "reply": "reject"
                    }
                }),
            );

            let (mut s_rec2_active, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s_rec2_active).unwrap();
            write_json_response(&mut s_rec2_active, 200, &serde_json::json!({ "data": {} }));
            drop(s_rec2_active);
            let (mut s_rec2_msgs, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s_rec2_msgs).unwrap();
            write_json_response(
                &mut s_rec2_msgs,
                200,
                &serde_json::json!({
                    "data": [
                        {
                            "id": "msg_exp_u1",
                            "type": "user",
                            "text": prompt_text,
                            "metadata": { "client_correlation": corr_id }
                        },
                        {
                            "id": "msg_foreign_u2",
                            "type": "user",
                            "text": "foreign prompt",
                            "metadata": { "client_correlation": "corr-never-dispatched" }
                        }
                    ]
                }),
            );
            drop(s_rec2_msgs);

            while !stop_sse_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.callback_handler_registered = true;
        cfg.callback_ttl = Duration::from_millis(80);
        cfg.connection_verifier = Arc::new(slow_verifier);
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let req = make_start_turn_request(
            "req-exp-1",
            "claim-exp-1",
            "del-exp-1",
            "corr-exp-1",
            prompt_text,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt_text)).outcome,
            OutcomeStatus::Accepted
        );

        std::thread::sleep(Duration::from_millis(20));
        let pending = client.pending_callbacks();
        assert_eq!(pending.len(), 1);

        // Callback starts on-time (~20ms < 80ms), but `connect_verified_stream()` sleeps 180ms.
        // Post-connect / pre-write check must abort with 0 bytes written!
        let ans = client
            .resolve_callback(
                &pending[0].callback_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-exp-1".to_string(),
                    policy_handle: "pol-opencode-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .unwrap();
        assert_eq!(ans.resolution, CallbackResolution::LateAnswerRejected);
        assert_eq!(ans.late_reason, LateReason::DeadlineExpired);
        assert!(!ans.native_io_performed);
        assert!(
            callback_reply_bytes.lock().unwrap().is_empty(),
            "zero HTTP bytes may be written if callback expires during connection verification"
        );

        // Reconcile attempt 1 fails closed because `per_exp_connect_1` has no native settlement yet.
        let rec1 = make_reconcile_request("req-rec-unsettled-cb");
        let rec_out1 = client.dispatch(&rec1, None);
        assert_eq!(rec_out1.outcome, OutcomeStatus::Unknown);

        // Wait briefly for `permission.replied` SSE, then Reconcile attempt 2 fails closed on
        // unrecognized `corr-never-dispatched` user message.
        std::thread::sleep(Duration::from_millis(30));
        let rec2 = make_reconcile_request("req-rec-unknown-corr");
        let rec_out2 = client.dispatch(&rec2, None);
        assert_eq!(rec_out2.outcome, OutcomeStatus::Unknown);

        // Revoking owner generation (`set_current_attachment_generation(2)`) rejects BOTH
        // generation-1 requests AND generation-2 requests on the generation-1 handle pre-I/O!
        client.set_current_attachment_generation(2);
        let gen1_req = make_start_turn_request("req-g1", "c-g1", "d-g1", "corr-g1", "hi");
        let gen1_out = client.dispatch(&gen1_req, Some("hi"));
        assert_eq!(gen1_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            gen1_out.reason_code,
            OutcomeReasonCode::GenerationMismatchPreIo
        );
        assert!(!gen1_out.native_io_performed);

        let mut gen2_req = make_start_turn_request("req-g2", "c-g2", "d-g2", "corr-g2", "hi");
        gen2_req.attachment_generation = 2;
        gen2_req
            .authorization
            .as_mut()
            .unwrap()
            .attachment_generation = 2;
        let gen2_out = client.dispatch(&gen2_req, Some("hi"));
        assert_eq!(gen2_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            gen2_out.reason_code,
            OutcomeReasonCode::GenerationMismatchPreIo
        );
        assert!(!gen2_out.native_io_performed);

        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }
}

#[test]
fn process_incarnation_latch_and_empty_sse_data_lines_cap_fail_closed() {
    // 1. Process incarnation (`lstart`) latch rejects numeric PID reuse and mid-check race.
    let latch: Mutex<Option<(u32, String)>> = Mutex::new(None);
    verify_process_incarnation_with(
        &latch,
        TEST_CHILD_PID,
        |_| Ok("Sat Nov  7 12:00:00 2026".to_string()),
        || Ok(()),
    )
    .expect("first incarnation pins cleanly");

    let reused_pid_err = verify_process_incarnation_with(
        &latch,
        TEST_CHILD_PID,
        |_| Ok("Sat Nov  7 12:05:00 2026".to_string()),
        || Ok(()),
    )
    .expect_err("same numeric PID with new lstart must fail closed");
    assert!(reused_pid_err.contains("process incarnation changed"));

    let mid_race_latch: Mutex<Option<(u32, String)>> = Mutex::new(None);
    let mut seq = 0u32;
    let mid_race_err = verify_process_incarnation_with(
        &mid_race_latch,
        TEST_CHILD_PID,
        |_| {
            seq += 1;
            if seq == 1 {
                Ok("Sat Nov  7 12:00:00 2026".to_string())
            } else {
                Ok("Sat Nov  7 12:00:01 2026".to_string())
            }
        },
        || Ok(()),
    )
    .expect_err("lstart changing between pre-lsof and post-lsof probes must fail closed");
    assert!(mid_race_err.contains("mid-verification"));

    // 2. Empty SSE `data:` lines (> 1024) before event boundary fail closed with `TransportSetup`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = MockConnectionVerifier::new(TEST_CHILD_PID);

    let server_thread = std::thread::spawn(move || {
        accept_session_and_active_idle(&listener);
        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        sse_stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        for _ in 0..1030 {
            let _ = sse_stream.write_all(b"data:\n");
        }
        let _ = sse_stream.flush();
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.connection_verifier = Arc::new(verifier);
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    let err = client
        .verify_owned_session()
        .expect_err("unbounded empty SSE data: lines must fail closed");
    assert!(
        matches!(err, OpencodeAdapterError::TransportSetup(_)),
        "expected TransportSetup error on MAX_SSE_DATA_LINES overflow, got {err:?}"
    );
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn generation_revocation_during_connect_and_interrupt_digest_mismatch_perform_zero_io() {
    struct HookedVerifier {
        arm_revocation: Arc<AtomicBool>,
        target_client: Mutex<Option<Arc<OpencodeControllerClient>>>,
    }
    impl EstablishedConnectionVerifier for HookedVerifier {
        fn verify_established_connection(
            &self,
            local_addr: SocketAddr,
            peer_addr: SocketAddr,
            expected_listener_pid: u32,
        ) -> Result<(), String> {
            if !local_addr.ip().is_loopback()
                || !peer_addr.ip().is_loopback()
                || expected_listener_pid != TEST_CHILD_PID
            {
                return Err("unexpected peer".to_string());
            }
            if self.arm_revocation.swap(false, Ordering::SeqCst) {
                if let Some(c) = self.target_client.lock().unwrap().as_ref() {
                    c.set_current_attachment_generation(2);
                }
            }
            Ok(())
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let arm_revocation = Arc::new(AtomicBool::new(false));
    let verifier = Arc::new(HookedVerifier {
        arm_revocation: Arc::clone(&arm_revocation),
        target_client: Mutex::new(None),
    });
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_sse_clone = Arc::clone(&stop_sse);

    let prompt1 = "First turn to test interrupt digest binding.";
    let prompt2 = "Second turn revoked post-connect before HTTP write.";

    let server_thread = std::thread::spawn(move || {
        accept_session_and_active_idle(&listener);

        let (mut sse_stream, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse_stream).unwrap();
        sse_stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        // 1. Accept first StartTurn.
        let (mut s1, _) = listener.accept().unwrap();
        let (_, _, b1) = read_raw_http_request(&mut s1).unwrap();
        let j1: Value = serde_json::from_slice(&b1).unwrap();
        let corr1 = j1["metadata"]["client_correlation"]
            .as_str()
            .unwrap()
            .to_string();
        write_json_response(
            &mut s1,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_int_f2",
                    "sessionID": TEST_SESSION_ID,
                    "payload": { "text": prompt1, "metadata": { "client_correlation": corr1 } }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_int_f2",
                    "item": {
                        "id": "msg_int_f2",
                        "sessionID": TEST_SESSION_ID,
                        "payload": { "text": prompt1, "metadata": { "client_correlation": corr1 } }
                    }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_int_f2",
                    "item": {
                        "id": "msg_int_f2",
                        "sessionID": TEST_SESSION_ID,
                        "payload": { "text": prompt1, "metadata": { "client_correlation": corr1 } }
                    }
                }
            }),
        );
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "msg_asst_f2" }
            }),
        );

        // 2. Only the valid Interrupt reaches the server (tampered Interrupt is rejected pre-I/O).
        let (mut s_int, _) = listener.accept().unwrap();
        let (_, int_path, _) = read_raw_http_request(&mut s_int).unwrap();
        assert!(int_path.ends_with("/interrupt"));
        write_json_response(&mut s_int, 200, &serde_json::json!({ "interrupted": true }));
        write_sse_frame(
            &mut sse_stream,
            &serde_json::json!({
                "id": "evt_4",
                "type": "session.execution.succeeded",
                "data": { "sessionID": TEST_SESSION_ID }
            }),
        );

        // 3. Second StartTurn connects, revokes generation inside HookedVerifier, and drops stream
        // with ZERO HTTP bytes written.
        let (mut s_revoked, _) = listener.accept().unwrap();
        s_revoked
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut probe_buf = [0u8; 16];
        let n = s_revoked.read(&mut probe_buf).unwrap_or(0);
        assert_eq!(
            n, 0,
            "expected zero HTTP bytes written when generation is revoked post-connect / pre-write"
        );

        while !stop_sse_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    cfg.connection_verifier = Arc::clone(&verifier) as Arc<dyn EstablishedConnectionVerifier>;
    let client = Arc::new(OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap());
    *verifier.target_client.lock().unwrap() = Some(Arc::clone(&client));

    client.verify_owned_session().unwrap();

    let r1 = make_start_turn_request("req-f2-1", "claim-f2-1", "del-f2-1", "corr-f2-1", prompt1);
    let out1 = client.dispatch(&r1, Some(prompt1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);

    // Tampered Interrupt digest (`authorization.content_sha256` != `input.content_sha256`) fails closed pre-I/O.
    let mut bad_int = make_interrupt_request("req-int-bad", "claim-int-bad", "msg_int_f2");
    bad_int.authorization.as_mut().unwrap().content_sha256 = "0".repeat(64);
    let bad_int_out = client.dispatch(&bad_int, None);
    assert_eq!(bad_int_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        bad_int_out.reason_code,
        OutcomeReasonCode::DigestMismatchPreIo
    );
    assert!(!bad_int_out.native_io_performed);

    // Valid Interrupt succeeds and echoes `client_correlation_id` in `native_correlation` (`SEM-C01`).
    let ok_int = make_interrupt_request("req-int-ok", "claim-int-ok", "msg_int_f2");
    let ok_int_out = client.dispatch(&ok_int, None);
    assert_eq!(ok_int_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(
        ok_int_out
            .native_correlation
            .as_ref()
            .and_then(|c| c.client_correlation_id.as_deref()),
        Some("corr-req-int-ok")
    );

    // Arm post-connect generation revocation before HTTP write on second StartTurn.
    arm_revocation.store(true, Ordering::SeqCst);
    let r2 = make_start_turn_request("req-f1-2", "claim-f1-2", "del-f1-2", "corr-f1-2", prompt2);
    let out2 = client.dispatch(&r2, Some(prompt2));
    assert_eq!(out2.outcome, OutcomeStatus::NotSent);
    assert_eq!(out2.reason_code, OutcomeReasonCode::GenerationMismatchPreIo);
    assert!(!out2.native_io_performed);

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
fn generation_revocation_blocks_verify_owned_session_and_sse_subscribe_with_zero_bytes() {
    struct RevokeOnNthConnectVerifier {
        expected_pid: u32,
        revoke_on_call: usize,
        calls: std::sync::atomic::AtomicUsize,
        target_client: std::sync::Mutex<Option<Arc<OpencodeControllerClient>>>,
    }
    impl std::fmt::Debug for RevokeOnNthConnectVerifier {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RevokeOnNthConnectVerifier")
                .field("expected_pid", &self.expected_pid)
                .field("revoke_on_call", &self.revoke_on_call)
                .finish_non_exhaustive()
        }
    }
    impl EstablishedConnectionVerifier for RevokeOnNthConnectVerifier {
        fn verify_established_connection(
            &self,
            _local_addr: std::net::SocketAddr,
            _peer_addr: std::net::SocketAddr,
            expected_listener_pid: u32,
        ) -> Result<(), String> {
            if expected_listener_pid != self.expected_pid {
                return Err("pid mismatch".to_string());
            }
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.revoke_on_call {
                if let Some(c) = self.target_client.lock().unwrap().as_ref() {
                    c.set_current_attachment_generation(2);
                }
            }
            Ok(())
        }
    }

    // Case 1: Completed revocation BEFORE `verify_owned_session()` performs zero TCP connects and zero bytes.
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    listener1.set_nonblocking(true).unwrap();
    let port1 = listener1.local_addr().unwrap().port();
    let mut cfg1 = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg1.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
    let client1 = OpencodeControllerClient::new(sample_attachment(port1), cfg1).unwrap();
    client1.set_current_attachment_generation(2);
    let err1 = client1.verify_owned_session().unwrap_err();
    assert!(matches!(err1, OpencodeAdapterError::HandshakeFailed(_)));
    assert!(
        listener1.accept().is_err(),
        "completed revocation must not open a TCP socket on verify_owned_session()"
    );

    // Case 2: Revocation DURING the 3rd connect of `verify_owned_session()` (`GET /api/event` SSE subscribe)
    // drops the SSE socket with ZERO HTTP/Authorization bytes written.
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let verifier2 = Arc::new(RevokeOnNthConnectVerifier {
        expected_pid: TEST_CHILD_PID,
        revoke_on_call: 3,
        calls: std::sync::atomic::AtomicUsize::new(0),
        target_client: std::sync::Mutex::new(None),
    });

    let server_thread = std::thread::spawn(move || {
        // 1. GET /api/session
        let (mut s1, _) = listener2.accept().unwrap();
        let (_, p1, _) = read_raw_http_request(&mut s1).unwrap();
        assert_eq!(p1, "/api/session");
        write_json_response(
            &mut s1,
            200,
            &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
        );
        drop(s1);

        // 2. GET /api/session/active
        let (mut s2, _) = listener2.accept().unwrap();
        let (_, p2, _) = read_raw_http_request(&mut s2).unwrap();
        assert_eq!(p2, "/api/session/active");
        write_json_response(&mut s2, 200, &serde_json::json!({ "data": {} }));
        drop(s2);

        // 3. GET /api/event — generation is revoked inside verifier2 before write!
        let (mut s3, _) = listener2.accept().unwrap();
        s3.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = s3.read(&mut buf).unwrap_or(0);
        assert_eq!(
            n, 0,
            "expected zero HTTP/Authorization bytes on SSE subscribe after generation revocation"
        );
    });

    let mut cfg2 = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg2.connection_verifier = Arc::clone(&verifier2) as Arc<dyn EstablishedConnectionVerifier>;
    let client2 = Arc::new(OpencodeControllerClient::new(sample_attachment(port2), cfg2).unwrap());
    *verifier2.target_client.lock().unwrap() = Some(Arc::clone(&client2));

    let err2 = client2.verify_owned_session().unwrap_err();
    assert!(matches!(err2, OpencodeAdapterError::HandshakeFailed(_)));
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn ambiguous_html_or_unrecognized_ack_returns_unknown_while_verified_rejection_returns_native_rejected(
) {
    let prompt = "Check ambiguous vs verified rejection.";
    let corr = "corr-ack-class-1";

    // Helper to spin up a verified idle client + SSE stream and run a single scenario.
    let run_prompt_scenario = |status: u16, content_type: &'static str, body: Vec<u8>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_sse);
        let server_thread = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s1).unwrap();
            write_json_response(
                &mut s1,
                200,
                &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
            );
            drop(s1);
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s2).unwrap();
            write_json_response(&mut s2, 200, &serde_json::json!({ "data": {} }));
            drop(s2);
            let (mut sse, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse).unwrap();
            sse.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            write_sse_frame(
                &mut sse,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            let (mut s_prompt, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s_prompt).unwrap();
            let head = format!(
                "HTTP/1.1 {status} Resp\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s_prompt.write_all(head.as_bytes()).unwrap();
            s_prompt.write_all(&body).unwrap();
            drop(s_prompt);

            while !stop_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
        cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();
        let req = make_start_turn_request("req-ack-1", "claim-ack-1", "del-ack-1", corr, prompt);
        let out = client.dispatch(&req, Some(prompt));
        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
        out
    };

    // 1. 200 OK text/html on StartTurn supplies NO rejection evidence -> MUST return Unknown / LostAcknowledgement.
    let out_html = run_prompt_scenario(
        200,
        "text/html; charset=utf-8",
        b"<!doctype html><html>spa shell</html>".to_vec(),
    );
    assert_eq!(out_html.outcome, OutcomeStatus::Unknown);
    assert_eq!(out_html.reason_code, OutcomeReasonCode::LostAcknowledgement);

    // 2. Verified 400 application/json structured error on StartTurn -> NativeRejected / NativeProtocolError.
    let out_400 = run_prompt_scenario(
        400,
        "application/json",
        serde_json::to_vec(&serde_json::json!({
            "_tag": "InvalidRequestError",
            "message": "Expected a valid JSON body",
            "kind": "Payload"
        }))
        .unwrap(),
    );
    assert_eq!(out_400.outcome, OutcomeStatus::NativeRejected);
    assert_eq!(out_400.reason_code, OutcomeReasonCode::NativeProtocolError);

    // 3. Interrupt path: 200 OK text/html -> Unknown / LostAcknowledgement;
    //    200 OK application/json {"interrupted": false} -> NativeRejected / NativeProtocolError.
    let run_interrupt_scenario = |status: u16, content_type: &'static str, body: Vec<u8>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_sse);
        let server_thread = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s1).unwrap();
            write_json_response(
                &mut s1,
                200,
                &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
            );
            drop(s1);
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut s2).unwrap();
            write_json_response(&mut s2, 200, &serde_json::json!({ "data": {} }));
            drop(s2);
            let (mut sse, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse).unwrap();
            sse.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            write_sse_frame(
                &mut sse,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            let (mut sp, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sp).unwrap();
            write_json_response(
                &mut sp,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_int_ack",
                        "sessionID": TEST_SESSION_ID,
                        "payload": { "text": prompt, "metadata": { "client_correlation": corr } }
                    }
                }),
            );
            drop(sp);
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_1",
                    "type": "session.inbox.enqueued",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "inboxID": "msg_int_ack",
                        "item": { "id": "msg_int_ack", "sessionID": TEST_SESSION_ID, "payload": { "text": prompt, "metadata": { "client_correlation": corr } } }
                    }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_2",
                    "type": "session.inbox.delivered",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "inboxID": "msg_int_ack",
                        "item": { "id": "msg_int_ack", "sessionID": TEST_SESSION_ID, "payload": { "text": prompt, "metadata": { "client_correlation": corr } } }
                    }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_3",
                    "type": "session.step.started",
                    "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_int_ack" }
                }),
            );

            let (mut sint, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sint).unwrap();
            let head = format!(
                "HTTP/1.1 {status} Resp\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sint.write_all(head.as_bytes()).unwrap();
            sint.write_all(&body).unwrap();
            drop(sint);

            while !stop_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
        cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();
        let req = make_start_turn_request("req-ack-p", "claim-ack-p", "del-ack-p", corr, prompt);
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let int_req = make_interrupt_request("req-ack-i", "claim-ack-i", "msg_int_ack");
        let out = client.dispatch(&int_req, None);
        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
        out
    };

    let int_html = run_interrupt_scenario(200, "text/html", b"<html>shell</html>".to_vec());
    assert_eq!(int_html.outcome, OutcomeStatus::Unknown);
    assert_eq!(int_html.reason_code, OutcomeReasonCode::LostAcknowledgement);

    let int_false = run_interrupt_scenario(
        200,
        "application/json",
        serde_json::to_vec(&serde_json::json!({ "interrupted": false })).unwrap(),
    );
    assert_eq!(int_false.outcome, OutcomeStatus::NativeRejected);
    assert_eq!(
        int_false.reason_code,
        OutcomeReasonCode::NativeProtocolError
    );

    // 4. Unrecognized 400 JSON bodies (`{"error":false}`, `{"errors":[]}`, `{"_tag":"UnrelatedObject","message":"hello"}`)
    // MUST return Unknown / LostAcknowledgement rather than NativeRejected.
    for unrec in [
        serde_json::json!({ "error": false }),
        serde_json::json!({ "errors": [] }),
        serde_json::json!({ "_tag": "UnrelatedObject", "message": "hello" }),
    ] {
        let out_u =
            run_prompt_scenario(400, "application/json", serde_json::to_vec(&unrec).unwrap());
        assert_eq!(
            out_u.outcome,
            OutcomeStatus::Unknown,
            "unrecognized 400 body {unrec} must return Unknown"
        );
        assert_eq!(out_u.reason_code, OutcomeReasonCode::LostAcknowledgement);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn reconcile_retains_verified_and_message_assistant_ids_in_completed_history() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_sse);
    let p1 = "First turn closed via reconcile.";
    let p2 = "Second turn reusing historical assistant ID.";

    let server_thread = std::thread::spawn(move || {
        // 1. Setup
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s1).unwrap();
        write_json_response(
            &mut s1,
            200,
            &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
        );
        drop(s1);
        let (mut s2, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s2).unwrap();
        write_json_response(&mut s2, 200, &serde_json::json!({ "data": {} }));
        drop(s2);
        let (mut sse, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse).unwrap();
        sse.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        write_sse_frame(
            &mut sse,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        // 2. Turn 1 starts and emits `asst_rec_1`, then NO terminal SSE event arrives.
        let (mut sp1, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sp1).unwrap();
        write_json_response(
            &mut sp1,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_u1",
                    "sessionID": TEST_SESSION_ID,
                    "payload": { "text": p1, "metadata": { "client_correlation": "corr-r1" } }
                }
            }),
        );
        drop(sp1);
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_u1",
                    "item": { "id": "msg_u1", "sessionID": TEST_SESSION_ID, "payload": { "text": p1, "metadata": { "client_correlation": "corr-r1" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_u1",
                    "item": { "id": "msg_u1", "sessionID": TEST_SESSION_ID, "payload": { "text": p1, "metadata": { "client_correlation": "corr-r1" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_rec_1" }
            }),
        );

        // 3. Reconcile closes Turn 1 cleanly (`GET /api/session/active` + `GET /api/session/{id}/message`).
        let (mut rec_active, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut rec_active).unwrap();
        write_json_response(&mut rec_active, 200, &serde_json::json!({ "data": {} }));
        drop(rec_active);
        let (mut rec_messages, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut rec_messages).unwrap();
        write_json_response(
            &mut rec_messages,
            200,
            &serde_json::json!({
                "data": [
                    {
                        "id": "msg_u1",
                        "type": "user",
                        "text": p1,
                        "metadata": { "client_correlation": "corr-r1" }
                    },
                    {
                        "id": "asst_rec_1",
                        "type": "assistant",
                        "parentID": "msg_u1"
                    },
                    {
                        "id": "idle_1",
                        "type": "idle"
                    }
                ]
            }),
        );
        drop(rec_messages);

        // 4. Turn 2 attempts to reuse historical `asst_rec_1` on `session.step.started` -> must latch Unknown!
        let (mut sp2, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sp2).unwrap();
        write_json_response(
            &mut sp2,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_u2",
                    "sessionID": TEST_SESSION_ID,
                    "payload": { "text": p2, "metadata": { "client_correlation": "corr-r2" } }
                }
            }),
        );
        drop(sp2);
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_4",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_u2",
                    "item": { "id": "msg_u2", "sessionID": TEST_SESSION_ID, "payload": { "text": p2, "metadata": { "client_correlation": "corr-r2" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_5",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_u2",
                    "item": { "id": "msg_u2", "sessionID": TEST_SESSION_ID, "payload": { "text": p2, "metadata": { "client_correlation": "corr-r2" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_6",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_rec_1" }
            }),
        );

        while !stop_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    cfg.rpc_timeout = Duration::from_millis(250);
    cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let r1 = make_start_turn_request("req-r1", "claim-r1", "del-r1", "corr-r1", p1);
    assert_eq!(
        client.dispatch(&r1, Some(p1)).outcome,
        OutcomeStatus::Accepted
    );

    let rec = make_reconcile_request("req-rec-1");
    assert_eq!(client.dispatch(&rec, None).outcome, OutcomeStatus::Accepted);

    let r2 = make_start_turn_request("req-r2", "claim-r2", "del-r2", "corr-r2", p2);
    let out2 = client.dispatch(&r2, Some(p2));
    assert_eq!(
        out2.outcome,
        OutcomeStatus::Unknown,
        "historical assistantMessageID retained by reconcile must reject reuse in Turn 2"
    );

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn foreign_sse_event_before_omitting_reconcile_still_retains_verified_assistant_ids() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_sse);
    let p1 = "Turn 1 interrupted by foreign SSE event.";
    let p2 = "Turn 2 reusing assistant ID omitted from reconcile messages.";

    let server_thread = std::thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s1).unwrap();
        write_json_response(
            &mut s1,
            200,
            &serde_json::json!({ "data": [{ "id": TEST_SESSION_ID }] }),
        );
        drop(s1);
        let (mut s2, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut s2).unwrap();
        write_json_response(&mut s2, 200, &serde_json::json!({ "data": {} }));
        drop(s2);
        let (mut sse, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse).unwrap();
        sse.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        write_sse_frame(
            &mut sse,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        // Turn 1 starts and verifies `asst_foreign_1`, then a foreign-session SSE event arrives!
        let (mut turn1_conn, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut turn1_conn).unwrap();
        write_json_response(
            &mut turn1_conn,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_uf1",
                    "sessionID": TEST_SESSION_ID,
                    "payload": { "text": p1, "metadata": { "client_correlation": "corr-uf1" } }
                }
            }),
        );
        drop(turn1_conn);
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_uf1",
                    "item": { "id": "msg_uf1", "sessionID": TEST_SESSION_ID, "payload": { "text": p1, "metadata": { "client_correlation": "corr-uf1" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_uf1",
                    "item": { "id": "msg_uf1", "sessionID": TEST_SESSION_ID, "payload": { "text": p1, "metadata": { "client_correlation": "corr-uf1" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_foreign_1" }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_4",
                "type": "session.step.started",
                "data": { "sessionID": "ses_FOREIGN_OTHER", "assistantMessageID": "asst_other" }
            }),
        );

        // Reconcile returns idle with `messages` OMITTING `asst_foreign_1`.
        let (mut rec_active, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut rec_active).unwrap();
        write_json_response(&mut rec_active, 200, &serde_json::json!({ "data": {} }));
        drop(rec_active);
        let (mut rec_messages, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut rec_messages).unwrap();
        write_json_response(
            &mut rec_messages,
            200,
            &serde_json::json!({
                "data": [
                    {
                        "id": "msg_uf1",
                        "type": "user",
                        "text": p1,
                        "metadata": { "client_correlation": "corr-uf1" }
                    },
                    {
                        "id": "idle_uf1",
                        "type": "idle"
                    }
                ]
            }),
        );
        drop(rec_messages);

        // Turn 2 attempts to reuse `asst_foreign_1` -> must return Unknown!
        let (mut turn2_conn, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut turn2_conn).unwrap();
        write_json_response(
            &mut turn2_conn,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_uf2",
                    "sessionID": TEST_SESSION_ID,
                    "payload": { "text": p2, "metadata": { "client_correlation": "corr-uf2" } }
                }
            }),
        );
        drop(turn2_conn);
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_5",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_uf2",
                    "item": { "id": "msg_uf2", "sessionID": TEST_SESSION_ID, "payload": { "text": p2, "metadata": { "client_correlation": "corr-uf2" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_6",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_uf2",
                    "item": { "id": "msg_uf2", "sessionID": TEST_SESSION_ID, "payload": { "text": p2, "metadata": { "client_correlation": "corr-uf2" } } }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_7",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_foreign_1" }
            }),
        );

        while !stop_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    cfg.rpc_timeout = Duration::from_millis(250);
    cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let r1 = make_start_turn_request("req-uf1", "claim-uf1", "del-uf1", "corr-uf1", p1);
    let _ = client.dispatch(&r1, Some(p1));
    // Pump until the foreign SSE event has latched `Unknown`.
    for _ in 0..40 {
        let obs = client.drain_observations();
        if obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let rec = make_reconcile_request("req-rec-uf1");
    assert_eq!(client.dispatch(&rec, None).outcome, OutcomeStatus::Accepted);

    let r2 = make_start_turn_request("req-uf2", "claim-uf2", "del-uf2", "corr-uf2", p2);
    let out2 = client.dispatch(&r2, Some(p2));
    assert_eq!(
        out2.outcome,
        OutcomeStatus::Unknown,
        "verified assistantMessageID must survive Unknown latch + omitting reconcile"
    );

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn enqueued_client_correlation_mismatch_fails_closed_even_when_inbox_id_and_digest_match() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_sse = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_sse);
    let prompt = "Strict enqueued correlation equality check";

    let server_thread = std::thread::spawn(move || {
        accept_session_and_active_idle(&listener);
        let (mut sse, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut sse).unwrap();
        sse.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        write_sse_frame(
            &mut sse,
            &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
        );

        let (mut turn_conn, _) = listener.accept().unwrap();
        let _ = read_raw_http_request(&mut turn_conn).unwrap();
        write_json_response(
            &mut turn_conn,
            200,
            &serde_json::json!({
                "data": {
                    "id": "msg_corr_mut_1",
                    "sessionID": TEST_SESSION_ID,
                    "payload": {
                        "text": prompt,
                        "metadata": { "client_correlation": "corr-expected-1" }
                    }
                }
            }),
        );
        drop(turn_conn);

        // `inboxID` and `item.payload.text` match, AND `delivered` has matching correlation,
        // ONLY `session.inbox.enqueued` has a mismatched `client_correlation`!
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_1",
                "type": "session.inbox.enqueued",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_corr_mut_1",
                    "item": {
                        "id": "msg_corr_mut_1",
                        "sessionID": TEST_SESSION_ID,
                        "payload": {
                            "text": prompt,
                            "metadata": { "client_correlation": "corr-WRONG-999" }
                        }
                    }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_2",
                "type": "session.inbox.delivered",
                "data": {
                    "sessionID": TEST_SESSION_ID,
                    "inboxID": "msg_corr_mut_1",
                    "item": {
                        "id": "msg_corr_mut_1",
                        "sessionID": TEST_SESSION_ID,
                        "payload": {
                            "text": prompt,
                            "metadata": { "client_correlation": "corr-expected-1" }
                        }
                    }
                }
            }),
        );
        write_sse_frame(
            &mut sse,
            &serde_json::json!({
                "id": "evt_3",
                "type": "session.step.started",
                "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_mut_1" }
            }),
        );

        while !stop_clone.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    cfg.rpc_timeout = Duration::from_millis(200);
    cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
    let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
    client.verify_owned_session().unwrap();

    let req = make_start_turn_request(
        "req-corr-mut-1",
        "claim-corr-mut-1",
        "del-corr-mut-1",
        "corr-expected-1",
        prompt,
    );
    let out = client.dispatch(&req, Some(prompt));
    assert_eq!(
        out.outcome,
        OutcomeStatus::Unknown,
        "mismatched client_correlation on session.inbox.enqueued must fail closed"
    );
    let obs = client.drain_observations();
    assert!(
        !obs.iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnStarted),
        "TurnStarted must never be emitted when session.inbox.enqueued correlation mismatches"
    );
    assert!(obs
        .iter()
        .any(|o| o.event_kind == ObservationEventKind::CoverageGap));

    stop_sse.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn unsafe_permission_id_tokens_and_unsolicited_permission_replies_latch_second_writer() {
    use crowprims_controllers::contract::{CallbackAuthorizationGrant, GrantDecision};

    // Subcase A: `permission.asked` with path-traversal `id` (`"../admin"`) is rejected
    // before entering `pending_callbacks` and latches `Unknown`.
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_sse);
        let prompt = "Reject unsafe permission IDs";

        let server_thread = std::thread::spawn(move || {
            accept_session_and_active_idle(&listener);
            let (mut sse, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse).unwrap();
            sse.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            write_sse_frame(
                &mut sse,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            let (mut turn_conn, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut turn_conn).unwrap();
            write_json_response(
                &mut turn_conn,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_path_1",
                        "sessionID": TEST_SESSION_ID,
                        "payload": { "text": prompt, "metadata": { "client_correlation": "corr-path-1" } }
                    }
                }),
            );
            drop(turn_conn);

            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_1",
                    "type": "session.inbox.enqueued",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "inboxID": "msg_path_1",
                        "item": { "id": "msg_path_1", "sessionID": TEST_SESSION_ID, "payload": { "text": prompt, "metadata": { "client_correlation": "corr-path-1" } } }
                    }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_2",
                    "type": "session.inbox.delivered",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "inboxID": "msg_path_1",
                        "item": { "id": "msg_path_1", "sessionID": TEST_SESSION_ID, "payload": { "text": prompt, "metadata": { "client_correlation": "corr-path-1" } } }
                    }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_3",
                    "type": "session.step.started",
                    "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_path_1" }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_4",
                    "type": "permission.asked",
                    "data": {
                        "id": "../admin",
                        "sessionID": TEST_SESSION_ID,
                        "action": "bash",
                        "source": { "messageID": "asst_path_1" }
                    }
                }),
            );
            while !stop_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
        cfg.rpc_timeout = Duration::from_millis(200);
        cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let req = make_start_turn_request(
            "req-path-1",
            "claim-path-1",
            "del-path-1",
            "corr-path-1",
            prompt,
        );
        let _ = client.dispatch(&req, Some(prompt));
        let mut saw_gap = false;
        for _ in 0..40 {
            let _ = client.pending_callbacks();
            let obs = client.drain_observations();
            if obs
                .iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap)
            {
                saw_gap = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_gap, "unsafe permission id must latch CoverageGap");
        assert!(
            client.pending_callbacks().is_empty(),
            "unsafe permission id must never enter pending_callbacks"
        );
        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }

    // Subcase B: Unsolicited `permission.replied` (`once` or `always`) that the controller never
    // sent latches second-writer compromise and blocks `reconcile-target-state` from clearing Unknown.
    for unsolicited_reply in ["once", "always"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_sse);
        let prompt = "Detect unsolicited second-writer permission approval";

        let server_thread = std::thread::spawn(move || {
            accept_session_and_active_idle(&listener);
            let (mut sse, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse).unwrap();
            sse.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            write_sse_frame(
                &mut sse,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            let (mut turn_conn, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut turn_conn).unwrap();
            write_json_response(
                &mut turn_conn,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_sw_1",
                        "sessionID": TEST_SESSION_ID,
                        "payload": { "text": prompt, "metadata": { "client_correlation": "corr-sw-1" } }
                    }
                }),
            );
            drop(turn_conn);

            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_1",
                    "type": "session.inbox.enqueued",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "inboxID": "msg_sw_1",
                        "item": { "id": "msg_sw_1", "sessionID": TEST_SESSION_ID, "payload": { "text": prompt, "metadata": { "client_correlation": "corr-sw-1" } } }
                    }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_2",
                    "type": "session.inbox.delivered",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "inboxID": "msg_sw_1",
                        "item": { "id": "msg_sw_1", "sessionID": TEST_SESSION_ID, "payload": { "text": prompt, "metadata": { "client_correlation": "corr-sw-1" } } }
                    }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_3",
                    "type": "session.step.started",
                    "data": { "sessionID": TEST_SESSION_ID, "assistantMessageID": "asst_sw_1" }
                }),
            );
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_4",
                    "type": "permission.asked",
                    "data": {
                        "id": "per_sw_1",
                        "sessionID": TEST_SESSION_ID,
                        "action": "bash",
                        "source": { "messageID": "asst_sw_1" }
                    }
                }),
            );
            // Second writer approves `per_sw_1` without controller sending a reply!
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_5",
                    "type": "permission.replied",
                    "data": {
                        "sessionID": TEST_SESSION_ID,
                        "requestID": "per_sw_1",
                        "reply": unsolicited_reply
                    }
                }),
            );

            // Serve reconcile HTTP endpoints (even though session appears idle, second_writer_latched must block!).
            let (mut rec_active, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut rec_active).unwrap();
            write_json_response(&mut rec_active, 200, &serde_json::json!({ "data": {} }));
            drop(rec_active);
            let (mut rec_msg, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut rec_msg).unwrap();
            write_json_response(
                &mut rec_msg,
                200,
                &serde_json::json!({
                    "data": [
                        { "id": "msg_sw_1", "type": "user", "text": prompt, "metadata": { "client_correlation": "corr-sw-1" } },
                        { "id": "idle_sw_1", "type": "idle" }
                    ]
                }),
            );
            drop(rec_msg);

            while !stop_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
        cfg.callback_handler_registered = true;
        cfg.rpc_timeout = Duration::from_millis(200);
        cfg.callback_ttl = Duration::MAX;
        cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let req =
            make_start_turn_request("req-sw-1", "claim-sw-1", "del-sw-1", "corr-sw-1", prompt);
        let _ = client.dispatch(&req, Some(prompt));
        let mut saw_gap = false;
        let mut cbs = Vec::new();
        for _ in 0..40 {
            cbs = client.pending_callbacks();
            let obs = client.drain_observations();
            if obs
                .iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap)
            {
                saw_gap = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            saw_gap,
            "unsolicited permission.replied ({unsolicited_reply}) must latch Unknown"
        );
        if let Some(cb) = cbs.first() {
            let ans = client
                .resolve_callback(
                    &cb.callback_id,
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-sw-1".to_string(),
                        policy_handle: "pol-opencode-1".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
                .expect("retired turn rejects late callback with zero native I/O");
            assert_eq!(ans.resolution, CallbackResolution::LateAnswerRejected);
            assert!(!ans.native_io_performed);
        }
        let reconcile_req = make_reconcile_request("req-rec-sw-1");
        assert_eq!(
            client.dispatch(&reconcile_req, None).outcome,
            OutcomeStatus::Unknown,
            "reconcile must never clear a second-writer approval latch"
        );

        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn reconcile_paginates_50_item_pages_without_trusting_stale_page_one_idle_and_enforces_total_http_deadline(
) {
    // Subcase A & B: 50-item page 1 ending in a stale `idle` item followed by page 2 via `?cursor=...`.
    // - First reconcile: page 2 ends in `assistant` -> returns `OutcomeStatus::Unknown` (does NOT trust page 1's stale `idle`!).
    // - Second reconcile: page 2 ends in `idle` (`len == 2 < 50`, with non-null `cursor.next` that must NOT be fetched) -> returns `Accepted` (`Idle`)!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_sse = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_sse);
        let prompt = "Multi-page reconcile verification";

        let server_thread = std::thread::spawn(move || {
            accept_session_and_active_idle(&listener);
            let (mut sse, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut sse).unwrap();
            sse.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            write_sse_frame(
                &mut sse,
                &serde_json::json!({ "id": "evt_0", "type": "server.connected", "data": {} }),
            );

            // Start a turn so `corr-page-1` is in `dispatched_prompt_digests`, then latch Unknown via foreign SSE.
            let (mut turn_conn, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut turn_conn).unwrap();
            write_json_response(
                &mut turn_conn,
                200,
                &serde_json::json!({
                    "data": {
                        "id": "msg_page_u1",
                        "sessionID": TEST_SESSION_ID,
                        "payload": { "text": prompt, "metadata": { "client_correlation": "corr-page-1" } }
                    }
                }),
            );
            drop(turn_conn);
            write_sse_frame(
                &mut sse,
                &serde_json::json!({
                    "id": "evt_foreign",
                    "type": "session.step.started",
                    "data": { "sessionID": "ses_FOREIGN", "assistantMessageID": "asst_f" }
                }),
            );

            let mut page1_items = Vec::with_capacity(50);
            page1_items.push(serde_json::json!({
                "id": "msg_page_u1",
                "type": "user",
                "text": prompt,
                "metadata": { "client_correlation": "corr-page-1" }
            }));
            for idx in 1..49 {
                page1_items.push(serde_json::json!({
                    "id": format!("asst_page1_{idx}"),
                    "type": "assistant"
                }));
            }
            // Item 50 on page 1 is a stale `idle`!
            page1_items.push(serde_json::json!({
                "id": "idle_stale_p1",
                "type": "idle"
            }));
            assert_eq!(page1_items.len(), 50);

            // Reconcile 1: active={}, page 1 (50 items, cursor="cur:page2+tok=="), page 2 ends in `assistant`!
            let (mut r1_act, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut r1_act).unwrap();
            write_json_response(&mut r1_act, 200, &serde_json::json!({ "data": {} }));
            drop(r1_act);

            let (mut r1_p1, _) = listener.accept().unwrap();
            let (_, path_p1, _) = read_raw_http_request(&mut r1_p1).unwrap();
            assert_eq!(
                path_p1,
                format!("/api/session/{TEST_SESSION_ID}/message?order=asc")
            );
            write_json_response(
                &mut r1_p1,
                200,
                &serde_json::json!({
                    "data": page1_items,
                    "cursor": { "previous": null, "next": "cur:page2+tok==" }
                }),
            );
            drop(r1_p1);

            let (mut r1_p2, _) = listener.accept().unwrap();
            let (_, path_p2, _) = read_raw_http_request(&mut r1_p2).unwrap();
            assert_eq!(
                path_p2,
                format!("/api/session/{TEST_SESSION_ID}/message?cursor=cur%3Apage2%2Btok%3D%3D"),
                "cursor query must omit order=asc and percent-encode reserved characters"
            );
            write_json_response(
                &mut r1_p2,
                200,
                &serde_json::json!({
                    "data": [
                        { "id": "asst_p2_still_running", "type": "assistant" }
                    ],
                    "cursor": { "previous": "cur:prev", "next": "cur:should_not_fetch" }
                }),
            );
            drop(r1_p2);

            // Reconcile 2: active={}, page 1 (50 items), page 2 ends in `idle`!
            let (mut r2_act, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut r2_act).unwrap();
            write_json_response(&mut r2_act, 200, &serde_json::json!({ "data": {} }));
            drop(r2_act);

            let (mut r2_p1, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut r2_p1).unwrap();
            write_json_response(
                &mut r2_p1,
                200,
                &serde_json::json!({
                    "data": page1_items,
                    "cursor": { "previous": null, "next": "cur:page2+tok==" }
                }),
            );
            drop(r2_p1);

            let (mut r2_p2, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut r2_p2).unwrap();
            write_json_response(
                &mut r2_p2,
                200,
                &serde_json::json!({
                    "data": [
                        { "id": "asst_p2_done", "type": "assistant" },
                        { "id": "idle_p2_final", "type": "idle" }
                    ],
                    "cursor": { "previous": "cur:prev", "next": "cur:partial_page_next_ignored" }
                }),
            );
            drop(r2_p2);

            while !stop_clone.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
        cfg.rpc_timeout = Duration::from_millis(500);
        cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();
        client.verify_owned_session().unwrap();

        let start = make_start_turn_request(
            "req-page-1",
            "claim-page-1",
            "del-page-1",
            "corr-page-1",
            prompt,
        );
        let _ = client.dispatch(&start, Some(prompt));

        let rec1 = make_reconcile_request("req-rec-page-1");
        assert_eq!(
            client.dispatch(&rec1, None).outcome,
            OutcomeStatus::Unknown,
            "stale idle at end of page 1 must not mask active assistant item on page 2"
        );

        let rec2 = make_reconcile_request("req-rec-page-2");
        let out2 = client.dispatch(&rec2, None);
        assert_eq!(out2.outcome, OutcomeStatus::Accepted);
        assert_eq!(
            out2.reconciliation_snapshot.unwrap().thread_status,
            ReconciledTargetState::Idle
        );

        stop_sse.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
    }

    // Subcase C: Slow-drip HTTP server sending 1 byte every 35ms is cut off by the total
    // `rpc_timeout` (`120ms`) operation deadline instead of resetting per-read socket timeouts.
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let drip_thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = read_raw_http_request(&mut conn).unwrap();
            let slow_bytes = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
            for &b in slow_bytes {
                if conn.write_all(&[b]).is_err() {
                    break;
                }
                let _ = conn.flush();
                std::thread::sleep(Duration::from_millis(35));
            }
        });

        let mut cfg = OpencodeClientConfig::new(TEST_PASSWORD, TEST_CHILD_PID);
        cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
        cfg.rpc_timeout = Duration::from_millis(120);
        cfg.connection_verifier = Arc::new(MockConnectionVerifier::new(TEST_CHILD_PID));
        let client = OpencodeControllerClient::new(sample_attachment(port), cfg).unwrap();

        let started = std::time::Instant::now();
        let err = client
            .verify_owned_session()
            .expect_err("slow-drip response must trip total HTTP deadline");
        assert!(matches!(err, OpencodeAdapterError::TransportSetup(_)));
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "total HTTP deadline must bound slow-drip trickle reads"
        );
        drip_thread.join().unwrap();
    }
}
