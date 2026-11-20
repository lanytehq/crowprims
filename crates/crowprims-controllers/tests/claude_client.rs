#![cfg(feature = "claude-stream-json")]
//! Integration and capture-replay tests for the Claude Code `stream-json` stdio
//! controller adapter (`crowprims_controllers::claude`).

use std::io::{self, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde_json::Value;

use crowprims_controllers::claude::{
    build_capability_report, validate_claude_attachment, ClaudeAdapterError, ClaudeClientConfig,
    ClaudeControllerClient, CLAUDE_STREAM_JSON_BINARY_SHA256,
    CLAUDE_STREAM_JSON_PINNED_REFUSAL_METHOD, MAX_FRAME_BYTES,
};
use crowprims_controllers::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    AuthorizationFence, CallbackAuthorizationGrant, CallbackKind, CallbackResolution,
    ControllerOperation, CoverageGapReason, EndpointCoordinate, EndpointKind, EventAttribution,
    ExportedRefusalAckStatus, GrantDecision, HarnessKind, LateReason, NarrowInput, NativeAckStatus,
    ObservationEventKind, ObservedTargetState, ObservedTurnStatus, OperationOrigin,
    OperationPrecondition, OperationRequest, OutcomeReasonCode, OutcomeStatus, TargetIdentity,
    TargetKind,
};
use crowprims_controllers::ws_uds::sha256_hex;

struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for ChannelReader {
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
        let available = &self.buf[self.pos..];
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.pos += n;
        Ok(n)
    }
}

#[derive(Clone)]
struct ChannelWriter {
    tx: mpsc::Sender<String>,
    line_buf: Arc<Mutex<Vec<u8>>>,
}

impl ChannelWriter {
    fn new() -> (Self, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel();
        (
            Self {
                tx,
                line_buf: Arc::new(Mutex::new(Vec::new())),
            },
            rx,
        )
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut lb = self.line_buf.lock().unwrap();
        for &b in buf {
            if b == b'\n' {
                let s = String::from_utf8_lossy(&lb).to_string();
                lb.clear();
                let _ = self.tx.send(s);
            } else {
                lb.push(b);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn send_s2c_frame(tx: &mpsc::Sender<Vec<u8>>, msg: &Value) {
    let mut line = serde_json::to_vec(msg).unwrap();
    line.push(b'\n');
    tx.send(line).unwrap();
}

fn load_capture_frames(case_dir: &str) -> Vec<Value> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("../../docs/evidence/claude-code-stream-json-stdio/captures");
    path.push(case_dir);
    path.push("wire.ndjson");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON line in wire.ndjson"))
        .collect()
}

fn sample_attachment(session_id: &str) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "att-claude-test-1".to_string(),
        harness: HarnessKind::Claude,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: 1,
        exclusive_writer: true,
        policy_handle: "pol-claude-1".to_string(),
        credentials_handle: "cred-claude-1".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: session_id.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio:claude-child-1".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn make_start_turn_request(
    session_id: &str,
    req_id: &str,
    claim_id: &str,
    delivery_id: &str,
    caller_uuid: &str,
    text: &str,
) -> OperationRequest {
    let sha = sha256_hex(text.as_bytes());
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: "att-claude-test-1".to_string(),
        attachment_generation: 1,
        target_id: session_id.to_string(),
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
            client_correlation_id: caller_uuid.to_string(),
            content_sha256: sha,
            text_bytes: text.len(),
            interrupt_turn_id: None,
        }),
    }
}

#[test]
fn attachment_admission_and_capability_report_enforce_owned_stdio_invariants() {
    let att = sample_attachment("<ID_3>");
    assert!(validate_claude_attachment(&att).is_ok());

    let mut bad = att.clone();
    bad.harness = HarnessKind::Opencode;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.seat_class = AgentSeatClass::Live;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.transport = AgentTransport::Tcp;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.exclusive_writer = false;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.endpoint.kind = EndpointKind::LoopbackHttp;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.endpoint.shared_daemon_opt_in = true;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.endpoint.locator_handle = "unix:///tmp/claude.sock".to_string();
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.endpoint.locator_handle = "stdio:".to_string();
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let mut bad = att.clone();
    bad.target_identity.target_kind = TargetKind::Thread;
    assert!(matches!(
        validate_claude_attachment(&bad),
        Err(ClaudeAdapterError::InvalidAttachment(_))
    ));

    let report = build_capability_report(
        &att,
        AgentAdapterConfidence::Qualified,
        Some(CLAUDE_STREAM_JSON_BINARY_SHA256),
    )
    .unwrap();
    assert_eq!(report.adapter_confidence, AgentAdapterConfidence::Qualified);
    assert!(report.operations.start_turn.supported);
    assert!(report.operations.interrupt.supported);
    assert!(!report.operations.queue_turn.supported);
    assert!(!report.operations.reconcile_target_state.supported);

    let drifted = build_capability_report(
        &att,
        AgentAdapterConfidence::Qualified,
        Some("1111111111111111111111111111111111111111111111111111111111111111"),
    )
    .unwrap();
    assert_eq!(
        drifted.adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn replay_case_01a_and_case_02_two_turn_continuity_on_open_stdio() {
    let frames_01a = load_capture_frames("01a-first-turn-with-replay-user-messages");
    let frames_02 = load_capture_frames("02-second-turn-continuity");
    assert_eq!(frames_01a.len(), 9);
    assert_eq!(frames_02.len(), 17);

    let (s2c_tx, s2c_rx) = mpsc::channel();
    let (c2s_writer, c2s_rx) = ChannelWriter::new();
    let reader = BufReader::new(ChannelReader {
        rx: s2c_rx,
        buf: Vec::new(),
        pos: 0,
    });

    // Replay Case 02 (`<ID_25>` session, Turn 1 `<ID_23>`, Turn 2 `<ID_34>`).
    let session_id = "<ID_25>";
    let peer_thread = std::thread::spawn(move || {
        // Turn 1 c2s user frame (`seq == 1`).
        let line1 = c2s_rx.recv().unwrap();
        let req1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(req1["type"], "user");
        assert_eq!(req1["uuid"], "<ID_23>");

        // Emit seq 2..=9 from capture 02.
        for f in &frames_02[1..9] {
            assert_eq!(f["dir"], "s2c");
            send_s2c_frame(&s2c_tx, &f["message"]);
        }

        // Turn 2 c2s user frame (`seq == 10`).
        let line2 = c2s_rx.recv().unwrap();
        let req2: Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(req2["type"], "user");
        assert_eq!(req2["uuid"], "<ID_34>");

        // Emit seq 11..=17 from capture 02.
        for f in &frames_02[10..17] {
            assert_eq!(f["dir"], "s2c");
            send_s2c_frame(&s2c_tx, &f["message"]);
        }
    });

    let client = ClaudeControllerClient::from_stdio_streams(
        sample_attachment(session_id),
        ClaudeClientConfig::default(),
        reader,
        c2s_writer,
    )
    .unwrap();

    let prompt1 = "Remember the codeword PELICAN-7 and reply with the single word: stored";
    let r1 = make_start_turn_request(
        session_id,
        "req-c02-1",
        "claim-c02-1",
        "del-c02-1",
        "<ID_23>",
        prompt1,
    );
    let out1 = client.dispatch(&r1, Some(prompt1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    assert!(out1.native_io_performed);
    let corr1 = out1.native_correlation.unwrap();
    assert_eq!(corr1.turn_id.as_deref(), Some("<ID_23>"));
    assert_eq!(corr1.client_correlation_id.as_deref(), Some("<ID_23>"));

    let obs1 = client.wait_for_turn_completion().unwrap();
    // Verify `command_lifecycle:queued` did NOT prove a turn, while `command_lifecycle:started` did!
    assert!(obs1.iter().any(|o| {
        o.event_kind == ObservationEventKind::QueueItemAdded
            && o.native_method == "command_lifecycle:queued"
            && !o.proves_new_turn
    }));
    assert!(obs1.iter().any(|o| {
        o.event_kind == ObservationEventKind::TurnStarted
            && o.native_method == "command_lifecycle:started"
            && o.proves_new_turn
            && o.correlation.turn_id.as_deref() == Some("<ID_23>")
    }));
    assert!(obs1.iter().any(|o| {
        o.event_kind == ObservationEventKind::TurnCompleted
            && o.turn_status == ObservedTurnStatus::Completed
            && o.correlation.turn_id.as_deref() == Some("<ID_23>")
    }));

    // Turn 2 on the same open stdio stream.
    let prompt2 = "What codeword did I ask you to remember? Reply with only the codeword.";
    let r2 = make_start_turn_request(
        session_id,
        "req-c02-2",
        "claim-c02-2",
        "del-c02-2",
        "<ID_34>",
        prompt2,
    );
    let out2 = client.dispatch(&r2, Some(prompt2));
    assert_eq!(out2.outcome, OutcomeStatus::Accepted);
    let obs2 = client.wait_for_turn_completion().unwrap();
    assert!(obs2.iter().any(|o| {
        o.event_kind == ObservationEventKind::TurnCompleted
            && o.correlation.turn_id.as_deref() == Some("<ID_34>")
    }));

    let ev = client.export_evidence("claude-case-02-continuity");
    assert_eq!(ev.requests_issued, 2);
    assert!(!ev.content_retained);
    assert!(!ev.credentials_retained);
    assert!(ev.coverage_gaps.is_empty());

    peer_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn replay_case_03_interrupt_and_case_04_permission_refusal() {
    let frames_03 = load_capture_frames("03-turn-interrupt");
    let frames_04 = load_capture_frames("04-permission-callback-refusal");
    assert_eq!(frames_03.len(), 16);
    assert_eq!(frames_04.len(), 17);

    // 1. Replay Case 03 (`03-turn-interrupt`, session `<ID_45>`, turn `<ID_43>`).
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let session_id = "<ID_45>";
        let peer_thread = std::thread::spawn(move || {
            let line1 = c2s_rx.recv().unwrap();
            let req1: Value = serde_json::from_str(&line1).unwrap();
            assert_eq!(req1["uuid"], "<ID_43>");

            // Emit seq 2..=7 (`queued`, `started`, `system/init`, `system/status`, `user[isReplay]`, `stream_event`).
            for f in &frames_03[1..7] {
                send_s2c_frame(&s2c_tx, &f["message"]);
            }

            // Receive `control_request` (`subtype: "interrupt"`, `request_id: "<ID_51>"`).
            let line2 = c2s_rx.recv().unwrap();
            let req2: Value = serde_json::from_str(&line2).unwrap();
            assert_eq!(req2["type"], "control_request");
            assert_eq!(req2["request_id"], "<ID_51>");
            assert_eq!(req2["request"]["subtype"], "interrupt");

            // Emit seq 9..=16 (`stream_event`, `control_response`, synthetic `user`, `stream_event`s, `result:error_during_execution`, `command_lifecycle:cancelled`).
            for f in &frames_03[8..16] {
                send_s2c_frame(&s2c_tx, &f["message"]);
            }
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        let prompt =
            "Count slowly from 1 to 200, one number per line, with a brief explanation for each number.";
        let r_start = make_start_turn_request(
            session_id,
            "req-c03-start",
            "claim-c03-1",
            "del-c03-1",
            "<ID_43>",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r_start, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );

        // Pre-I/O check: wrong `interrupt_turn_id` is refused with 0 I/O!
        let r_bad_int = OperationRequest {
            contract: "crowprims/controllers/operation-request/v0".to_string(),
            request_id: "req-bad-int".to_string(),
            attachment_id: "att-claude-test-1".to_string(),
            attachment_generation: 1,
            target_id: session_id.to_string(),
            operation: ControllerOperation::Interrupt,
            origin: OperationOrigin::HostCommand,
            authorization: Some(AuthorizationFence {
                claim_id: "claim-bad-int".to_string(),
                delivery_id: "del-bad-int".to_string(),
                content_sha256: sha256_hex(b""),
                attachment_generation: 1,
                durable_fence_committed: true,
                operation_grant: ControllerOperation::Interrupt,
            }),
            precondition: OperationPrecondition {
                requires_verified_idle: false,
                observed_target_state: ObservedTargetState::InProgress,
            },
            input: Some(NarrowInput {
                client_correlation_id: "corr-bad-int".to_string(),
                content_sha256: sha256_hex(b""),
                text_bytes: 0,
                interrupt_turn_id: Some("wrong-turn-id".to_string()),
            }),
        };
        let bad_int_out = client.dispatch(&r_bad_int, None);
        assert_eq!(bad_int_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            bad_int_out.reason_code,
            OutcomeReasonCode::TargetMismatchPreIo
        );
        assert!(!bad_int_out.native_io_performed);

        // Valid interrupt matching `<ID_43>` (`request_id: "<ID_51>"`).
        let mut r_int = r_bad_int;
        r_int.request_id = "<ID_51>".to_string();
        r_int.authorization.as_mut().unwrap().claim_id = "claim-c03-int".to_string();
        r_int.authorization.as_mut().unwrap().delivery_id = "del-c03-int".to_string();
        r_int.input.as_mut().unwrap().interrupt_turn_id = Some("<ID_43>".to_string());

        let int_out = client.dispatch(&r_int, None);
        assert_eq!(int_out.outcome, OutcomeStatus::Accepted);
        assert!(int_out.native_io_performed);

        let obs = client.drain_observations();
        assert!(obs.iter().any(|o| {
            o.event_kind == ObservationEventKind::TurnInterrupted
                && o.turn_status == ObservedTurnStatus::Interrupted
                && o.correlation.turn_id.as_deref() == Some("<ID_43>")
        }));

        peer_thread.join().unwrap();
    }

    // 2. Replay Case 04 (`04-permission-callback-refusal`, session `<ID_61>`, turn `<ID_59>`, callback `<ID_68>`).
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let session_id = "<ID_61>";
        let peer_thread = std::thread::spawn(move || {
            let line1 = c2s_rx.recv().unwrap();
            let req1: Value = serde_json::from_str(&line1).unwrap();
            assert_eq!(req1["uuid"], "<ID_59>");

            // Emit seq 2..=7 (`queued`, `started`, `system/init`, `user[isReplay]`, `assistant[tool_use]`, `control_request[can_use_tool]`).
            for f in &frames_04[1..7] {
                send_s2c_frame(&s2c_tx, &f["message"]);
            }

            // Receive `control_response` (`behavior: "deny"`).
            let line2 = c2s_rx.recv().unwrap();
            let resp: Value = serde_json::from_str(&line2).unwrap();
            assert_eq!(resp["type"], "control_response");
            assert_eq!(resp["response"]["request_id"], "<ID_68>");
            assert_eq!(resp["response"]["response"]["behavior"], "deny");

            // Emit seq 9..=17 (`rate_limit_event`, `control_response`, `user[tool_result]`, `thinking_tokens`, `assistant`, `result:success`, `command_lifecycle:completed`).
            for f in &frames_04[8..17] {
                send_s2c_frame(&s2c_tx, &f["message"]);
            }
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        let prompt = "Use the Write tool to create a file named test_perm.txt with content hello.";
        let r_start = make_start_turn_request(
            session_id,
            "req-c04-start",
            "claim-c04-1",
            "del-c04-1",
            "<ID_59>",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r_start, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );

        std::thread::sleep(Duration::from_millis(30));
        let callbacks = client.pending_callbacks();
        assert_eq!(callbacks.len(), 1);
        assert_eq!(callbacks[0].native_request_id, "<ID_68>");
        assert_eq!(callbacks[0].callback_kind, CallbackKind::FilePermission);
        assert_eq!(
            callbacks[0].pinned_refusal_method,
            CLAUDE_STREAM_JSON_PINNED_REFUSAL_METHOD
        );

        let ans = client
            .resolve_callback(&callbacks[0].callback_id, None, None)
            .unwrap();
        assert_eq!(ans.resolution, CallbackResolution::AbsentHandlerRefused);
        assert!(ans.native_io_performed);
        let receipt = ans.refusal_receipt.unwrap();
        assert_eq!(receipt.native_ack_status, NativeAckStatus::ConfirmedDenial);

        let obs = client.wait_for_turn_completion().unwrap();
        assert!(obs.iter().any(|o| {
            o.event_kind == ObservationEventKind::TurnCompleted
                && o.turn_status == ObservedTurnStatus::Completed
                && o.correlation.turn_id.as_deref() == Some("<ID_59>")
        }));

        let ev = client.export_evidence("claude-case-04-refusal");
        assert_eq!(ev.callbacks_recorded.len(), 1);
        assert_eq!(
            ev.callbacks_recorded[0].refusal_ack_status,
            ExportedRefusalAckStatus::ConfirmedDenial
        );

        peer_thread.join().unwrap();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn turn_start_requires_both_command_lifecycle_started_and_replay_digest_and_correlation_fences() {
    // 1. Queued + replay user WITHOUT `command_lifecycle:started` NEVER emits `TurnStarted` and times out fail-closed!
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let session_id = "ses-started-gate-1";
        let prompt = "Hello world";
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-only-queued",
                    "state": "queued",
                    "uuid": "lc-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-only-queued",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            // Keep sender alive past rpc_timeout so it times out instead of EOF.
            std::thread::sleep(Duration::from_millis(90));
        });

        let cfg = ClaudeClientConfig {
            rpc_timeout: Duration::from_millis(60),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            c2s_writer,
        )
        .unwrap();

        let req = make_start_turn_request(
            session_id,
            "req-q-only",
            "claim-q-only",
            "del-q-only",
            "uuid-only-queued",
            prompt,
        );
        let out = client.dispatch(&req, Some(prompt));
        assert_eq!(out.outcome, OutcomeStatus::Unknown);
        assert_eq!(out.reason_code, OutcomeReasonCode::TransportTimeout);
        let obs = client.drain_observations();
        assert!(
            !obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::TurnStarted),
            "TurnStarted must NEVER be emitted without command_lifecycle:started"
        );
        peer_thread.join().unwrap();
    }

    // 2. Tampered `user[isReplay: true]` fails closed!
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let session_id = "ses-digest-1";
        let prompt = "Expected prompt";
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-digest",
                    "state": "started",
                    "uuid": "lc-digest",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-digest",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": "TAMPERED PROMPT" }
                }),
            );
        });

        let cfg = ClaudeClientConfig {
            rpc_timeout: Duration::from_millis(60),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            c2s_writer,
        )
        .unwrap();

        let req = make_start_turn_request(
            session_id,
            "req-digest",
            "claim-digest",
            "del-digest",
            "uuid-digest",
            prompt,
        );
        let out = client.dispatch(&req, Some(prompt));
        assert_eq!(out.outcome, OutcomeStatus::Unknown);
        let obs = client.drain_observations();
        assert!(
            !obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::TurnStarted),
            "TurnStarted must NEVER be emitted when replay content_sha256 mismatches"
        );
        peer_thread.join().unwrap();
    }

    // 3. Mismatched `result.user_message_uuid` latches `Unknown` and blocks subsequent `start-turn` pre-I/O!
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let session_id = "ses-uuid-mismatch-1";
        let prompt = "Valid turn";
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-turn-1",
                    "state": "started",
                    "uuid": "lc-turn-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-turn-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "WRONG-USER-UUID"
                }),
            );
        });

        let cfg = ClaudeClientConfig {
            rpc_timeout: Duration::from_millis(60),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            c2s_writer,
        )
        .unwrap();

        let r1 = make_start_turn_request(
            session_id,
            "req-turn-1",
            "claim-turn-1",
            "del-turn-1",
            "uuid-turn-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let _ = client.wait_for_turn_completion();

        // Subsequent `start-turn` must be refused pre-I/O because `result` had a wrong `user_message_uuid`!
        let r2 = make_start_turn_request(
            session_id,
            "req-turn-2",
            "claim-turn-2",
            "del-turn-2",
            "uuid-turn-2",
            prompt,
        );
        let out2 = client.dispatch(&r2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out2.native_io_performed);
        peer_thread.join().unwrap();
    }

    // 4. Foreign `session_id` and historical `caller_uuid` fail closed!
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let session_id = "ses-foreign-1";
        let prompt = "Turn 1";
        let s2c_tx_turn1 = s2c_tx.clone();
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx_turn1,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-hist-1",
                    "state": "started",
                    "uuid": "lc-hist",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx_turn1,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-hist-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_tx_turn1,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "uuid-hist-1"
                }),
            );
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        let r1 = make_start_turn_request(
            session_id,
            "req-hist-1",
            "claim-hist-1",
            "del-hist-1",
            "uuid-hist-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let _ = client.wait_for_turn_completion().unwrap();
        peer_thread.join().unwrap();

        // Reusing completed `uuid-hist-1` on a new turn is refused pre-I/O!
        let r2 = make_start_turn_request(
            session_id,
            "req-hist-2",
            "claim-hist-2",
            "del-hist-2",
            "uuid-hist-1",
            prompt,
        );
        let out2 = client.dispatch(&r2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert!(!out2.native_io_performed);

        // Mismatched `text_bytes` and empty prompt text are refused pre-I/O!
        let mut r_bad_len = make_start_turn_request(
            session_id,
            "req-bad-len",
            "claim-bad-len",
            "del-bad-len",
            "uuid-bad-len",
            prompt,
        );
        r_bad_len.input.as_mut().unwrap().text_bytes = prompt.len() + 1;
        let out_bad_len = client.dispatch(&r_bad_len, Some(prompt));
        assert_eq!(out_bad_len.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out_bad_len.reason_code,
            OutcomeReasonCode::DigestMismatchPreIo
        );
        assert!(!out_bad_len.native_io_performed);

        // `stream_event` with unverified `api_message_id` (not preceded by `message_start`) latches `Unknown`!
        // Foreign `session_id` frame latches `Unknown` and emits `CoverageGap`!
        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "rate_limit_event",
                "uuid": "rl-foreign",
                "session_id": "FOREIGN-SESSION-ID"
            }),
        );
        std::thread::sleep(Duration::from_millis(20));
        let obs = client.drain_observations();
        assert!(obs.iter().any(|o| {
            o.event_kind == ObservationEventKind::CoverageGap
                && o.attribution == EventAttribution::SessionScopedUnattributed
                && o.coverage_gaps
                    .contains(&CoverageGapReason::UnattributedNotification)
        }));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn absent_and_registered_handler_late_callbacks_perform_zero_io_and_preserve_updated_input() {
    let session_id = "ses-latecb-cb-1";
    let prompt = "Run tool";

    // 1. Absent handler: DeadlineExpired, RequestCancelled, GenerationStale, and TurnAlreadyCompleted
    // all return LateAnswerRejected with native_io_performed == false and zero callback wire writes.
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let cfg = ClaudeClientConfig {
            callback_handler_registered: false,
            callback_ttl: Duration::ZERO,
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            c2s_writer,
        )
        .unwrap();

        let s2c_tx_start = s2c_tx.clone();
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-latecb-1",
                    "state": "started",
                    "uuid": "lc-latecb-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-latecb-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-latecb-1",
            "claim-latecb-1",
            "del-latecb-1",
            "uuid-latecb-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer_thread.join().unwrap();

        // Emit three callbacks: cb1 (expired via TTL=0), cb2 (cancelled), cb3 (stale generation).
        for (req_id, tid) in [
            ("req-exp-1", "toolu_1"),
            ("req-can-2", "toolu_2"),
            ("req-gen-3", "toolu_3"),
        ] {
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": req_id,
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Write",
                        "tool_use_id": tid,
                        "input": { "file_path": "a.txt", "content": "hi" }
                    }
                }),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
        let pending = client.pending_callbacks();
        assert_eq!(pending.len(), 3);

        let cb_exp = pending
            .iter()
            .find(|c| c.native_request_id == "req-exp-1")
            .unwrap()
            .clone();
        let cb_can = pending
            .iter()
            .find(|c| c.native_request_id == "req-can-2")
            .unwrap()
            .clone();
        let cb_gen = pending
            .iter()
            .find(|c| c.native_request_id == "req-gen-3")
            .unwrap()
            .clone();

        // 1a. DeadlineExpired (absent handler): zero wire I/O.
        let ans_exp = client
            .resolve_callback(&cb_exp.callback_id, None, None)
            .unwrap();
        assert_eq!(ans_exp.resolution, CallbackResolution::LateAnswerRejected);
        assert_eq!(ans_exp.late_reason, LateReason::DeadlineExpired);
        assert!(!ans_exp.native_io_performed);
        assert!(ans_exp.refusal_receipt.is_none());
        assert!(c2s_rx.try_recv().is_err(), "expected zero wire writes");

        // 1b. RequestCancelled (absent handler): zero wire I/O.
        assert!(client.cancel_callback(&cb_can.cancellation_token));
        let ans_can = client
            .resolve_callback(&cb_can.callback_id, None, None)
            .unwrap();
        assert_eq!(ans_can.resolution, CallbackResolution::LateAnswerRejected);
        assert_eq!(ans_can.late_reason, LateReason::RequestCancelled);
        assert!(!ans_can.native_io_performed);
        assert!(c2s_rx.try_recv().is_err(), "expected zero wire writes");

        // 1c. GenerationStale (absent handler): zero wire I/O.
        client.set_current_attachment_generation(2);
        let ans_gen = client
            .resolve_callback(&cb_gen.callback_id, None, None)
            .unwrap();
        assert_eq!(ans_gen.resolution, CallbackResolution::LateAnswerRejected);
        assert_eq!(ans_gen.late_reason, LateReason::GenerationStale);
        assert!(!ans_gen.native_io_performed);
        assert!(c2s_rx.try_recv().is_err(), "expected zero wire writes");
    }

    // 2. Registered handler: DeadlineExpired and TurnAlreadyCompleted perform zero wire I/O,
    // and live Approve preserves original_tool_input.
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let cfg = ClaudeClientConfig {
            callback_handler_registered: true,
            callback_ttl: Duration::from_secs(30),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            c2s_writer,
        )
        .unwrap();

        let s2c_tx_start = s2c_tx.clone();
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-latecb-2",
                    "state": "started",
                    "uuid": "lc-latecb-2",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-latecb-2",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-latecb-2",
            "claim-latecb-2",
            "del-latecb-2",
            "uuid-latecb-2",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer_thread.join().unwrap();

        // Emit cb_live (approved live) and cb_late (resolved after turn completes).
        for (req_id, tid) in [("req-live-1", "toolu_live"), ("req-late-2", "toolu_late")] {
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": req_id,
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Write",
                        "tool_use_id": tid,
                        "input": { "file_path": "keep.txt", "content": "preserved" }
                    }
                }),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
        let pending = client.pending_callbacks();
        let cb_live = pending
            .iter()
            .find(|c| c.native_request_id == "req-live-1")
            .unwrap()
            .clone();
        let cb_late = pending
            .iter()
            .find(|c| c.native_request_id == "req-late-2")
            .unwrap()
            .clone();

        // Approve cb_live and verify `updatedInput` preserves the original tool input.
        let ans_live = client
            .resolve_callback(
                &cb_live.callback_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-live-1".to_string(),
                    policy_handle: "pol-claude-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .unwrap();
        assert_eq!(ans_live.resolution, CallbackResolution::HostApproved);
        assert!(ans_live.native_io_performed);
        let written_approve: Value = serde_json::from_str(&c2s_rx.recv().unwrap()).unwrap();
        assert_eq!(written_approve["response"]["response"]["behavior"], "allow");
        assert_eq!(
            written_approve["response"]["response"]["updatedInput"],
            serde_json::json!({ "file_path": "keep.txt", "content": "preserved" })
        );

        // Complete the turn so cb_late becomes TurnAlreadyCompleted.
        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "result",
                "subtype": "success",
                "is_error": false,
                "terminal_reason": "completed",
                "session_id": session_id,
                "user_message_uuid": "uuid-latecb-2"
            }),
        );
        std::thread::sleep(Duration::from_millis(20));

        let ans_late = client
            .resolve_callback(
                &cb_late.callback_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-late-2".to_string(),
                    policy_handle: "pol-claude-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .unwrap();
        assert_eq!(ans_late.resolution, CallbackResolution::LateAnswerRejected);
        assert_eq!(ans_late.late_reason, LateReason::TurnAlreadyCompleted);
        assert!(!ans_late.native_io_performed);
        assert!(
            c2s_rx.try_recv().is_err(),
            "registered-handler late callback after turn completion must write zero bytes"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn foreign_or_mismatched_tool_result_and_unknown_result_subtype_fail_closed() {
    let session_id = "ses-tool-and-result-1";
    let prompt = "Verify tool_result binding and result subtype";

    // 1. `tool_result` with wrong `tool_use_id` or foreign `session_id` must NOT yield `ConfirmedDenial`.
    for foreign_session in [false, true] {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let cfg = ClaudeClientConfig {
            callback_handler_registered: false,
            rpc_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            c2s_writer,
        )
        .unwrap();

        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-toolcb-1",
                    "state": "started",
                    "uuid": "lc-toolcb-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-toolcb-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "req-toolcb-1",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Write",
                        "tool_use_id": "toolu_expected",
                        "input": { "file_path": "x.txt", "content": "1" }
                    }
                }),
            );
            // Receive refusal `control_response`.
            let _ = c2s_rx.recv().unwrap();
            if foreign_session {
                send_s2c_frame(
                    &s2c_tx,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "u-foreign",
                        "session_id": "ses-FOREIGN",
                        "message": {
                            "role": "user",
                            "content": [{
                                "type": "tool_result",
                                "tool_use_id": "toolu_expected",
                                "is_error": true,
                                "content": "Rejected"
                            }]
                        },
                        "tool_result_meta": [{
                            "id": "toolu_expected",
                            "permission_decision": { "decision": "reject" }
                        }]
                    }),
                );
            } else {
                send_s2c_frame(
                    &s2c_tx,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "u-wrong-tid",
                        "session_id": session_id,
                        "message": {
                            "role": "user",
                            "content": [{
                                "type": "tool_result",
                                "tool_use_id": "toolu_OTHER",
                                "is_error": true,
                                "content": "Rejected"
                            }]
                        },
                        "tool_result_meta": [{
                            "id": "toolu_OTHER",
                            "permission_decision": { "decision": "reject" }
                        }]
                    }),
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-toolcb-start",
            "claim-toolcb-1",
            "del-toolcb-1",
            "uuid-toolcb-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        std::thread::sleep(Duration::from_millis(20));
        let cbs = client.pending_callbacks();
        assert_eq!(cbs.len(), 1);
        let ans = client
            .resolve_callback(&cbs[0].callback_id, None, None)
            .unwrap();
        assert_eq!(
            ans.refusal_receipt.unwrap().native_ack_status,
            NativeAckStatus::Unknown,
            "foreign session or wrong tool_use_id must never produce ConfirmedDenial"
        );
        peer_thread.join().unwrap();
    }

    // 2. `result` with unknown/error subtype (`error_max_turns`) must latch `Unknown` and never emit `TurnCompleted`.
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-subcb-1",
                    "state": "started",
                    "uuid": "lc-subcb-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-subcb-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "error_max_turns",
                    "is_error": true,
                    "session_id": session_id,
                    "user_message_uuid": "uuid-subcb-1"
                }),
            );
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-subcb-1",
            "claim-subcb-1",
            "del-subcb-1",
            "uuid-subcb-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let obs = client.wait_for_turn_completion().unwrap();
        assert!(
            !obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::TurnCompleted),
            "unknown/error result subtype must not emit TurnCompleted"
        );
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap));

        // Next start-turn must be blocked pre-I/O with UnreconciledPriorUnknownPreIo!
        let r2 = make_start_turn_request(
            session_id,
            "req-subcb-2",
            "claim-subcb-2",
            "del-subcb-2",
            "uuid-subcb-2",
            prompt,
        );
        let out2 = client.dispatch(&r2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out2.native_io_performed);
        peer_thread.join().unwrap();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn unverified_callback_auto_deny_and_wait_for_turn_completion_auto_refusal_and_frame_limits() {
    let session_id = "ses-auto-deny-and-bounds";
    let prompt = "Verify auto-deny and frame bounds";

    // 1. `can_use_tool` arriving while idle (no active turn) immediately writes refusal on the wire,
    // does not enter `pending_callbacks`, and latches `Unknown`; unknown `control_request` subtype writes error response.
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        // Send unsolicited `can_use_tool` while idle.
        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_request",
                "request_id": "req-idle-cb",
                "request": {
                    "subtype": "can_use_tool",
                    "tool_name": "Bash",
                    "tool_use_id": "toolu_idle",
                    "input": { "command": "ls" }
                }
            }),
        );
        // Send unsupported `control_request` subtype (`hook_callback`).
        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_request",
                "request_id": "req-hook-1",
                "request": {
                    "subtype": "hook_callback"
                }
            }),
        );

        std::thread::sleep(Duration::from_millis(20));
        assert!(
            client.pending_callbacks().is_empty(),
            "unverified callback must never enter pending_callbacks"
        );
        let deny_line: Value = serde_json::from_str(&c2s_rx.recv().unwrap()).unwrap();
        assert_eq!(deny_line["response"]["request_id"], "req-idle-cb");
        assert_eq!(deny_line["response"]["response"]["behavior"], "deny");

        let err_line: Value = serde_json::from_str(&c2s_rx.recv().unwrap()).unwrap();
        assert_eq!(err_line["response"]["request_id"], "req-hook-1");
        assert_eq!(err_line["response"]["subtype"], "error");
    }

    // 2. `wait_for_turn_completion()` with default config (`callback_handler_registered = false`)
    // automatically refuses incoming `can_use_tool` on the wire and completes the turn even after >256 `stream_event` deltas.
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-autoref-1",
                    "state": "started",
                    "uuid": "lc-autoref-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-autoref-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            // Emit `message_start` and 300 streaming delta frames (> MAX_STDIO_WAIT_FRAMES = 256).
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "stream_event",
                    "session_id": session_id,
                    "user_message_uuid": "uuid-autoref-1",
                    "api_message_id": "msg_stream_300",
                    "event": { "type": "message_start" }
                }),
            );
            for _ in 0..300 {
                send_s2c_frame(
                    &s2c_tx,
                    &serde_json::json!({
                        "type": "stream_event",
                        "session_id": session_id,
                        "user_message_uuid": "uuid-autoref-1",
                        "api_message_id": "msg_stream_300",
                        "event": { "type": "content_block_delta" }
                    }),
                );
            }
            // Emit `can_use_tool` during the turn; `wait_for_turn_completion()` must auto-refuse it!
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "req-autoref-cb",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_autoref",
                        "input": { "command": "rm -rf /" }
                    }
                }),
            );
            let auto_deny: Value = serde_json::from_str(&c2s_rx.recv().unwrap()).unwrap();
            assert_eq!(auto_deny["response"]["request_id"], "req-autoref-cb");
            assert_eq!(auto_deny["response"]["response"]["behavior"], "deny");

            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "u-autoref-deny",
                    "session_id": session_id,
                    "message": {
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": "toolu_autoref",
                            "is_error": true,
                            "content": "Denied"
                        }]
                    },
                    "tool_result_meta": [{
                        "id": "toolu_autoref",
                        "permission_decision": { "decision": "reject" }
                    }]
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "uuid-autoref-1"
                }),
            );
            send_s2c_frame(
                &s2c_tx,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-autoref-1",
                    "state": "cancelled",
                    "uuid": "lc-autoref-end",
                    "session_id": session_id
                }),
            );
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-autoref-1",
            "claim-autoref-1",
            "del-autoref-1",
            "uuid-autoref-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let obs = client.wait_for_turn_completion().unwrap();
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnCompleted));
        let ev = client.export_evidence("claude-autoref-auto-refuse");
        assert_eq!(ev.callbacks_recorded.len(), 1);
        assert_eq!(
            ev.callbacks_recorded[0].refusal_ack_status,
            ExportedRefusalAckStatus::ConfirmedDenial
        );
        peer_thread.join().unwrap();
    }

    // 3. Oversized NDJSON line (`> MAX_FRAME_BYTES`) fails closed with UnparsedFrame coverage gap.
    {
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_writer, _c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            c2s_writer,
        )
        .unwrap();

        let mut huge = vec![b'a'; MAX_FRAME_BYTES + 128];
        huge.push(b'\n');
        s2c_tx.send(huge).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        let obs = client.drain_observations();
        assert!(obs.iter().any(|o| {
            o.event_kind == ObservationEventKind::CoverageGap
                && o.coverage_gaps.contains(&CoverageGapReason::UnparsedFrame)
        }));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn callback_reply_io_failure_latches_unknown_marks_resolved_and_blocks_second_reply() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FailFlushWriter {
        tx: mpsc::Sender<String>,
        line_buf: Vec<u8>,
        fail_flush: Arc<AtomicBool>,
        write_calls: Arc<AtomicUsize>,
    }

    impl Write for FailFlushWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            for &b in buf {
                if b == b'\n' {
                    let s = String::from_utf8_lossy(&self.line_buf).to_string();
                    self.line_buf.clear();
                    let _ = self.tx.send(s);
                } else {
                    self.line_buf.push(b);
                }
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush.load(Ordering::SeqCst) {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated flush failure after write",
                ))
            } else {
                Ok(())
            }
        }
    }

    // 1. Registered handler: failed `write_json_line` marks callback resolved, latches `Unknown`,
    // refuses a second `resolve_callback` with zero I/O, and fences subsequent `StartTurn` pre-I/O.
    {
        let session_id = "ses-io-fail-reg";
        let prompt = "Run Write";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_tx, c2s_rx) = mpsc::channel();
        let fail_flush = Arc::new(AtomicBool::new(false));
        let write_calls = Arc::new(AtomicUsize::new(0));
        let writer = FailFlushWriter {
            tx: c2s_tx,
            line_buf: Vec::new(),
            fail_flush: Arc::clone(&fail_flush),
            write_calls: Arc::clone(&write_calls),
        };
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let cfg = ClaudeClientConfig {
            callback_handler_registered: true,
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_tx_start = s2c_tx.clone();
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-io-fail-reg-1",
                    "state": "started",
                    "uuid": "lc-io-fail-reg-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-io-fail-reg-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-io-fail-reg-1",
            "claim-io-fail-reg-1",
            "del-io-fail-reg-1",
            "uuid-io-fail-reg-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer_thread.join().unwrap();

        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_request",
                "request_id": "req-cb-io-fail-reg",
                "request": {
                    "subtype": "can_use_tool",
                    "tool_name": "Write",
                    "tool_use_id": "toolu_io_fail_reg",
                    "input": { "file_path": "x.txt", "content": "1" }
                }
            }),
        );
        std::thread::sleep(Duration::from_millis(20));
        let pending = client.pending_callbacks();
        assert_eq!(pending.len(), 1);
        let cb_id = pending[0].callback_id.clone();

        fail_flush.store(true, Ordering::SeqCst);
        let grant1 = CallbackAuthorizationGrant {
            grant_id: "grant-io-fail-reg-1".to_string(),
            policy_handle: "pol-claude-1".to_string(),
            decision: GrantDecision::Approve,
        };
        let err1 = client
            .resolve_callback(&cb_id, Some(GrantDecision::Approve), Some(grant1))
            .expect_err("flush failure must return CallbackResolutionError");
        assert!(err1.native_io_performed);
        let _ = c2s_rx.recv().unwrap();
        assert!(
            client.pending_callbacks().is_empty(),
            "failed callback write must remove pending callback"
        );

        // Second `resolve_callback` on the same callback_id performs zero I/O even if writer recovers.
        fail_flush.store(false, Ordering::SeqCst);
        write_calls.store(0, Ordering::SeqCst);
        let grant2 = CallbackAuthorizationGrant {
            grant_id: "grant-io-fail-reg-2".to_string(),
            policy_handle: "pol-claude-1".to_string(),
            decision: GrantDecision::Approve,
        };
        let err2 = client
            .resolve_callback(&cb_id, Some(GrantDecision::Approve), Some(grant2))
            .expect_err("second resolve_callback after failed write must be rejected");
        assert!(!err2.native_io_performed);
        assert_eq!(write_calls.load(Ordering::SeqCst), 0);

        // Subsequent `StartTurn` is fenced pre-I/O by latched `Unknown`.
        let r2 = make_start_turn_request(
            session_id,
            "req-io-fail-reg-2",
            "claim-io-fail-reg-2",
            "del-io-fail-reg-2",
            "uuid-io-fail-reg-2",
            prompt,
        );
        let out2 = client.dispatch(&r2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out2.native_io_performed);
        assert_eq!(write_calls.load(Ordering::SeqCst), 0);
    }

    // 2. Absent handler: failed refusal `write_json_line` also marks callback resolved and prevents retry I/O.
    {
        let session_id = "ses-io-fail-abs";
        let prompt = "Run Write";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_tx, c2s_rx) = mpsc::channel();
        let fail_flush = Arc::new(AtomicBool::new(false));
        let write_calls = Arc::new(AtomicUsize::new(0));
        let writer = FailFlushWriter {
            tx: c2s_tx,
            line_buf: Vec::new(),
            fail_flush: Arc::clone(&fail_flush),
            write_calls: Arc::clone(&write_calls),
        };
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let cfg = ClaudeClientConfig {
            callback_handler_registered: false,
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_tx_start = s2c_tx.clone();
        let peer_thread = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-io-fail-abs-1",
                    "state": "started",
                    "uuid": "lc-io-fail-abs-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_tx_start,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-io-fail-abs-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-io-fail-abs-1",
            "claim-io-fail-abs-1",
            "del-io-fail-abs-1",
            "uuid-io-fail-abs-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer_thread.join().unwrap();

        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_request",
                "request_id": "req-cb-io-fail-abs",
                "request": {
                    "subtype": "can_use_tool",
                    "tool_name": "Write",
                    "tool_use_id": "toolu_io_fail_abs",
                    "input": { "file_path": "y.txt", "content": "2" }
                }
            }),
        );
        std::thread::sleep(Duration::from_millis(20));
        let pending = client.pending_callbacks();
        assert_eq!(pending.len(), 1);
        let cb_id = pending[0].callback_id.clone();

        fail_flush.store(true, Ordering::SeqCst);
        let err1 = client
            .resolve_callback(&cb_id, None, None)
            .expect_err("absent-handler flush failure must return error");
        assert!(err1.native_io_performed);
        let _ = c2s_rx.recv().unwrap();
        assert!(client.pending_callbacks().is_empty());

        fail_flush.store(false, Ordering::SeqCst);
        write_calls.store(0, Ordering::SeqCst);
        let err2 = client
            .resolve_callback(&cb_id, None, None)
            .expect_err("second absent-handler resolve_callback must fail pre-I/O");
        assert!(!err2.native_io_performed);
        assert_eq!(write_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn generation_revocation_and_nonblocking_eof_latch_and_dialect_pin_parity() {
    // 1. Non-blocking `drain_observations()` after child stdout EOF latches `Unknown` once
    // and prevents any subsequent `StartTurn` from writing to `stdin`.
    {
        let session_id = "ses-eof-drain";
        let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            writer,
        )
        .unwrap();

        // Check governed dialect pin parity on `capability_report()`.
        let mut pin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        pin_path.pop();
        pin_path.pop();
        pin_path.push(
            "schemas/crowprims/controllers/v0/packet-v1/dialect-pins/claude-stream-json-2.1.318.json",
        );
        let pin_doc: Value = serde_json::from_slice(&std::fs::read(&pin_path).unwrap()).unwrap();
        let cap_json = serde_json::to_value(client.capability_report()).unwrap();
        assert_eq!(cap_json["protocol_pin"], pin_doc["dialect_id"]);
        assert_eq!(cap_json["harness"], pin_doc["harness"]);
        assert_eq!(
            cap_json["runtime_version_pin"],
            pin_doc["runtime_version_pin"]
        );
        assert_eq!(
            cap_json["runtime_executable_sha256"],
            pin_doc["runtime_executable_sha256"]
        );

        // Close child stdout and wait briefly for background reader thread to push `StdioItem::Eof`.
        drop(s2c_tx);
        std::thread::sleep(Duration::from_millis(25));

        let obs1 = client.drain_observations();
        assert_eq!(obs1.len(), 1);
        assert_eq!(obs1[0].event_kind, ObservationEventKind::CoverageGap);
        assert!(obs1[0]
            .coverage_gaps
            .contains(&CoverageGapReason::EofMidTurn));

        // Repeated non-blocking drains must not duplicate the EOF `CoverageGap` observation.
        let obs2 = client.drain_observations();
        assert!(obs2.is_empty());

        let req = make_start_turn_request(
            session_id,
            "req-after-eof-1",
            "claim-after-eof-1",
            "del-after-eof-1",
            "uuid-after-eof-1",
            "hello",
        );
        let out = client.dispatch(&req, Some("hello"));
        assert_eq!(out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out.native_io_performed);
        assert!(
            c2s_rx.try_recv().is_err(),
            "zero stdin frames may be written after stdout EOF"
        );
    }

    // 2. Direct `dispatch(StartTurn)` (without calling `drain_observations()` first) after child
    // stdout EOF also catches buffered EOF pre-I/O and writes zero bytes to `stdin`.
    {
        let session_id = "ses-eof-direct";
        let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            writer,
        )
        .unwrap();

        drop(s2c_tx);
        std::thread::sleep(Duration::from_millis(25));

        let req = make_start_turn_request(
            session_id,
            "req-direct-eof-1",
            "claim-direct-eof-1",
            "del-direct-eof-1",
            "uuid-direct-eof-1",
            "hello",
        );
        let out = client.dispatch(&req, Some("hello"));
        assert_eq!(out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out.native_io_performed);
        assert!(c2s_rx.try_recv().is_err());
    }

    // 3. Owner-generation revocation (`set_current_attachment_generation(2)`) blocks both
    // generation-1 and generation-2 requests on the generation-1 handle pre-I/O with zero stdin writes.
    {
        let session_id = "ses-gen-revoke";
        let (_s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            ClaudeClientConfig::default(),
            reader,
            writer,
        )
        .unwrap();

        client.set_current_attachment_generation(2);

        let r_gen1 = make_start_turn_request(
            session_id,
            "req-gen1",
            "claim-gen1",
            "del-gen1",
            "uuid-gen1",
            "hello",
        );
        let out_gen1 = client.dispatch(&r_gen1, Some("hello"));
        assert_eq!(out_gen1.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out_gen1.reason_code,
            OutcomeReasonCode::GenerationMismatchPreIo
        );
        assert!(!out_gen1.native_io_performed);

        let mut r_gen2 = make_start_turn_request(
            session_id,
            "req-gen2",
            "claim-gen2",
            "del-gen2",
            "uuid-gen2",
            "hello",
        );
        r_gen2.attachment_generation = 2;
        r_gen2.authorization.as_mut().unwrap().attachment_generation = 2;
        let out_gen2 = client.dispatch(&r_gen2, Some("hello"));
        assert_eq!(out_gen2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out_gen2.reason_code,
            OutcomeReasonCode::GenerationMismatchPreIo
        );
        assert!(!out_gen2.native_io_performed);
        assert!(c2s_rx.try_recv().is_err());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn concurrent_drain_observations_during_interrupt_preserves_control_response_ack() {
    let session_id = "ses-int-drain";
    let prompt = "Long turn to interrupt while draining observations.";
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let (writer, c2s_rx) = ChannelWriter::new();
    let reader = BufReader::new(ChannelReader {
        rx: s2c_rx,
        buf: Vec::new(),
        pos: 0,
    });
    let cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let client = Arc::new(
        ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap(),
    );

    let s2c_start = s2c_tx.clone();
    let start_peer = std::thread::spawn(move || {
        let _ = c2s_rx.recv().unwrap();
        send_s2c_frame(
            &s2c_start,
            &serde_json::json!({
                "type": "command_lifecycle",
                "command_uuid": "uuid-int-drain-1",
                "state": "started",
                "uuid": "lc-int-drain-1",
                "session_id": session_id
            }),
        );
        send_s2c_frame(
            &s2c_start,
            &serde_json::json!({
                "type": "user",
                "uuid": "uuid-int-drain-1",
                "session_id": session_id,
                "isReplay": true,
                "message": { "role": "user", "content": prompt }
            }),
        );
        c2s_rx
    });

    let r1 = make_start_turn_request(
        session_id,
        "req-start-drain-1",
        "claim-start-drain-1",
        "del-start-drain-1",
        "uuid-int-drain-1",
        prompt,
    );
    assert_eq!(
        client.dispatch(&r1, Some(prompt)).outcome,
        OutcomeStatus::Accepted
    );
    let c2s_rx = start_peer.join().unwrap();

    // Peer thread waits for `control_request:interrupt`, emits `control_response` first, forces
    // a concurrent `drain_observations()` call to consume `control_response` into `ClientState`
    // before `result:error_during_execution` arrives, and then emits `result:error_during_execution`.
    let client_peer = Arc::clone(&client);
    let int_peer = std::thread::spawn(move || {
        let raw_int = c2s_rx.recv().unwrap();
        let int_json: Value = serde_json::from_str(&raw_int).unwrap();
        assert_eq!(int_json["type"], "control_request");
        assert_eq!(int_json["request_id"], "req-int-drain-1");

        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": "req-int-drain-1",
                    "response": { "still_queued": [] }
                }
            }),
        );
        std::thread::sleep(Duration::from_millis(25));
        let _ = client_peer.drain_observations();

        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "result",
                "subtype": "error_during_execution",
                "is_error": true,
                "terminal_reason": "aborted_streaming",
                "session_id": session_id,
                "user_message_uuid": "uuid-int-drain-1",
                "uuid": "res-int-drain-1"
            }),
        );
    });

    let int_sha = sha256_hex(b"uuid-int-drain-1");
    let int_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-int-drain-1".to_string(),
        attachment_id: "att-claude-test-1".to_string(),
        attachment_generation: 1,
        target_id: session_id.to_string(),
        operation: ControllerOperation::Interrupt,
        origin: OperationOrigin::HostCommand,
        authorization: Some(AuthorizationFence {
            claim_id: "claim-int-drain-1".to_string(),
            delivery_id: "del-int-drain-1".to_string(),
            content_sha256: int_sha.clone(),
            attachment_generation: 1,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::Interrupt,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::InProgress,
        },
        input: Some(NarrowInput {
            client_correlation_id: "corr-int-drain-1".to_string(),
            content_sha256: int_sha,
            text_bytes: "uuid-int-drain-1".len(),
            interrupt_turn_id: Some("uuid-int-drain-1".to_string()),
        }),
    };

    let int_out = client.dispatch(&int_req, None);
    assert_eq!(int_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(
        int_out
            .native_correlation
            .as_ref()
            .and_then(|c| c.client_correlation_id.as_deref()),
        Some("corr-int-drain-1")
    );
    int_peer.join().unwrap();
}

#[test]
fn revoked_generation_suppresses_automatic_control_refusal_and_error_writes() {
    let session_id = "sess-revoked-auto-reply";
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let (writer, c2s_rx) = ChannelWriter::new();
    let reader = BufReader::new(ChannelReader {
        rx: s2c_rx,
        buf: Vec::new(),
        pos: 0,
    });

    let cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(1),
        ..Default::default()
    };
    let client = ClaudeControllerClient::from_stdio_streams(
        sample_attachment(session_id),
        cfg,
        reader,
        writer,
    )
    .unwrap();

    // Complete owner-generation revocation before unverified/unsupported control_requests arrive.
    client.set_current_attachment_generation(2);

    send_s2c_frame(
        &s2c_tx,
        &serde_json::json!({
            "type": "control_request",
            "request_id": "req-unverified-after-revoke",
            "request": {
                "subtype": "can_use_tool",
                "tool_name": "Bash",
                "tool_use_id": "toolu_after_revoke",
                "input": { "command": "echo hi" }
            }
        }),
    );
    send_s2c_frame(
        &s2c_tx,
        &serde_json::json!({
            "type": "control_request",
            "request_id": "req-unsupported-after-revoke",
            "request": {
                "subtype": "mcp_message"
            }
        }),
    );

    std::thread::sleep(Duration::from_millis(25));
    let _ = client.drain_observations();
    assert!(
        c2s_rx.try_recv().is_err(),
        "revoked client must emit zero automatic refusal or control_error bytes on stdin"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn concurrent_drain_observations_preserves_fifo_order_for_large_replay_frame() {
    let large_prompt = "x".repeat(240_000);
    for trial in 0..8 {
        let session_id = format!("sess-fifo-large-{trial}");
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });

        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let client = Arc::new(
            ClaudeControllerClient::from_stdio_streams(
                sample_attachment(&session_id),
                cfg,
                reader,
                writer,
            )
            .unwrap(),
        );

        let stop_drainer = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_drainer);
        let client_drainer = Arc::clone(&client);
        let drainer = std::thread::spawn(move || {
            let mut gaps = 0usize;
            while !stop_clone.load(std::sync::atomic::Ordering::Acquire) {
                for obs in client_drainer.drain_observations() {
                    if obs.event_kind == ObservationEventKind::CoverageGap {
                        gaps += 1;
                    }
                }
                std::thread::yield_now();
            }
            for obs in client_drainer.drain_observations() {
                if obs.event_kind == ObservationEventKind::CoverageGap {
                    gaps += 1;
                }
            }
            gaps
        });

        let sid_peer = session_id.clone();
        let prompt_peer = large_prompt.clone();
        let turn_uuid = format!("uuid-large-{trial}");
        let uuid_peer = turn_uuid.clone();
        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": uuid_peer,
                    "state": "started",
                    "uuid": "lc-large-1",
                    "session_id": sid_peer
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": uuid_peer,
                    "session_id": sid_peer,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt_peer }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": sid_peer,
                    "user_message_uuid": uuid_peer,
                    "uuid": "res-large-1"
                }),
            );
        });

        let req = make_start_turn_request(
            &session_id,
            "req-large-1",
            "claim-large-1",
            "del-large-1",
            &turn_uuid,
            &large_prompt,
        );
        let out = client.dispatch(&req, Some(&large_prompt));
        peer.join().unwrap();
        stop_drainer.store(true, std::sync::atomic::Ordering::Release);
        let gaps = drainer.join().unwrap();
        drop(s2c_tx);

        assert_eq!(
            out.outcome,
            OutcomeStatus::Accepted,
            "trial {trial}: concurrent drain reordered frames into {out:?}"
        );
        assert_eq!(gaps, 0, "trial {trial}: expected zero CoverageGaps");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn historical_assistant_message_id_capacity_boundary_latches_unknown_at_overflow() {
    let prompt = "Boundary test for assistant message ID history retention.";

    // Case 1 (control, 1,000 IDs <= 1,024): Turn 1 completes cleanly into Idle, and reusing `msg_999`
    // in Turn 2 is rejected as a historical ID (`CoverageGap` + `Unknown`).
    {
        let session_id = "sess-hist-cap-1000";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-cap-1000-1",
                    "state": "started",
                    "uuid": "lc-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-cap-1000-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            for i in 0..1000 {
                send_s2c_frame(
                    &s2c_peer,
                    &serde_json::json!({
                        "type": "assistant",
                        "session_id": session_id,
                        "user_message_uuid": "uuid-cap-1000-1",
                        "message": { "id": format!("msg_{i}"), "role": "assistant", "content": [] }
                    }),
                );
            }
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "uuid-cap-1000-1",
                    "uuid": "res-1"
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-cap-1",
            "claim-cap-1",
            "del-cap-1",
            "uuid-cap-1000-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer.join().unwrap();
        let obs1 = client.wait_for_turn_completion().unwrap();
        assert!(!obs1
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap));

        // Turn 2 attempts to reuse `msg_999` before `user[isReplay: true]` -> latches Unknown!
        let s2c_peer2 = s2c_tx.clone();
        let peer2 = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer2,
                &serde_json::json!({
                    "type": "assistant",
                    "session_id": session_id,
                    "user_message_uuid": "uuid-cap-1000-2",
                    "message": { "id": "msg_999", "role": "assistant", "content": [] }
                }),
            );
            send_s2c_frame(
                &s2c_peer2,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-cap-1000-2",
                    "state": "started",
                    "uuid": "lc-2",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer2,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-cap-1000-2",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
        });
        let r2 = make_start_turn_request(
            session_id,
            "req-cap-2",
            "claim-cap-2",
            "del-cap-2",
            "uuid-cap-1000-2",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r2, Some(prompt)).outcome,
            OutcomeStatus::Unknown
        );
        peer2.join().unwrap();
        drop(s2c_tx);
    }

    // Case 2 (overflow, 1,100 IDs > 1,024): Turn 1 latches `safety_capacity_exhausted` / `Unknown`
    // (`CoverageGap` emitted) and Turn 2 is refused pre-I/O (`NotSent` / `UnreconciledPriorUnknownPreIo`).
    {
        let session_id = "sess-hist-cap-1100";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "uuid-cap-1100-1",
                    "state": "started",
                    "uuid": "lc-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "uuid-cap-1100-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            for i in 0..1100 {
                send_s2c_frame(
                    &s2c_peer,
                    &serde_json::json!({
                        "type": "assistant",
                        "session_id": session_id,
                        "user_message_uuid": "uuid-cap-1100-1",
                        "message": { "id": format!("msg_{i}"), "role": "assistant", "content": [] }
                    }),
                );
            }
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "uuid-cap-1100-1",
                    "uuid": "res-1"
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-ovf-1",
            "claim-ovf-1",
            "del-ovf-1",
            "uuid-cap-1100-1",
            prompt,
        );
        let _ = client.dispatch(&r1, Some(prompt));
        let c2s_rx = peer.join().unwrap();
        let obs1 = client.wait_for_turn_completion().unwrap();
        assert!(
            obs1.iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap),
            "1,100 assistant message IDs must emit CoverageGap and latch safety_capacity_exhausted"
        );

        let r2 = make_start_turn_request(
            session_id,
            "req-ovf-2",
            "claim-ovf-2",
            "del-ovf-2",
            "uuid-cap-1100-2",
            prompt,
        );
        let out2 = client.dispatch(&r2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!out2.native_io_performed);
        assert!(c2s_rx.try_recv().is_err());
        drop(s2c_tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn unsolicited_control_response_cannot_satisfy_interrupt_and_bound_ack_consumes_once() {
    let prompt = "Interrupt binding test";
    let make_int_req =
        |session_id: &str, req_id: &str, claim_id: &str, del_id: &str, turn_id: &str| {
            let empty_sha = sha256_hex(b"");
            OperationRequest {
                contract: "crowprims/controllers/operation-request/v0".to_string(),
                request_id: req_id.to_string(),
                attachment_id: "att-claude-test-1".to_string(),
                attachment_generation: 1,
                target_id: session_id.to_string(),
                operation: ControllerOperation::Interrupt,
                origin: OperationOrigin::HostCommand,
                authorization: Some(AuthorizationFence {
                    claim_id: claim_id.to_string(),
                    delivery_id: del_id.to_string(),
                    content_sha256: empty_sha.clone(),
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
                    content_sha256: empty_sha,
                    text_bytes: 0,
                    interrupt_turn_id: Some(turn_id.to_string()),
                }),
            }
        };

    // Case 1: Unsolicited successful `control_response` before `dispatch_interrupt` latches
    // `Unknown` (`UnattributedNotification`) and cannot satisfy a subsequent interrupt.
    {
        let session_id = "sess-unsol-ctrl-resp";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-unsol-1",
                    "state": "started",
                    "uuid": "lc-unsol-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-unsol-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            c2s_rx
        });

        let r_start = make_start_turn_request(
            session_id,
            "req-start-unsol",
            "claim-start-unsol",
            "del-start-unsol",
            "turn-unsol-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r_start, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer.join().unwrap();

        // Inject an unsolicited pre-dispatch `control_response` carrying `req-int-unsol`
        // and wait for the reader thread to deliver it before calling `dispatch`.
        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": "req-int-unsol",
                    "response": { "still_queued": [] }
                }
            }),
        );
        let mut saw_gap = false;
        for _ in 0..50 {
            let drained = client.drain_observations();
            if drained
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
            "unsolicited control_response must emit CoverageGap"
        );

        let r_int = make_int_req(
            session_id,
            "req-int-unsol",
            "claim-int-unsol",
            "del-int-unsol",
            "turn-unsol-1",
        );
        let int_out = client.dispatch(&r_int, None);
        assert_eq!(int_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            int_out.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!int_out.native_io_performed);
        assert!(c2s_rx.try_recv().is_err());
        drop(s2c_tx);
    }

    // Case 2: Post-send `result` without post-send `control_response` returns `Unknown/TransportTimeout`.
    {
        let session_id = "sess-no-post-ack";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-noack-1",
                    "state": "started",
                    "uuid": "lc-noack-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-noack-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            // Wait for `control_request:interrupt`, then send `result` WITHOUT `control_response`.
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "error_during_execution",
                    "is_error": true,
                    "terminal_reason": "aborted_streaming",
                    "session_id": session_id,
                    "user_message_uuid": "turn-noack-1",
                    "uuid": "res-noack-1"
                }),
            );
        });

        let r_start = make_start_turn_request(
            session_id,
            "req-start-noack",
            "claim-start-noack",
            "del-start-noack",
            "turn-noack-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r_start, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let r_int = make_int_req(
            session_id,
            "req-int-noack",
            "claim-int-noack",
            "del-int-noack",
            "turn-noack-1",
        );
        let int_out = client.dispatch(&r_int, None);
        assert_eq!(int_out.outcome, OutcomeStatus::Unknown);
        assert_eq!(int_out.reason_code, OutcomeReasonCode::TransportTimeout);
        peer.join().unwrap();
        drop(s2c_tx);
    }

    // Case 3: Bound post-send `control_response` succeeds once and reusing its `request_id` on
    // a later interrupt is refused pre-I/O (`NotSent/DigestMismatchPreIo`).
    {
        let session_id = "sess-bound-ack-once";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(200),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            // Turn 1 start + interrupt
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-once-1",
                    "state": "started",
                    "uuid": "lc-once-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-once-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "control_response",
                    "response": {
                        "subtype": "success",
                        "request_id": "req-int-once",
                        "response": { "still_queued": [] }
                    }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "error_during_execution",
                    "is_error": true,
                    "terminal_reason": "aborted_streaming",
                    "session_id": session_id,
                    "user_message_uuid": "turn-once-1",
                    "uuid": "res-once-1"
                }),
            );

            // Turn 2 start
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-once-2",
                    "state": "started",
                    "uuid": "lc-once-2",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-once-2",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            c2s_rx
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-start-once-1",
            "claim-start-once-1",
            "del-start-once-1",
            "turn-once-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let int1 = make_int_req(
            session_id,
            "req-int-once",
            "claim-int-once-1",
            "del-int-once-1",
            "turn-once-1",
        );
        assert_eq!(
            client.dispatch(&int1, None).outcome,
            OutcomeStatus::Accepted
        );

        let r2 = make_start_turn_request(
            session_id,
            "req-start-once-2",
            "claim-start-once-2",
            "del-start-once-2",
            "turn-once-2",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r2, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let c2s_rx = peer.join().unwrap();

        // Reusing `req-int-once` on Turn 2's interrupt must be refused pre-I/O!
        let int2 = make_int_req(
            session_id,
            "req-int-once",
            "claim-int-once-2",
            "del-int-once-2",
            "turn-once-2",
        );
        let int2_out = client.dispatch(&int2, None);
        assert_eq!(int2_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(int2_out.reason_code, OutcomeReasonCode::DigestMismatchPreIo);
        assert!(!int2_out.native_io_performed);
        assert!(c2s_rx.try_recv().is_err());
        drop(s2c_tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn stale_or_pre_refusal_denial_evidence_cannot_confirm_callback_refusal() {
    let prompt = "Callback denial binding test";

    // Case 1: Confirm denial for tool ID `T` in Turn 1, complete Turn 1, receive a new callback
    // reusing `T` in Turn 2, and send its refusal WITHOUT any new server confirmation -> receipt
    // must report `NativeAckStatus::Unknown` (`RefusalFailureReason::Timeout`), never `ConfirmedDenial`.
    {
        let session_id = "sess-stale-denial-1";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            // Turn 1 start + callback (`toolu_shared`)
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-sd-1",
                    "state": "started",
                    "uuid": "lc-sd-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-sd-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-sd-1",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Write",
                        "tool_use_id": "toolu_shared",
                        "input": { "file_path": "a.txt", "content": "x" }
                    }
                }),
            );
            // Receive refusal 1 and send valid confirmation + Turn 1 completion.
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "u-sd-deny-1",
                    "session_id": session_id,
                    "message": {
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": "toolu_shared",
                            "is_error": true,
                            "content": "Refused"
                        }]
                    },
                    "tool_result_meta": [{
                        "id": "toolu_shared",
                        "permission_decision": { "decision": "reject" }
                    }]
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "turn-sd-1",
                    "uuid": "res-sd-1"
                }),
            );

            // Turn 2 start + callback reusing `toolu_shared`, then NO confirmation after refusal 2!
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-sd-2",
                    "state": "started",
                    "uuid": "lc-sd-2",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-sd-2",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-sd-2",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Write",
                        "tool_use_id": "toolu_shared",
                        "input": { "file_path": "a.txt", "content": "x" }
                    }
                }),
            );
            let _ = c2s_rx.recv().unwrap();
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-sd-1",
            "claim-sd-1",
            "del-sd-1",
            "turn-sd-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let mut cbs1 = Vec::new();
        for _ in 0..40 {
            cbs1 = client.pending_callbacks();
            if !cbs1.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(cbs1.len(), 1);
        let ans1 = client
            .resolve_callback(&cbs1[0].callback_id, None, None)
            .unwrap();
        assert_eq!(
            ans1.refusal_receipt.unwrap().native_ack_status,
            NativeAckStatus::ConfirmedDenial
        );
        let _ = client.wait_for_turn_completion().unwrap();

        let r2 = make_start_turn_request(
            session_id,
            "req-sd-2",
            "claim-sd-2",
            "del-sd-2",
            "turn-sd-2",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r2, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let mut cbs2 = Vec::new();
        for _ in 0..40 {
            cbs2 = client.pending_callbacks();
            if !cbs2.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(cbs2.len(), 1);
        let ans2 = client
            .resolve_callback(&cbs2[0].callback_id, None, None)
            .unwrap();
        assert_eq!(
            ans2.refusal_receipt.unwrap().native_ack_status,
            NativeAckStatus::Unknown,
            "stale Turn 1 denial confirmation must never satisfy Turn 2 refusal"
        );
        peer.join().unwrap();
        drop(s2c_tx);
    }

    // Case 2: Pre-refusal `tool_result` (`reject`) before `resolve_callback` sends refusal cannot
    // satisfy the receipt (`NativeAckStatus::Unknown`).
    {
        let session_id = "sess-pre-refusal-denial";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-pre-1",
                    "state": "started",
                    "uuid": "lc-pre-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-pre-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-pre-1",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Write",
                        "tool_use_id": "toolu_pre_1",
                        "input": { "file_path": "b.txt", "content": "y" }
                    }
                }),
            );
            // Emit `tool_result` BEFORE `resolve_callback` writes `control_response:deny`!
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "u-pre-deny-1",
                    "session_id": session_id,
                    "message": {
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": "toolu_pre_1",
                            "is_error": true,
                            "content": "Premature refusal"
                        }]
                    },
                    "tool_result_meta": [{
                        "id": "toolu_pre_1",
                        "permission_decision": { "decision": "reject" }
                    }]
                }),
            );
            let _ = c2s_rx.recv().unwrap();
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-pre-1",
            "claim-pre-1",
            "del-pre-1",
            "turn-pre-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let mut cbs = Vec::new();
        for _ in 0..40 {
            cbs = client.pending_callbacks();
            if !cbs.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(cbs.len(), 1);
        // Drain the pre-refusal `tool_result` frame before resolving the callback.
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
        let ans = client
            .resolve_callback(&cbs[0].callback_id, None, None)
            .unwrap();
        assert_eq!(
            ans.refusal_receipt.unwrap().native_ack_status,
            NativeAckStatus::Unknown,
            "pre-refusal tool_result must never satisfy post-send refusal confirmation"
        );
        peer.join().unwrap();
        drop(s2c_tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn absent_handler_refuses_all_pending_callbacks_across_latch_and_capacity_exhaustion() {
    let prompt = "Check absent-handler callback refusal under latch";

    // Subcase A: 1 pending callback enqueued on a verified turn, followed by a latch-inducing
    // foreign-session frame. `wait_for_turn_completion` must still refuse the pending callback
    // on the wire and leave `pending_callbacks` empty.
    {
        let session_id = "sess-absent-latch-1";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            callback_handler_registered: false,
            rpc_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let (after_dispatch_tx, after_dispatch_rx) = mpsc::channel();
        let (frames_sent_tx, frames_sent_rx) = mpsc::channel();
        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-latch-1",
                    "state": "started",
                    "uuid": "lc-latch-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-latch-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            after_dispatch_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("wait for dispatch acceptance before queueing callback + latch frame");
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-latch-single",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_latch_single",
                        "input": { "command": "ls" }
                    }
                }),
            );
            // Induce Unknown latch right after the callback was enqueued.
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "assistant",
                    "session_id": "sess-foreign-intruder",
                    "message": { "id": "msg_foreign_1", "content": [] }
                }),
            );
            frames_sent_tx.send(()).unwrap();
            let refusal_raw = c2s_rx
                .recv_timeout(Duration::from_millis(500))
                .expect("pending callback must be refused on wire despite latch");
            let refusal: Value = serde_json::from_str(&refusal_raw).unwrap();
            assert_eq!(refusal["type"], "control_response");
            assert_eq!(refusal["response"]["request_id"], "cb-latch-single");
            assert_eq!(refusal["response"]["response"]["behavior"], "deny");
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-latch-1",
            "claim-latch-1",
            "del-latch-1",
            "turn-latch-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        after_dispatch_tx.send(()).unwrap();
        frames_sent_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("peer queued callback and latch frames");

        let mut obs = Vec::new();
        for _ in 0..50 {
            obs.extend(client.drain_observations());
            if obs
                .iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            client.pending_callbacks().len(),
            1,
            "callback must be pending while Unknown is already latched before wait_for_turn_completion"
        );
        obs.extend(client.wait_for_turn_completion().unwrap());
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap));
        assert!(
            client.pending_callbacks().is_empty(),
            "all pending callbacks must be drained and refused after latch"
        );
        let ev = client.export_evidence("absent-latch-single");
        assert_eq!(ev.callbacks_recorded.len(), 1);
        assert_eq!(
            ev.callbacks_recorded[0].resolution,
            CallbackResolution::AbsentHandlerRefused
        );
        assert!(ev.callbacks_recorded[0].native_io_performed);
        peer.join().unwrap();
        drop(s2c_tx);
    }

    // Subcase B: 64 pending callbacks enqueued plus a 65th callback triggering the capacity latch.
    // All 65 callbacks must receive wire refusal frames and `pending_callbacks` must end empty.
    {
        let session_id = "sess-absent-latch-64";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            callback_handler_registered: false,
            rpc_timeout: Duration::from_millis(200),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-latch-64",
                    "state": "started",
                    "uuid": "lc-latch-64",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-latch-64",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            for idx in 0..65 {
                send_s2c_frame(
                    &s2c_peer,
                    &serde_json::json!({
                        "type": "control_request",
                        "request_id": format!("cb-cap-{idx}"),
                        "request": {
                            "subtype": "can_use_tool",
                            "tool_name": "Bash",
                            "tool_use_id": format!("toolu_cap_{idx}"),
                            "input": { "command": "echo hi" }
                        }
                    }),
                );
            }
            let mut denied_ids = std::collections::BTreeSet::new();
            for _ in 0..65 {
                let raw = c2s_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("every enqueued and overflow callback must be refused on wire");
                let msg: Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(msg["type"], "control_response");
                assert_eq!(msg["response"]["response"]["behavior"], "deny");
                denied_ids.insert(msg["response"]["request_id"].as_str().unwrap().to_string());
            }
            assert_eq!(denied_ids.len(), 65);
        });

        let r1 = make_start_turn_request(
            session_id,
            "req-latch-64",
            "claim-latch-64",
            "del-latch-64",
            "turn-latch-64",
            prompt,
        );
        assert_eq!(
            client.dispatch(&r1, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let _ = client.wait_for_turn_completion().unwrap();
        assert!(client.pending_callbacks().is_empty());
        peer.join().unwrap();
        drop(s2c_tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn terminal_result_before_replay_echo_and_non_replay_user_frames_fail_closed() {
    let prompt = "Verify strict replay echo and started-turn guards";

    // Case 1: `result:success` arriving after `command_lifecycle:started` but BEFORE
    // `user[isReplay: true]` must fail closed (`OutcomeStatus::Unknown`) and NEVER emit
    // `TurnStarted` or `TurnCompleted`.
    {
        let session_id = "sess-result-before-replay";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-early-res",
                    "state": "started",
                    "uuid": "lc-early-res",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "turn-early-res",
                    "result": "premature"
                }),
            );
        });

        let req = make_start_turn_request(
            session_id,
            "req-early-res",
            "claim-early-res",
            "del-early-res",
            "turn-early-res",
            prompt,
        );
        let out = client.dispatch(&req, Some(prompt));
        assert_eq!(
            out.outcome,
            OutcomeStatus::Unknown,
            "terminal result before verified replay echo must never yield Accepted"
        );
        let obs = client.drain_observations();
        assert!(
            !obs.iter().any(|o| matches!(
                o.event_kind,
                ObservationEventKind::TurnStarted | ObservationEventKind::TurnCompleted
            )),
            "neither TurnStarted nor TurnCompleted may be emitted without verified replay echo"
        );
        peer.join().unwrap();
        drop(s2c_tx);
    }

    // Case 2: `user` frame with matching `uuid` and prompt text, but `isReplay: false` or omitted
    // `isReplay`, must fail closed (`OutcomeStatus::Unknown`) and NEVER emit `TurnStarted`.
    for is_replay_field in [Some(false), None] {
        let session_id = "sess-missing-is-replay";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-no-replay",
                    "state": "started",
                    "uuid": "lc-no-replay",
                    "session_id": session_id
                }),
            );
            let user_frame = if let Some(flag) = is_replay_field {
                serde_json::json!({
                    "type": "user",
                    "uuid": "turn-no-replay",
                    "session_id": session_id,
                    "isReplay": flag,
                    "message": { "role": "user", "content": prompt }
                })
            } else {
                serde_json::json!({
                    "type": "user",
                    "uuid": "turn-no-replay",
                    "session_id": session_id,
                    "message": { "role": "user", "content": prompt }
                })
            };
            send_s2c_frame(&s2c_peer, &user_frame);
        });

        let req = make_start_turn_request(
            session_id,
            "req-no-replay",
            "claim-no-replay",
            "del-no-replay",
            "turn-no-replay",
            prompt,
        );
        let out = client.dispatch(&req, Some(prompt));
        assert_eq!(
            out.outcome,
            OutcomeStatus::Unknown,
            "user frame without isReplay == true must fail closed"
        );
        let obs = client.drain_observations();
        assert!(
            !obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::TurnStarted),
            "TurnStarted must never be emitted when isReplay != Some(true)"
        );
        peer.join().unwrap();
        drop(s2c_tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn valid_json_at_exact_frame_cap_succeeds_while_valid_json_at_cap_plus_one_fails_immediately() {
    let prompt = "Frame boundary test";

    // Helper: builds a valid JSON `assistant` line whose exact byte length before `\n` equals `target_len`.
    let make_valid_assistant_line = |session_id: &str, target_len: usize| -> Vec<u8> {
        let prefix = format!(
            "{{\"type\":\"assistant\",\"session_id\":\"{session_id}\",\"message\":{{\"id\":\"msg_cap_1\",\"content\":[{{\"type\":\"text\",\"text\":\""
        );
        let suffix = "\"}]}}";
        let pad_len = target_len
            .checked_sub(prefix.len() + suffix.len())
            .expect("target_len larger than JSON envelope");
        let mut out = Vec::with_capacity(target_len + 1);
        out.extend_from_slice(prefix.as_bytes());
        out.resize(out.len() + pad_len, b'a');
        out.extend_from_slice(suffix.as_bytes());
        assert_eq!(out.len(), target_len);
        serde_json::from_slice::<Value>(&out).expect("must be valid JSON");
        out
    };

    // Subcase A: Exact `MAX_FRAME_BYTES` valid JSON line is accepted and turn completes cleanly.
    {
        let session_id = "sess-exact-cap";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let mut at_cap_line = make_valid_assistant_line(session_id, MAX_FRAME_BYTES);
        at_cap_line.push(b'\n');
        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-at-cap",
                    "state": "started",
                    "uuid": "lc-at-cap",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-at-cap",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            s2c_peer.send(at_cap_line).unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": session_id,
                    "user_message_uuid": "turn-at-cap",
                    "result": "ok"
                }),
            );
        });

        let req = make_start_turn_request(
            session_id,
            "req-at-cap",
            "claim-at-cap",
            "del-at-cap",
            "turn-at-cap",
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let obs = client.wait_for_turn_completion().unwrap();
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnCompleted));
        assert!(client.export_evidence("exact-cap").coverage_gaps.is_empty());
        peer.join().unwrap();
        drop(s2c_tx);
    }

    // Subcase B: Valid JSON line at `MAX_FRAME_BYTES + 1` fails closed immediately (even if
    // valid JSON), and Subcase C: `MAX_FRAME_BYTES + 1` without a trailing newline or EOF
    // fails immediately without blocking for `rpc_timeout`.
    for include_newline in [true, false] {
        let session_id = "sess-over-cap";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let mut over_cap = make_valid_assistant_line(session_id, MAX_FRAME_BYTES + 1);
        if include_newline {
            over_cap.push(b'\n');
        }
        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-over-cap",
                    "state": "started",
                    "uuid": "lc-over-cap",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-over-cap",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            s2c_peer.send(over_cap).unwrap();
        });

        let req = make_start_turn_request(
            session_id,
            "req-over-cap",
            "claim-over-cap",
            "del-over-cap",
            "turn-over-cap",
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let started = std::time::Instant::now();
        let wait_result = client.wait_for_turn_completion();
        assert!(
            wait_result.is_err(),
            "valid JSON at MAX_FRAME_BYTES + 1 must be rejected"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "overflowing line must fail immediately without waiting for newline or 2s rpc_timeout"
        );
        let ev = client.export_evidence("over-cap");
        assert!(ev.coverage_gaps.contains(&CoverageGapReason::UnparsedFrame));
        peer.join().unwrap();
        drop(s2c_tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn approve_under_unknown_is_rejected_pre_io_and_unknown_result_subtype_fails_closed() {
    let prompt = "Approve under Unknown and unknown result subtype";

    // Subcase A: Registered handler rejects `GrantDecision::Approve` with `native_io_performed == false`
    // once `Unknown` is latched, while still permitting `GrantDecision::Deny`.
    {
        let session_id = "sess-approve-under-unknown";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            callback_handler_registered: true,
            rpc_timeout: Duration::from_millis(200),
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-auu-1",
                    "state": "started",
                    "uuid": "lc-auu-1",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-auu-1",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-auu-1",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_auu_1",
                        "input": { "command": "rm -rf /tmp/demo", "pad": "x".repeat(32_768) }
                    }
                }),
            );
            // Foreign-session frame latches Unknown after the callback was admitted.
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "assistant",
                    "session_id": "sess-other",
                    "message": { "id": "msg_other", "content": [] }
                }),
            );
            // Only the subsequent `Deny` frame should ever hit the wire!
            let wire_msg = c2s_rx.recv_timeout(Duration::from_millis(500)).unwrap();
            let parsed: Value = serde_json::from_str(&wire_msg).unwrap();
            assert_eq!(parsed["response"]["request_id"], "cb-auu-1");
            assert_eq!(parsed["response"]["response"]["behavior"], "deny");
        });

        let req = make_start_turn_request(
            session_id,
            "req-auu-1",
            "claim-auu-1",
            "del-auu-1",
            "turn-auu-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let mut cbs = Vec::new();
        for _ in 0..40 {
            cbs = client.pending_callbacks();
            let obs = client.drain_observations();
            if !cbs.is_empty()
                && obs
                    .iter()
                    .any(|o| o.event_kind == ObservationEventKind::CoverageGap)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(cbs.len(), 1);
        let approve_grant = CallbackAuthorizationGrant {
            grant_id: "grant-auu-approve".to_string(),
            policy_handle: "pol-claude-1".to_string(),
            decision: GrantDecision::Approve,
        };
        let err = client
            .resolve_callback(
                &cbs[0].callback_id,
                Some(GrantDecision::Approve),
                Some(approve_grant),
            )
            .expect_err("Approve must be rejected while Unknown is latched");
        assert!(!err.native_io_performed);

        let deny_grant = CallbackAuthorizationGrant {
            grant_id: "grant-auu-deny".to_string(),
            policy_handle: "pol-claude-1".to_string(),
            decision: GrantDecision::Deny,
        };
        let deny_ans = client
            .resolve_callback(
                &cbs[0].callback_id,
                Some(GrantDecision::Deny),
                Some(deny_grant),
            )
            .expect("Deny remains permitted under Unknown");
        assert_eq!(deny_ans.resolution, CallbackResolution::HostDenied);
        assert!(client.pending_callbacks().is_empty());
        peer.join().unwrap();
        drop(s2c_tx);
    }

    // Subcase C: Unknown `result` subtype (`error_max_turns`) fails closed instead of synthesizing
    // `TurnCompleted` and latches `Unknown` (`UnreconciledPriorUnknownPreIo`).
    {
        let session_id = "sess-unknown-result-subtype";
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_millis(500),
            callback_handler_registered: false,
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let s2c_peer = s2c_tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-unk-sub",
                    "state": "started",
                    "uuid": "lc-unk-sub",
                    "session_id": session_id
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-unk-sub",
                    "session_id": session_id,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "error_max_turns",
                    "is_error": true,
                    "session_id": session_id,
                    "user_message_uuid": "turn-unk-sub"
                }),
            );
        });

        let req = make_start_turn_request(
            session_id,
            "req-unk-sub-1",
            "claim-unk-sub-1",
            "del-unk-sub-1",
            "turn-unk-sub",
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let obs = client
            .wait_for_turn_completion()
            .expect("unknown result subtype settles via CoverageGap latch");
        assert!(
            obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap),
            "unknown result subtype must record a CoverageGap"
        );
        assert!(
            !obs.iter()
                .any(|o| o.event_kind == ObservationEventKind::TurnCompleted),
            "unknown result subtype must never synthesize TurnCompleted"
        );
        let req2 = make_start_turn_request(
            session_id,
            "req-unk-sub-2",
            "claim-unk-sub-2",
            "del-unk-sub-2",
            "turn-unk-sub-2",
            prompt,
        );
        let out2 = client.dispatch(&req2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            out2.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        peer.join().unwrap();
        drop(s2c_tx);
    }
}

#[allow(clippy::too_many_lines)]
fn run_terminal_combination_probe(
    mut terminal_frame: Value,
    expected_terminal_kind: Option<ObservationEventKind>,
) {
    let sid = "sess-terminal-combination";
    let prompt = "qualified terminal discriminator probe";
    terminal_frame["type"] = serde_json::json!("result");
    terminal_frame["session_id"] = serde_json::json!(sid);
    terminal_frame["user_message_uuid"] = serde_json::json!("turn-terminal-1");

    let (tx, rx) = mpsc::channel();
    let (writer, requests) = ChannelWriter::new();
    let reader = BufReader::new(ChannelReader {
        rx,
        buf: Vec::new(),
        pos: 0,
    });
    let client = ClaudeControllerClient::from_stdio_streams(
        sample_attachment(sid),
        ClaudeClientConfig::default(),
        reader,
        writer,
    )
    .unwrap();

    // Keep `tx` open across the second dispatch check so stdout EOF never masks a false Idle transition.
    let tx_peer = tx.clone();
    let peer = std::thread::spawn(move || {
        let first_wire = requests.recv_timeout(Duration::from_secs(2)).unwrap();
        let first_json: Value = serde_json::from_str(&first_wire).unwrap();
        assert_eq!(first_json["uuid"], "turn-terminal-1");

        send_s2c_frame(
            &tx_peer,
            &serde_json::json!({
                "type": "command_lifecycle",
                "command_uuid": "turn-terminal-1",
                "state": "started",
                "session_id": sid
            }),
        );
        send_s2c_frame(
            &tx_peer,
            &serde_json::json!({
                "type": "user",
                "uuid": "turn-terminal-1",
                "session_id": sid,
                "isReplay": true,
                "message": { "role": "user", "content": prompt }
            }),
        );
        send_s2c_frame(&tx_peer, &terminal_frame);

        if expected_terminal_kind.is_some() {
            let second_wire = requests.recv_timeout(Duration::from_secs(2)).unwrap();
            let second_json: Value = serde_json::from_str(&second_wire).unwrap();
            let uuid2 = second_json["uuid"].as_str().unwrap();
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": uuid2,
                    "state": "started",
                    "session_id": sid
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": uuid2,
                    "session_id": sid,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
        } else {
            assert!(
                requests.recv_timeout(Duration::from_millis(80)).is_err(),
                "unqualified terminal frame must never allow a subsequent turn write"
            );
        }
    });

    let req1 = make_start_turn_request(
        sid,
        "req-term-1",
        "claim-term-1",
        "del-term-1",
        "turn-terminal-1",
        prompt,
    );
    assert_eq!(
        client.dispatch(&req1, Some(prompt)).outcome,
        OutcomeStatus::Accepted
    );

    let observations = client.wait_for_turn_completion().unwrap();
    let terminals: Vec<_> = observations
        .iter()
        .filter(|o| {
            matches!(
                o.event_kind,
                ObservationEventKind::TurnCompleted | ObservationEventKind::TurnInterrupted
            )
        })
        .collect();

    if let Some(expected_kind) = expected_terminal_kind {
        assert_eq!(terminals.len(), 1);
        assert_eq!(terminals[0].event_kind, expected_kind);
        let req2 = make_start_turn_request(
            sid,
            "req-term-2",
            "claim-term-2",
            "del-term-2",
            "turn-terminal-2",
            prompt,
        );
        let out2 = client.dispatch(&req2, Some(prompt));
        assert_eq!(out2.outcome, OutcomeStatus::Accepted);
    } else {
        assert!(
            terminals.is_empty(),
            "missing, malformed, conflicting, or unsupported terminal fields must not emit terminal evidence"
        );
        assert!(
            observations
                .iter()
                .any(|o| o.event_kind == ObservationEventKind::CoverageGap),
            "unqualified terminal frame must emit CoverageGap"
        );

        // Consumed operation fence stays consumed and refuses replay pre-I/O.
        let replay_req = make_start_turn_request(
            sid,
            "req-term-replay",
            "claim-term-1",
            "del-term-1",
            "turn-terminal-replay",
            prompt,
        );
        let replay_out = client.dispatch(&replay_req, Some(prompt));
        assert_eq!(replay_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            replay_out.reason_code,
            OutcomeReasonCode::DigestMismatchPreIo
        );
        assert!(!replay_out.native_io_performed);

        // Fresh independent start is blocked pre-I/O on the still-open channel.
        let next_req = make_start_turn_request(
            sid,
            "req-term-next",
            "claim-term-next",
            "del-term-next",
            "turn-terminal-next",
            prompt,
        );
        let next_out = client.dispatch(&next_req, Some(prompt));
        assert_eq!(next_out.outcome, OutcomeStatus::NotSent);
        assert_eq!(
            next_out.reason_code,
            OutcomeReasonCode::UnreconciledPriorUnknownPreIo
        );
        assert!(!next_out.native_io_performed);
    }

    peer.join().unwrap();
    drop(tx);
}

#[test]
fn terminal_result_requires_qualified_typed_field_combinations_and_fences_next_start() {
    // Qualified positive controls from native captures.
    run_terminal_combination_probe(
        serde_json::json!({
            "subtype": "success",
            "is_error": false,
            "terminal_reason": "completed"
        }),
        Some(ObservationEventKind::TurnCompleted),
    );
    run_terminal_combination_probe(
        serde_json::json!({
            "subtype": "error_during_execution",
            "is_error": true,
            "terminal_reason": "aborted_streaming"
        }),
        Some(ObservationEventKind::TurnInterrupted),
    );

    // Missing, malformed, contradictory, or unsupported combinations must latch Unknown with zero terminal observations.
    for invalid in [
        serde_json::json!({
            "subtype": "success",
            "terminal_reason": "completed"
        }),
        serde_json::json!({
            "subtype": "success",
            "is_error": "true",
            "terminal_reason": "completed"
        }),
        serde_json::json!({
            "subtype": "success",
            "is_error": false,
            "terminal_reason": "unknown_future_nonterminal"
        }),
        serde_json::json!({
            "subtype": "success",
            "is_error": true,
            "terminal_reason": "completed"
        }),
        serde_json::json!({
            "subtype": "error_during_execution",
            "is_error": false,
            "terminal_reason": "completed"
        }),
        serde_json::json!({
            "subtype": "error_during_execution",
            "is_error": true,
            "terminal_reason": "completed"
        }),
    ] {
        run_terminal_combination_probe(invalid, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn pending_callback_precedence_preserved_after_malformed_terminal_uncertainty() {
    let prompt = "callback precedence after malformed terminal";

    // 1. Registered handler: after malformed `result` latches Unknown, an expired callback still
    // resolves as `LateAnswerRejected` (`DeadlineExpired`, never `TurnAlreadyCompleted`), while a
    // live callback rejects `Approve` pre-I/O and permits `Deny` (`HostDenied`).
    {
        let sid = "sess-cb-precedence-registered";
        let (tx, rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            callback_handler_registered: true,
            callback_ttl: Duration::from_millis(60),
            rpc_timeout: Duration::from_millis(300),
            ..Default::default()
        };
        let client =
            ClaudeControllerClient::from_stdio_streams(sample_attachment(sid), cfg, reader, writer)
                .unwrap();

        let tx_peer = tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-cb-prec-1",
                    "state": "started",
                    "session_id": sid
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-cb-prec-1",
                    "session_id": sid,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-expiring-1",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_exp_1",
                        "input": { "command": "echo one" }
                    }
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-live-2",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_live_2",
                        "input": { "command": "echo two" }
                    }
                }),
            );
            // Malformed terminal (`is_error` missing) latches Unknown without marking callbacks `turn_completed`.
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "success",
                    "terminal_reason": "completed",
                    "session_id": sid,
                    "user_message_uuid": "turn-cb-prec-1"
                }),
            );
            // Only the timely `Deny` on `cb-live-2` may be written to stdin.
            let deny_wire = c2s_rx.recv_timeout(Duration::from_millis(500)).unwrap();
            let deny_json: Value = serde_json::from_str(&deny_wire).unwrap();
            assert_eq!(deny_json["response"]["request_id"], "cb-live-2");
            assert_eq!(deny_json["response"]["response"]["behavior"], "deny");
            assert!(c2s_rx.recv_timeout(Duration::from_millis(80)).is_err());
        });

        let req = make_start_turn_request(
            sid,
            "req-cb-prec-1",
            "claim-cb-prec-1",
            "del-cb-prec-1",
            "turn-cb-prec-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let obs = client.wait_for_turn_completion().unwrap();
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap));
        assert!(!obs.iter().any(|o| matches!(
            o.event_kind,
            ObservationEventKind::TurnCompleted | ObservationEventKind::TurnInterrupted
        )));

        let cbs = client.pending_callbacks();
        assert_eq!(cbs.len(), 2);
        let cb_exp = cbs
            .iter()
            .find(|c| c.native_request_id == "cb-expiring-1")
            .unwrap()
            .clone();
        let cb_live = cbs
            .iter()
            .find(|c| c.native_request_id == "cb-live-2")
            .unwrap()
            .clone();

        // While `cb-live-2` is still within TTL, `Approve` is rejected pre-I/O under Unknown,
        // and `Deny` succeeds on the wire.
        let approve_live_err = client
            .resolve_callback(
                &cb_live.callback_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-live-approve".to_string(),
                    policy_handle: "pol-claude-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .expect_err("timely Approve must be rejected while Unknown is latched");
        assert!(!approve_live_err.native_io_performed);

        let deny_live_ans = client
            .resolve_callback(
                &cb_live.callback_id,
                Some(GrantDecision::Deny),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-live-deny".to_string(),
                    policy_handle: "pol-claude-1".to_string(),
                    decision: GrantDecision::Deny,
                }),
            )
            .expect("timely Deny must succeed under Unknown");
        assert_eq!(deny_live_ans.resolution, CallbackResolution::HostDenied);

        // Let `cb-expiring-1` exceed `callback_ttl`, then verify `DeadlineExpired` takes precedence
        // over `Unknown` (and never reports `TurnAlreadyCompleted`).
        std::thread::sleep(Duration::from_millis(80));
        let expired_ans = client
            .resolve_callback(
                &cb_exp.callback_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: "grant-exp-approve".to_string(),
                    policy_handle: "pol-claude-1".to_string(),
                    decision: GrantDecision::Approve,
                }),
            )
            .expect("expired callback must return LateAnswerRejected");
        assert_eq!(
            expired_ans.resolution,
            CallbackResolution::LateAnswerRejected
        );
        assert_eq!(expired_ans.late_reason, LateReason::DeadlineExpired);
        assert!(!expired_ans.native_io_performed);

        peer.join().unwrap();
        drop(tx);
    }

    // 2. Absent handler: `can_use_tool` followed by malformed `result` still auto-refuses on the wire
    // during `wait_for_turn_completion()` with `Unknown` ack status and zero terminal observations.
    {
        let sid = "sess-cb-precedence-absent";
        let (tx, rx) = mpsc::channel();
        let (writer, c2s_rx) = ChannelWriter::new();
        let reader = BufReader::new(ChannelReader {
            rx,
            buf: Vec::new(),
            pos: 0,
        });
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(sid),
            ClaudeClientConfig::default(),
            reader,
            writer,
        )
        .unwrap();

        let tx_peer = tx.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": "turn-cb-abs-1",
                    "state": "started",
                    "session_id": sid
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": "turn-cb-abs-1",
                    "session_id": sid,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-abs-1",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_abs_1",
                        "input": { "command": "echo abs" }
                    }
                }),
            );
            send_s2c_frame(
                &tx_peer,
                &serde_json::json!({
                    "type": "result",
                    "subtype": "error_during_execution",
                    "is_error": false,
                    "terminal_reason": "completed",
                    "session_id": sid,
                    "user_message_uuid": "turn-cb-abs-1"
                }),
            );
            let refusal_wire = c2s_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            let refusal_json: Value = serde_json::from_str(&refusal_wire).unwrap();
            assert_eq!(refusal_json["response"]["request_id"], "cb-abs-1");
            assert_eq!(refusal_json["response"]["response"]["behavior"], "deny");
        });

        let req = make_start_turn_request(
            sid,
            "req-cb-abs-1",
            "claim-cb-abs-1",
            "del-cb-abs-1",
            "turn-cb-abs-1",
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        let obs = client.wait_for_turn_completion().unwrap();
        assert!(obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::CoverageGap));
        assert!(!obs.iter().any(|o| matches!(
            o.event_kind,
            ObservationEventKind::TurnCompleted | ObservationEventKind::TurnInterrupted
        )));
        assert!(client.pending_callbacks().is_empty());
        let ev = client.export_evidence("absent-malformed-terminal");
        assert_eq!(ev.callbacks_recorded.len(), 1);
        assert_eq!(
            ev.callbacks_recorded[0].resolution,
            CallbackResolution::AbsentHandlerRefused
        );
        assert_eq!(
            ev.callbacks_recorded[0].refusal_ack_status,
            ExportedRefusalAckStatus::Unknown
        );

        peer.join().unwrap();
        drop(tx);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn thinking_tokens_burst_and_clamped_max_timeouts_succeed() {
    let prompt = "300 thinking_tokens burst under clamped max timeouts";
    let session_id = "sess-thinking-burst";
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let (writer, c2s_rx) = ChannelWriter::new();
    let reader = BufReader::new(ChannelReader {
        rx: s2c_rx,
        buf: Vec::new(),
        pos: 0,
    });
    let cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::MAX,
        callback_ttl: Duration::MAX,
        callback_handler_registered: true,
        ..Default::default()
    };
    let client = ClaudeControllerClient::from_stdio_streams(
        sample_attachment(session_id),
        cfg,
        reader,
        writer,
    )
    .unwrap();

    let s2c_peer = s2c_tx.clone();
    let peer = std::thread::spawn(move || {
        let _ = c2s_rx.recv().unwrap();
        send_s2c_frame(
            &s2c_peer,
            &serde_json::json!({
                "type": "command_lifecycle",
                "command_uuid": "turn-think-300",
                "state": "started",
                "uuid": "lc-think-300",
                "session_id": session_id
            }),
        );
        send_s2c_frame(
            &s2c_peer,
            &serde_json::json!({
                "type": "user",
                "uuid": "turn-think-300",
                "session_id": session_id,
                "isReplay": true,
                "message": { "role": "user", "content": prompt }
            }),
        );
        for i in 0..300 {
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "system",
                    "subtype": "thinking_tokens",
                    "session_id": session_id,
                    "tokens": i + 1,
                    "uuid": format!("think-{i}")
                }),
            );
        }
        send_s2c_frame(
            &s2c_peer,
            &serde_json::json!({
                "type": "result",
                "subtype": "success",
                "is_error": false,
                "terminal_reason": "completed",
                "session_id": session_id,
                "user_message_uuid": "turn-think-300",
                "result": "done"
            }),
        );
    });

    let req = make_start_turn_request(
        session_id,
        "req-think-300",
        "claim-think-300",
        "del-think-300",
        "turn-think-300",
        prompt,
    );
    assert_eq!(
        client.dispatch(&req, Some(prompt)).outcome,
        OutcomeStatus::Accepted
    );
    let obs = client.wait_for_turn_completion().unwrap();
    assert!(obs
        .iter()
        .any(|o| o.event_kind == ObservationEventKind::TurnCompleted));
    assert!(client
        .export_evidence("thinking-300")
        .coverage_gaps
        .is_empty());
    peer.join().unwrap();
    drop(s2c_tx);
}

#[test]
#[allow(clippy::too_many_lines)]
fn large_callback_approval_near_deadline_never_writes_post_expiry_or_violates_presented_at() {
    use std::time::Instant;
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;

    type SinkRecord = (usize, Option<Instant>, Option<OffsetDateTime>);

    #[derive(Clone, Default)]
    struct TimestampedSink {
        state: Arc<Mutex<SinkRecord>>,
        tx: Option<mpsc::Sender<String>>,
        line_buf: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for TimestampedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !buf.is_empty() {
                let now_inst = Instant::now();
                let now_dt = OffsetDateTime::now_utc();
                let mut st = self.state.lock().unwrap();
                if st.1.is_none() {
                    st.1 = Some(now_inst);
                    st.2 = Some(now_dt);
                }
                st.0 += buf.len();
            }
            if buf.len() < 4096 {
                if let Some(ref tx) = self.tx {
                    let mut lb = self.line_buf.lock().unwrap();
                    for &b in buf {
                        if b == b'\n' {
                            let s = String::from_utf8_lossy(&lb).to_string();
                            lb.clear();
                            let _ = tx.send(s);
                        } else {
                            lb.push(b);
                        }
                    }
                }
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let prompt = "Large callback deadline boundary test";
    // 900 KB payload under the 1 MiB NDJSON frame cap (`MAX_FRAME_BYTES`).
    let heavy_blob = "x".repeat(900_000);
    let budgets = [
        Duration::from_millis(550),
        Duration::from_millis(25),
        Duration::from_millis(12),
        Duration::from_millis(5),
        Duration::from_millis(2),
        Duration::from_micros(500),
    ];

    let mut observed_accepted = 0usize;
    let mut observed_pre_call_live_but_expired = 0usize;

    for (idx, budget) in budgets.into_iter().enumerate() {
        let session_id = format!("sess-large-cb-dl-{idx}");
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let (c2s_tx, c2s_rx) = mpsc::channel();
        let sink_state = Arc::new(Mutex::new((0usize, None, None)));
        let writer = TimestampedSink {
            state: Arc::clone(&sink_state),
            tx: Some(c2s_tx),
            line_buf: Arc::new(Mutex::new(Vec::new())),
        };
        let reader = BufReader::new(ChannelReader {
            rx: s2c_rx,
            buf: Vec::new(),
            pos: 0,
        });
        let cfg = ClaudeClientConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            rpc_timeout: Duration::from_secs(2),
            callback_ttl: Duration::from_millis(600),
            callback_handler_registered: true,
            ..Default::default()
        };
        let client = ClaudeControllerClient::from_stdio_streams(
            sample_attachment(&session_id),
            cfg,
            reader,
            writer,
        )
        .unwrap();

        let turn_uuid = format!("turn-large-cb-{idx}");
        let s2c_peer = s2c_tx.clone();
        let turn_peer = turn_uuid.clone();
        let sess_peer = session_id.clone();
        let peer = std::thread::spawn(move || {
            let _ = c2s_rx.recv().unwrap();
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "command_lifecycle",
                    "command_uuid": turn_peer,
                    "state": "started",
                    "uuid": format!("lc-large-{idx}"),
                    "session_id": sess_peer
                }),
            );
            send_s2c_frame(
                &s2c_peer,
                &serde_json::json!({
                    "type": "user",
                    "uuid": turn_peer,
                    "session_id": sess_peer,
                    "isReplay": true,
                    "message": { "role": "user", "content": prompt }
                }),
            );
        });

        let req = make_start_turn_request(
            &session_id,
            &format!("req-large-{idx}"),
            &format!("claim-large-{idx}"),
            &format!("del-large-{idx}"),
            &turn_uuid,
            prompt,
        );
        assert_eq!(
            client.dispatch(&req, Some(prompt)).outcome,
            OutcomeStatus::Accepted
        );
        peer.join().unwrap();
        *sink_state.lock().unwrap() = (0, None, None);

        send_s2c_frame(
            &s2c_tx,
            &serde_json::json!({
                "type": "control_request",
                "request_id": format!("cb-large-{idx}"),
                "request": {
                    "subtype": "can_use_tool",
                    "tool_name": "Bash",
                    "tool_use_id": format!("toolu_large_{idx}"),
                    "input": {
                        "command": "echo large",
                        "blob": heavy_blob
                    }
                }
            }),
        );

        let mut pending = Vec::new();
        for _ in 0..80 {
            pending = client.pending_callbacks();
            if !pending.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(pending.len(), 1);
        let cb = pending[0].clone();
        let deadline_utc = OffsetDateTime::parse(&cb.deadline_at, &Rfc3339).unwrap();

        loop {
            let now = OffsetDateTime::now_utc();
            if now >= deadline_utc {
                break;
            }
            let remaining = (deadline_utc - now).unsigned_abs();
            if remaining <= budget {
                break;
            }
            let wait = remaining - budget;
            if wait > Duration::from_millis(4) {
                std::thread::sleep(wait - Duration::from_millis(3));
            } else {
                std::hint::spin_loop();
            }
        }

        let call_start_utc = OffsetDateTime::now_utc();
        let ans = client
            .resolve_callback(
                &cb.callback_id,
                Some(GrantDecision::Approve),
                Some(CallbackAuthorizationGrant {
                    grant_id: format!("grant-large-{idx}"),
                    policy_handle: client.attachment().policy_handle.clone(),
                    decision: GrantDecision::Approve,
                }),
            )
            .expect("resolve_callback must succeed cleanly at deadline boundary");

        let (bytes_written, _first_inst, first_utc) = *sink_state.lock().unwrap();
        let presented_utc = OffsetDateTime::parse(&ans.presented_at, &Rfc3339).unwrap();

        match ans.resolution {
            CallbackResolution::LateAnswerRejected => {
                assert_eq!(ans.late_reason, LateReason::DeadlineExpired);
                assert!(!ans.native_io_performed);
                assert_eq!(
                    bytes_written, 0,
                    "expired callback must emit zero wire bytes (budget={budget:?})"
                );
                assert!(first_utc.is_none());
                if call_start_utc <= deadline_utc {
                    observed_pre_call_live_but_expired += 1;
                }
            }
            CallbackResolution::HostApproved => {
                observed_accepted += 1;
                assert_eq!(ans.late_reason, LateReason::None);
                assert!(ans.native_io_performed);
                assert!(bytes_written > 900_000);
                assert!(
                    presented_utc <= deadline_utc,
                    "HostApproved presented_at ({presented_utc}) must never exceed deadline_at ({deadline_utc})"
                );
            }
            other => panic!("unexpected callback resolution: {other:?}"),
        }

        drop(s2c_tx);
    }

    assert!(
        observed_accepted >= 1,
        "at least the 120ms budget case must succeed as HostApproved"
    );
    assert!(
        observed_pre_call_live_but_expired >= 1,
        "at least one tight-budget call starting before deadline_at must expire during serialization with zero wire bytes"
    );
}
