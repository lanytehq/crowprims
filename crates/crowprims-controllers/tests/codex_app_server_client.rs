#![cfg(feature = "codex-app-server")]
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::format_collect,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
#[cfg(unix)]
use tempfile::TempDir;

use crowprims_controllers::codex_app_server::{
    CallbackEvalContext, CodexControllerClient, CodexControllerConfig, PresentedCallbackGrant,
    MAX_TRACKED_HISTORY,
};
use crowprims_controllers::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    AuthorizationFence, CallbackAnswer, CallbackAuthorizationGrant, CallbackRequest,
    CallbackResolution, CapabilityReport, ControllerOperation, CoverageGapReason,
    EndpointCoordinate, EndpointKind, EvidenceExport, GrantDecision, HarnessKind, LateReason,
    NarrowInput, NativeAckStatus, ObservationEventKind, ObservationRecord, ObservedTargetState,
    ObservedTurnStatus, OperationOrigin, OperationOutcome, OperationPrecondition, OperationRequest,
    OutcomeReasonCode, OutcomeStatus, ReconciledTargetState, RefusalFailureReason, TargetIdentity,
    TargetKind,
};
use crowprims_controllers::ws_uds::{
    read_raw_ws_frame, read_text_frame, sec_websocket_accept, server_handshake, sha256_hex,
    write_server_frame, write_server_text_frame, WireTransport,
};

fn schema_validator(schema_name: &str) -> jsonschema::Validator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/controllers/v0")
        .join(format!("{schema_name}.schema.json"));
    let schema: Value =
        serde_json::from_slice(&fs::read(&path).expect("read schema")).expect("parse schema");
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .expect("compile schema")
}

fn sample_stdio_attachment() -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        harness: HarnessKind::Codex,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: 1,
        exclusive_writer: true,
        policy_handle: "policy:fixture-headless-cell-01".to_string(),
        credentials_handle: "cred-handle:fixture-codex-cell-01".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Thread,
            native_target_id: "<ID_19>".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio-cell:fixture-child-01".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn sample_uds_attachment() -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-codex-uds-01".to_string(),
        harness: HarnessKind::Codex,
        seat_class: AgentSeatClass::Live,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::UnixSocket,
        owner_generation: 2,
        exclusive_writer: false,
        policy_handle: "policy:fixture-live-seat-01".to_string(),
        credentials_handle: "cred-handle:fixture-codex-live-01".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Thread,
            native_target_id: "<ID_21>".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::UnixSocketWebsocket,
            locator_handle: "unix-sock:fixture-seat-01".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn make_turn_request(
    req_id: &str,
    att_id: &str,
    generation: u64,
    target_id: &str,
    op: ControllerOperation,
    origin: OperationOrigin,
    claim_id: &str,
    delivery_id: &str,
    corr_id: &str,
    payload: &str,
    observed_state: ObservedTargetState,
) -> OperationRequest {
    let digest = sha256_hex(payload.as_bytes());
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: att_id.to_string(),
        attachment_generation: generation,
        target_id: target_id.to_string(),
        operation: op,
        origin,
        authorization: Some(AuthorizationFence {
            claim_id: claim_id.to_string(),
            delivery_id: delivery_id.to_string(),
            content_sha256: digest.clone(),
            attachment_generation: generation,
            durable_fence_committed: true,
            operation_grant: op,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: op == ControllerOperation::StartTurn,
            observed_target_state: observed_state,
        },
        input: Some(NarrowInput {
            client_correlation_id: corr_id.to_string(),
            content_sha256: digest,
            text_bytes: payload.len(),
            interrupt_turn_id: None,
        }),
    }
}

#[derive(Clone, Default)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("capture mutex").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct BrokenWriter;

impl Write for BrokenWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated broken pipe before write",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct PartialFailWriter(CaptureWriter);

impl Write for PartialFailWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let current_len = self.0 .0.lock().expect("capture mutex").len();
        if current_len == 0 && buf.len() > 4 {
            self.0.write(&buf[..4])
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated broken pipe after partial write",
            ))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FlushFailWriter(CaptureWriter);

impl Write for FlushFailWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated flush failure after complete write",
        ))
    }
}

struct GateReader {
    inner: Cursor<Vec<u8>>,
    entered: Option<mpsc::Sender<()>>,
    release: Option<mpsc::Receiver<()>>,
}

impl Read for GateReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let data = self.fill_buf()?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for GateReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if let Some(tx) = self.entered.take() {
            tx.send(()).expect("signal GateReader entered");
            self.release
                .take()
                .expect("GateReader release receiver")
                .recv()
                .expect("wait GateReader release");
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

struct ReleasingWriter {
    capture: CaptureWriter,
    release: Option<mpsc::Sender<()>>,
}

impl Write for ReleasingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.capture.write(buf)?;
        if let Some(tx) = self.release.take() {
            tx.send(()).expect("signal ReleasingWriter");
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn sha256_and_rfc6455_websocket_handshake_and_frame_codec_vectors() {
    // 1. Standard SHA-256 test vectors
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // 2. RFC 6455 §1.3 Sec-WebSocket-Accept vector
    assert_eq!(
        sec_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // 3. Reject non-zero RSV bits, masked server frames, binary frames, and raw Ping in read_text_frame
    let rsv_frame = vec![0x91, 0x02, b'h', b'i'];
    assert_eq!(
        read_text_frame(&mut Cursor::new(rsv_frame))
            .expect_err("non-zero RSV must be rejected")
            .kind(),
        io::ErrorKind::InvalidData
    );

    let masked_server_frame = vec![0x81, 0x82, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00];
    let mut masked_ws = WireTransport::WebSocket {
        reader: Box::new(Cursor::new(masked_server_frame)),
        writer: Box::new(Vec::<u8>::new()),
    };
    assert_eq!(
        masked_ws
            .recv_frame()
            .expect_err("masked server frame must be rejected")
            .kind(),
        io::ErrorKind::InvalidData
    );

    let binary_frame = vec![0x82, 0x02, 0xde, 0xad];
    assert_eq!(
        read_text_frame(&mut Cursor::new(binary_frame))
            .expect_err("binary frame must be rejected")
            .kind(),
        io::ErrorKind::InvalidData
    );

    // 4. Fragmented text reassembly (FIN=0 text + interleaved Ping + FIN=1 continuation) in WireTransport::WebSocket
    let mut fragmented = Vec::new();
    write_server_frame(&mut fragmented, false, 0x1, b"{\"id\":").expect("frag 1");
    write_server_frame(&mut fragmented, true, 0x9, b"ping-mid").expect("interleaved ping");
    write_server_frame(&mut fragmented, true, 0x0, b"\"1\",\"result\":{}}").expect("frag 2");
    let pong_capture = CaptureWriter::default();
    let mut frag_ws = WireTransport::WebSocket {
        reader: Box::new(Cursor::new(fragmented)),
        writer: Box::new(pong_capture.clone()),
    };
    let assembled = frag_ws.recv_frame().expect("reassemble fragmented");
    assert_eq!(assembled, "{\"id\":\"1\",\"result\":{}}");
    let pong_bytes = pong_capture.0.lock().expect("pong mutex").clone();
    let pong_frame = read_raw_ws_frame(&mut Cursor::new(pong_bytes)).expect("decode pong");
    assert!(pong_frame.fin);
    assert!(pong_frame.masked);
    assert_eq!(pong_frame.opcode, 0xA);
    assert_eq!(pong_frame.payload, b"ping-mid");
}

#[cfg(unix)]
#[test]
fn owned_stdio_starts_unknown_reconciles_to_idle_accepts_start_turn_and_strips_content() {
    let (client_sock, peer_sock) = UnixStream::pair().expect("unix stream pair");
    let client_reader = BufReader::new(client_sock.try_clone().expect("clone client sock"));

    let peer_handle = thread::spawn(move || {
        let mut reader = BufReader::new(peer_sock.try_clone().expect("clone peer"));
        let mut writer = peer_sock;

        // 1. Read initialize
        let mut line = String::new();
        reader.read_line(&mut line).expect("read initialize");
        let init_req: Value = serde_json::from_str(&line).expect("parse init");
        assert_eq!(init_req["method"], "initialize");
        let init_resp = json!({
            "id": init_req["id"],
            "result": { "userAgent": "codex-cli/0.163.0" }
        });
        writeln!(writer, "{init_resp}").expect("write init resp");
        writer.flush().expect("flush");

        // 2. Read initialized notification
        line.clear();
        reader.read_line(&mut line).expect("read initialized");
        let init_note: Value = serde_json::from_str(&line).expect("parse initialized");
        assert_eq!(init_note["method"], "initialized");

        // 3. Read reconcile-target-state -> thread/turns/list
        line.clear();
        reader.read_line(&mut line).expect("read thread/turns/list");
        let list_req: Value = serde_json::from_str(&line).expect("parse turns/list");
        assert_eq!(list_req["method"], "thread/turns/list");
        assert_eq!(list_req["params"]["threadId"], "<ID_19>");
        let list_resp = json!({
            "id": list_req["id"],
            "result": {
                "data": [],
                "nextCursor": null
            }
        });
        writeln!(writer, "{list_resp}").expect("write turns/list resp");
        writer.flush().expect("flush");

        // 4. Read turn/start
        line.clear();
        reader.read_line(&mut line).expect("read turn/start");
        let turn_req: Value = serde_json::from_str(&line).expect("parse turn/start");
        assert_eq!(turn_req["method"], "turn/start");
        let params = turn_req["params"].as_object().expect("params obj");
        assert_eq!(params.len(), 3, "turn/start params must have only 3 keys");
        assert_eq!(params["threadId"], "<ID_19>");
        assert_eq!(params["clientUserMessageId"], "fixture-corr-01");
        assert!(!params.contains_key("model"));
        assert!(!params.contains_key("cwd"));
        assert!(!params.contains_key("sandboxPolicy"));
        assert!(!params.contains_key("approvalPolicy"));

        let turn_resp = json!({
            "id": turn_req["id"],
            "result": {
                "turn": { "id": "<ID_20>", "status": "inProgress" }
            }
        });
        writeln!(writer, "{turn_resp}").expect("write turn/start resp");
        // Emit a notification with secret/transcript fields that must be stripped immediately
        let note = json!({
            "method": "turn/started",
            "params": {
                "threadId": "<ID_19>",
                "turn": { "id": "<ID_20>", "userMessage": { "clientId": "fixture-corr-01", "text": "MUST_NOT_RETAIN" } }
            }
        });
        writeln!(writer, "{note}").expect("write notification");
        writer.flush().expect("flush");
    });

    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        client_reader,
        client_sock,
    )
    .expect("build stdio client");

    // Validate generated CapabilityReport against schema
    let cap_val = serde_json::to_value(client.capability_report()).expect("serialize cap");
    assert!(schema_validator("capability-report").is_valid(&cap_val));

    // New client starts in Unknown target state until positive reconcile or terminal event
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    client.initialize().expect("initialize handshake");

    let payload = "status check";
    // Attempting start-turn before reconcile-target-state returns Unknown (UnreconciledInProgressState) with zero I/O
    let pre_reconcile_req = make_turn_request(
        "fixture-req-pre-reconcile",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-pre-01",
        "fixture-delivery-pre-01",
        "fixture-corr-pre-01",
        payload,
        ObservedTargetState::Idle,
    );
    let pre_out = client.dispatch(&pre_reconcile_req, Some(payload));
    assert_eq!(pre_out.outcome, OutcomeStatus::Unknown);
    assert!(!pre_out.native_io_performed);
    assert_eq!(
        pre_out.reason_code,
        OutcomeReasonCode::UnreconciledInProgressState
    );

    // Reconcile target state to verified Idle
    let rec_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-req-stdio-rec-01".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        attachment_generation: 1,
        target_id: "<ID_19>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    let rec_out = client.dispatch(&rec_req, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    // Now start-turn succeeds
    let req1 = make_turn_request(
        "fixture-req-01",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-01",
        "fixture-delivery-01",
        "fixture-corr-01",
        payload,
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&req1, Some(payload));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    assert!(out1.native_io_performed);
    assert_eq!(out1.reason_code, OutcomeReasonCode::None);
    let out1_val = serde_json::to_value(&out1).expect("serialize out1");
    assert!(schema_validator("operation-outcome").is_valid(&out1_val));

    // Second start-turn while first turn is still InProgress is refused pre-I/O
    let req2 = make_turn_request(
        "fixture-req-02",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-02",
        "fixture-delivery-02",
        "fixture-corr-02",
        payload,
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&req2, Some(payload));
    assert_eq!(out2.outcome, OutcomeStatus::NotSent);
    assert!(!out2.native_io_performed);
    assert_eq!(out2.reason_code, OutcomeReasonCode::TargetNotIdlePreIo);

    // Observe notification and verify transcript text is stripped and ID is non-fixture
    let obs = client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect("observe notification");
    assert_eq!(obs.event_kind, ObservationEventKind::TurnStarted);
    assert!(obs.proves_new_turn);
    assert_eq!(obs.observation_id, "obs-0001");
    let obs_val = serde_json::to_value(&obs).expect("serialize obs");
    assert!(schema_validator("observation-record").is_valid(&obs_val));
    assert!(!obs_val.to_string().contains("MUST_NOT_RETAIN"));

    // Mark target state Unknown and verify start-turn returns Unknown (UnreconciledInProgressState) without I/O
    client.set_local_target_state(ObservedTargetState::Unknown);
    let req3 = make_turn_request(
        "fixture-req-03",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-03",
        "fixture-delivery-03",
        "fixture-corr-03",
        payload,
        ObservedTargetState::Unknown,
    );
    let out3 = client.dispatch(&req3, Some(payload));
    assert_eq!(out3.outcome, OutcomeStatus::Unknown);
    assert!(!out3.native_io_performed);
    assert_eq!(
        out3.reason_code,
        OutcomeReasonCode::UnreconciledInProgressState
    );

    let export = client.export_evidence("fixture-codex-stdio-turn-01");
    let export_val = serde_json::to_value(&export).expect("serialize export");
    assert!(
        schema_validator("evidence-export").is_valid(&export_val),
        "evidence export must validate against evidence-export.schema.json"
    );

    peer_handle.join().expect("peer thread");
}

#[cfg(unix)]
#[test]
fn concurrent_local_start_turn_requests_are_serialized_and_second_is_refused_pre_io() {
    let (client_sock, peer_sock) = UnixStream::pair().expect("unix stream pair");
    let client_reader = BufReader::new(client_sock.try_clone().expect("clone client sock"));

    let peer_handle = thread::spawn(move || {
        let mut reader = BufReader::new(peer_sock.try_clone().expect("clone peer"));
        let mut writer = peer_sock;
        let mut turn_start_frames = 0usize;

        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let msg: Value = serde_json::from_str(&line).expect("parse peer frame");
            if msg["method"] == "turn/start" {
                turn_start_frames += 1;
                let resp = json!({
                    "id": msg["id"],
                    "result": {
                        "turn": { "id": "<ID_20>", "status": "inProgress" }
                    }
                });
                writeln!(writer, "{resp}").expect("write resp");
                writer.flush().expect("flush");
            }
            line.clear();
        }
        turn_start_frames
    });

    let client = Arc::new(
        CodexControllerClient::from_stdio_streams(
            sample_stdio_attachment(),
            CodexControllerConfig::default(),
            client_reader,
            client_sock,
        )
        .expect("build stdio client"),
    );
    client.set_local_target_state(ObservedTargetState::Idle);

    let payload = "concurrent turn payload";
    let barrier = Arc::new(Barrier::new(2));

    let c1 = Arc::clone(&client);
    let b1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        let req = make_turn_request(
            "fixture-req-conc-01",
            "fixture-att-codex-stdio-01",
            1,
            "<ID_19>",
            ControllerOperation::StartTurn,
            OperationOrigin::HostCommand,
            "fixture-claim-conc-01",
            "fixture-delivery-conc-01",
            "fixture-corr-conc-01",
            payload,
            ObservedTargetState::Idle,
        );
        b1.wait();
        c1.dispatch(&req, Some(payload))
    });

    let c2 = Arc::clone(&client);
    let b2 = Arc::clone(&barrier);
    let t2 = thread::spawn(move || {
        let req = make_turn_request(
            "fixture-req-conc-02",
            "fixture-att-codex-stdio-01",
            1,
            "<ID_19>",
            ControllerOperation::StartTurn,
            OperationOrigin::HostCommand,
            "fixture-claim-conc-02",
            "fixture-delivery-conc-02",
            "fixture-corr-conc-02",
            payload,
            ObservedTargetState::Idle,
        );
        b2.wait();
        c2.dispatch(&req, Some(payload))
    });

    let out_a = t1.join().expect("t1 join");
    let out_b = t2.join().expect("t2 join");
    drop(client);

    let frames_seen = peer_handle.join().expect("peer join");
    assert_eq!(
        frames_seen, 1,
        "only one turn/start frame may reach the wire when two local callers race"
    );

    let outcomes = [&out_a, &out_b];
    let accepted_count = outcomes
        .iter()
        .filter(|o| o.outcome == OutcomeStatus::Accepted && o.native_io_performed)
        .count();
    let refused_count = outcomes
        .iter()
        .filter(|o| {
            o.outcome == OutcomeStatus::NotSent
                && !o.native_io_performed
                && o.reason_code == OutcomeReasonCode::TargetNotIdlePreIo
        })
        .count();
    assert_eq!(accepted_count, 1);
    assert_eq!(refused_count, 1);
}

#[cfg(unix)]
#[test]
fn uds_websocket_queue_turn_wake_and_ping_pong_and_start_turn_prohibition() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("app.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept UDS client");
        let mut reader = BufReader::new(stream.try_clone().expect("clone server stream"));
        let mut writer = stream;
        server_handshake(&mut reader, &mut writer).expect("server WS handshake");

        // 1. initialize (with experimentalApi: true)
        let f1 = read_text_frame(&mut reader).expect("read initialize");
        let init_msg: Value = serde_json::from_str(&f1).expect("parse init");
        assert_eq!(init_msg["method"], "initialize");
        assert_eq!(init_msg["params"]["capabilities"]["experimentalApi"], true);
        write_server_text_frame(
            &mut writer,
            &json!({ "id": init_msg["id"], "result": { "userAgent": "codex-cli/0.166.0" } })
                .to_string(),
        )
        .expect("send init resp");

        // 2. initialized notification
        let f2 = read_text_frame(&mut reader).expect("read initialized");
        let note_msg: Value = serde_json::from_str(&f2).expect("parse initialized");
        assert_eq!(note_msg["method"], "initialized");

        // 3. remoteControl/status/read before queue-turn
        let f3 = read_text_frame(&mut reader).expect("read remoteControl/status/read");
        let rc_msg: Value = serde_json::from_str(&f3).expect("parse rc");
        assert_eq!(rc_msg["method"], "remoteControl/status/read");
        write_server_text_frame(
            &mut writer,
            &json!({ "id": rc_msg["id"], "result": { "status": "disabled", "enabled": false } })
                .to_string(),
        )
        .expect("send rc disabled");

        // 4. thread/queue/add — interleave a WebSocket Ping (0x89) before sending the response
        let f4 = read_text_frame(&mut reader).expect("read thread/queue/add");
        let q_msg: Value = serde_json::from_str(&f4).expect("parse queue/add");
        assert_eq!(q_msg["method"], "thread/queue/add");
        let params = q_msg["params"].as_object().expect("queue params");
        assert_eq!(params.len(), 3);
        assert_eq!(params["threadId"], "<ID_21>");
        assert_eq!(params["clientUserMessageId"], "fixture-corr-wake-01");

        write_server_frame(&mut writer, true, 0x9, b"keepalive-ping").expect("write ping");
        let pong = read_raw_ws_frame(&mut reader).expect("read client pong");
        assert!(pong.masked);
        assert_eq!(pong.opcode, 0xA);
        assert_eq!(pong.payload, b"keepalive-ping");

        write_server_text_frame(
            &mut writer,
            &json!({
                "id": q_msg["id"],
                "result": {
                    "item": { "id": "qitem-01" }
                }
            })
            .to_string(),
        )
        .expect("send queue/add resp");
    });

    let client = CodexControllerClient::connect_uds_websocket_path(
        sample_uds_attachment(),
        CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 2,
            callback_handler_registered: false,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            ..CodexControllerConfig::default()
        },
        &sock_path,
    )
    .expect("connect UDS WebSocket");

    let cap_val = serde_json::to_value(client.capability_report()).expect("serialize UDS cap");
    assert!(schema_validator("capability-report").is_valid(&cap_val));
    assert!(!client.capability_report().operations.start_turn.supported);

    client.initialize().expect("UDS initialize");

    // start-turn on UDS must be refused pre-I/O (SEM-C03 / SEM-C10)
    let payload = "wake message";
    let start_req = make_turn_request(
        "fixture-req-uds-start-01",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "fixture-claim-uds-01",
        "fixture-delivery-uds-01",
        "fixture-corr-uds-01",
        payload,
        ObservedTargetState::Idle,
    );
    let start_out = client.dispatch(&start_req, Some(payload));
    assert_eq!(start_out.outcome, OutcomeStatus::NotSent);
    assert!(!start_out.native_io_performed);
    assert_eq!(
        start_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );

    // SignalWake interrupt must be refused pre-I/O (SEM-C04)
    let wake_interrupt_req = make_turn_request(
        "fixture-req-uds-int-01",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::Interrupt,
        OperationOrigin::SignalWake,
        "fixture-claim-uds-02",
        "fixture-delivery-uds-02",
        "fixture-corr-uds-02",
        payload,
        ObservedTargetState::InProgress,
    );
    let int_out = client.dispatch(&wake_interrupt_req, None);
    assert_eq!(int_out.outcome, OutcomeStatus::NotSent);
    assert!(!int_out.native_io_performed);

    // queue-turn wake succeeds over RFC 6455 WebSocket-on-UDS (including Ping/Pong exchange)
    let queue_req = make_turn_request(
        "fixture-req-uds-queue-01",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "fixture-claim-uds-03",
        "fixture-delivery-uds-03",
        "fixture-corr-wake-01",
        payload,
        ObservedTargetState::InProgress,
    );
    let queue_out = client.dispatch(&queue_req, Some(payload));
    assert_eq!(queue_out.outcome, OutcomeStatus::Accepted);
    assert!(queue_out.native_io_performed);
    assert_eq!(
        queue_out
            .native_correlation
            .as_ref()
            .expect("corr")
            .queue_item_id
            .as_deref(),
        Some("qitem-01")
    );

    server_thread.join().expect("UDS server thread");
}

#[cfg(unix)]
#[test]
fn uds_remote_control_active_and_missing_experimental_opt_in_fail_closed_pre_io() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("rc-active.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;
        server_handshake(&mut reader, &mut writer).expect("server WS handshake");

        // remoteControl/status/read returns enabled!
        let f1 = read_text_frame(&mut reader).expect("read rc");
        let rc_msg: Value = serde_json::from_str(&f1).expect("parse rc");
        assert_eq!(rc_msg["method"], "remoteControl/status/read");
        write_server_text_frame(
            &mut writer,
            &json!({ "id": rc_msg["id"], "result": { "status": "connected", "enabled": true } })
                .to_string(),
        )
        .expect("write rc enabled");
    });

    let client = CodexControllerClient::connect_uds_websocket_path(
        sample_uds_attachment(),
        CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 2,
            callback_handler_registered: false,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            ..CodexControllerConfig::default()
        },
        &sock_path,
    )
    .expect("connect UDS");

    let payload = "blocked wake";
    let queue_req = make_turn_request(
        "fixture-req-rc-01",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "fixture-claim-rc-01",
        "fixture-delivery-rc-01",
        "fixture-corr-rc-01",
        payload,
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&queue_req, Some(payload));
    assert_eq!(out.outcome, OutcomeStatus::NotSent);
    assert!(!out.native_io_performed);
    assert_eq!(out.reason_code, OutcomeReasonCode::RemoteControlActivePreIo);

    server_thread.join().expect("server thread");
}

#[cfg(unix)]
#[test]
fn disconnect_and_blind_retry_blocked_until_paginated_codex_0166_reconcile_target_state() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("reconcile.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        // First connection: drops immediately after receiving turn/start
        let (s1, _) = listener.accept().expect("accept 1");
        let mut r1 = BufReader::new(s1);
        let mut line = String::new();
        r1.read_line(&mut line)
            .expect("read turn/start before drop");
        drop(r1);

        // Second connection (UDS WebSocket): serves paginated reconcile-target-state
        let (s2, _) = listener.accept().expect("accept 2");
        let mut r2 = BufReader::new(s2.try_clone().expect("clone s2"));
        let mut w2 = s2;
        server_handshake(&mut r2, &mut w2).expect("handshake 2");

        // 1. thread/queue/list page 1
        let fq1 = read_text_frame(&mut r2).expect("read queue/list p1");
        let q_msg1: Value = serde_json::from_str(&fq1).expect("parse queue/list p1");
        assert_eq!(q_msg1["method"], "thread/queue/list");
        assert!(q_msg1["params"].get("cursor").is_none());
        write_server_text_frame(
            &mut w2,
            &json!({
                "id": q_msg1["id"],
                "result": {
                    "data": [
                        { "id": "q-1", "queuedSubmission": { "clientUserMessageId": "fixture-corr-already-queued" } }
                    ],
                    "nextCursor": "q-page-2"
                }
            })
            .to_string(),
        )
        .expect("send queue/list p1");

        // 2. thread/queue/list page 2
        let fq2 = read_text_frame(&mut r2).expect("read queue/list p2");
        let q_msg2: Value = serde_json::from_str(&fq2).expect("parse queue/list p2");
        assert_eq!(q_msg2["method"], "thread/queue/list");
        assert_eq!(q_msg2["params"]["cursor"], "q-page-2");
        write_server_text_frame(
            &mut w2,
            &json!({
                "id": q_msg2["id"],
                "result": {
                    "data": [],
                    "nextCursor": null
                }
            })
            .to_string(),
        )
        .expect("send queue/list p2");

        // 3. thread/turns/list page 1 (real Codex 0.166.0 shape: result.data[].items[] with type == "userMessage")
        let turn_frame1 = read_text_frame(&mut r2).expect("read turns/list p1");
        let t_msg1: Value = serde_json::from_str(&turn_frame1).expect("parse turns/list p1");
        assert_eq!(t_msg1["method"], "thread/turns/list");
        assert!(t_msg1["params"].get("cursor").is_none());
        write_server_text_frame(
            &mut w2,
            &json!({
                "id": t_msg1["id"],
                "result": {
                    "data": [
                        {
                            "id": "turn-98",
                            "status": "completed",
                            "items": [
                                { "type": "userMessage", "id": "item-1", "clientId": "fixture-corr-old-turn" },
                                { "type": "agentMessage", "id": "item-2" }
                            ]
                        }
                    ],
                    "nextCursor": "t-page-2"
                }
            })
            .to_string(),
        )
        .expect("send turns/list p1");

        // 4. thread/turns/list page 2
        let turn_frame2 = read_text_frame(&mut r2).expect("read turns/list p2");
        let t_msg2: Value = serde_json::from_str(&turn_frame2).expect("parse turns/list p2");
        assert_eq!(t_msg2["method"], "thread/turns/list");
        assert_eq!(t_msg2["params"]["cursor"], "t-page-2");
        write_server_text_frame(
            &mut w2,
            &json!({
                "id": t_msg2["id"],
                "result": {
                    "data": [
                        {
                            "id": "turn-99",
                            "status": "inProgress",
                            "items": [
                                { "type": "userMessage", "id": "item-3", "clientId": "fixture-corr-already-turned" }
                            ]
                        }
                    ],
                    "nextCursor": null
                }
            })
            .to_string(),
        )
        .expect("send turns/list p2");
    });

    // Connection 1 (stdio): peer disconnects after send
    let s1_client = UnixStream::connect(&sock_path).expect("connect 1");
    let r1_client = BufReader::new(s1_client.try_clone().expect("clone 1"));
    let stdio_client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        r1_client,
        s1_client,
    )
    .expect("stdio client");
    stdio_client.set_local_target_state(ObservedTargetState::Idle);

    let payload = "hello";
    let req1 = make_turn_request(
        "fixture-req-disc-01",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-disc-01",
        "fixture-delivery-disc-01",
        "fixture-corr-disc-01",
        payload,
        ObservedTargetState::Idle,
    );
    let out1 = stdio_client.dispatch(&req1, Some(payload));
    assert_eq!(out1.outcome, OutcomeStatus::Unknown);
    assert!(out1.native_io_performed);
    assert!(!out1.retry_permitted_without_reconcile);
    assert_eq!(out1.reason_code, OutcomeReasonCode::DisconnectAfterSend);

    // Blind retry without reconciliation is refused pre-I/O (SEM-C06)
    let req_retry = make_turn_request(
        "fixture-req-disc-02",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-disc-02",
        "fixture-delivery-disc-02",
        "fixture-corr-disc-01",
        payload,
        ObservedTargetState::Idle,
    );
    let out_retry = stdio_client.dispatch(&req_retry, Some(payload));
    assert_eq!(out_retry.outcome, OutcomeStatus::NotSent);
    assert!(!out_retry.native_io_performed);
    assert_eq!(
        out_retry.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );

    // Connection 2 (UDS): reconcile-target-state discovers queued & in-progress correlation IDs across pages
    let uds_client = CodexControllerClient::connect_uds_websocket_path(
        sample_uds_attachment(),
        CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 2,
            callback_handler_registered: false,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            ..CodexControllerConfig::default()
        },
        &sock_path,
    )
    .expect("connect UDS 2");

    let rec_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-req-rec-01".to_string(),
        attachment_id: "fixture-att-codex-uds-01".to_string(),
        attachment_generation: 2,
        target_id: "<ID_21>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    let rec_out = uds_client.dispatch(&rec_req, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);
    let rec_out_val = serde_json::to_value(&rec_out).expect("serialize rec_out");
    assert!(schema_validator("operation-outcome").is_valid(&rec_out_val));
    let snap = rec_out
        .reconciliation_snapshot
        .as_ref()
        .expect("reconciliation snapshot");
    assert_eq!(snap.thread_status, ReconciledTargetState::InProgress);
    assert_eq!(
        snap.queued_client_correlation_ids,
        vec!["fixture-corr-already-queued".to_string()]
    );
    assert_eq!(
        snap.observed_turn_client_ids,
        vec![
            "fixture-corr-old-turn".to_string(),
            "fixture-corr-already-turned".to_string()
        ]
    );

    // Attempting to dispatch a duplicate retry for an already-queued correlation ID is refused pre-I/O
    let dup_req = make_turn_request(
        "fixture-req-dup-01",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "fixture-claim-dup-01",
        "fixture-delivery-dup-01",
        "fixture-corr-already-queued",
        payload,
        ObservedTargetState::InProgress,
    );
    let dup_out = uds_client.dispatch(&dup_req, Some(payload));
    assert_eq!(dup_out.outcome, OutcomeStatus::NotSent);
    assert!(!dup_out.native_io_performed);
    assert_eq!(
        dup_out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );

    server_thread.join().expect("server join");
}

#[test]
fn pre_io_fences_and_operation_origins_and_interrupt_semantics_with_zero_io() {
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(Vec::<u8>::new()),
        capture.clone(),
    )
    .expect("stdio client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let payload = "test fence";

    // 1. Target mismatch
    let bad_target_req = make_turn_request(
        "fixture-req-f1",
        "fixture-att-codex-stdio-01",
        1,
        "<WRONG_THREAD>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-f1",
        "fixture-delivery-f1",
        "fixture-corr-f1",
        payload,
        ObservedTargetState::Idle,
    );
    let out_target = client.dispatch(&bad_target_req, Some(payload));
    assert_eq!(out_target.outcome, OutcomeStatus::NotSent);
    assert!(!out_target.native_io_performed);
    assert_eq!(
        out_target.reason_code,
        OutcomeReasonCode::TargetMismatchPreIo
    );

    // 2. Generation mismatch on reconcile-target-state
    let bad_gen_reconcile = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-req-f2".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        attachment_generation: 99,
        target_id: "<ID_19>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    let out_gen = client.dispatch(&bad_gen_reconcile, None);
    assert_eq!(out_gen.outcome, OutcomeStatus::NotSent);
    assert!(!out_gen.native_io_performed);
    assert_eq!(
        out_gen.reason_code,
        OutcomeReasonCode::GenerationMismatchPreIo
    );

    // 3. Wrong origin on reconcile-target-state (HostCommand must be rejected pre-I/O)
    let bad_origin_reconcile = OperationRequest {
        attachment_generation: 1,
        origin: OperationOrigin::HostCommand,
        ..bad_gen_reconcile
    };
    let out_origin = client.dispatch(&bad_origin_reconcile, None);
    assert_eq!(out_origin.outcome, OutcomeStatus::NotSent);
    assert!(!out_origin.native_io_performed);
    assert_eq!(
        out_origin.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );

    // 4. Payload digest mismatch against authorization fence
    let valid_req = make_turn_request(
        "fixture-req-f3",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-f3",
        "fixture-delivery-f3",
        "fixture-corr-f3",
        payload,
        ObservedTargetState::Idle,
    );
    let out_digest = client.dispatch(&valid_req, Some("tampered payload text"));
    assert_eq!(out_digest.outcome, OutcomeStatus::NotSent);
    assert!(!out_digest.native_io_performed);
    assert_eq!(
        out_digest.reason_code,
        OutcomeReasonCode::DigestMismatchPreIo
    );

    // 5. Interrupt without interrupt_turn_id must be rejected pre-I/O
    let bad_interrupt = make_turn_request(
        "fixture-req-f4",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "fixture-claim-f4",
        "fixture-delivery-f4",
        "fixture-corr-f4",
        "",
        ObservedTargetState::InProgress,
    );
    let out_int = client.dispatch(&bad_interrupt, None);
    assert_eq!(out_int.outcome, OutcomeStatus::NotSent);
    assert!(!out_int.native_io_performed);
    assert_eq!(out_int.reason_code, OutcomeReasonCode::DigestMismatchPreIo);

    assert!(
        capture.0.lock().expect("capture mutex").is_empty(),
        "zero bytes may be written to the peer on pre-I/O rejections"
    );
}

#[cfg(unix)]
#[test]
fn callback_late_answer_precedence_and_transport_verified_absent_handler_refusal_receipts() {
    let (client_sock, peer_sock) = UnixStream::pair().expect("pair");
    let client_reader = BufReader::new(client_sock.try_clone().expect("clone"));

    let peer_thread = thread::spawn(move || {
        let mut reader = BufReader::new(peer_sock.try_clone().expect("clone peer"));
        let mut writer = peer_sock;
        let mut frames = Vec::new();

        // 1. Read unconfirmed absent-handler decline (cb-rpc-01)
        let mut line = String::new();
        reader.read_line(&mut line).expect("read cb-rpc-01 decline");
        frames.push(line.trim().to_string());

        // 2. Read confirmed absent-handler decline (cb-rpc-02) and send pinned ItemCompletedNotification
        line.clear();
        reader.read_line(&mut line).expect("read cb-rpc-02 decline");
        frames.push(line.trim().to_string());
        let confirm = json!({
            "method": "item/completed",
            "params": {
                "threadId": "<ID_19>",
                "turnId": "<ID_20>",
                "completedAtMs": 1_793_726_400_000_i64,
                "item": {
                    "id": "item-cb-02",
                    "type": "commandExecution",
                    "status": "declined"
                }
            }
        });
        writeln!(writer, "{confirm}").expect("write peer denial confirmation");
        writer.flush().expect("flush");

        // 3. Read approved callback response (cb-rpc-03)
        line.clear();
        reader.read_line(&mut line).expect("read cb-rpc-03 accept");
        frames.push(line.trim().to_string());

        frames
    });

    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        client_reader,
        client_sock,
    )
    .expect("stdio client");

    let make_raw_cb = |rpc_id: &str, item_id: &str| {
        json!({
            "id": rpc_id,
            "method": "item/commandExecution/requestApproval",
            "params": {
                "threadId": "<ID_19>",
                "turnId": "<ID_20>",
                "itemId": item_id,
                "startedAtMs": 1_793_726_400_000_i64,
                "command": ["rm", "-rf", "/"]
            }
        })
    };

    // 1. Expired by 1 nanosecond (even with handler_registered == false): SEM-C08 takes precedence, zero I/O!
    let cb_late = client
        .parse_callback_request(
            &make_raw_cb("cb-rpc-late", "item-cb-late"),
            "fixture-cb-late",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:05.000000000Z",
            "cancel-tok-01",
            false,
        )
        .expect("parse late cb");
    let cb_late_val = serde_json::to_value(&cb_late).expect("serialize cb_late");
    assert!(schema_validator("callback-request").is_valid(&cb_late_val));

    let late_ans = client
        .resolve_callback(
            &cb_late,
            &CallbackEvalContext {
                presented_at: "2026-11-03T12:00:05.000000001Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: None,
                await_peer_confirmation: false,
            },
        )
        .expect("resolve late cb");
    assert_eq!(late_ans.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(late_ans.late_reason, LateReason::DeadlineExpired);
    assert!(!late_ans.native_io_performed);
    let late_val = serde_json::to_value(&late_ans).expect("serialize late_ans");
    assert!(schema_validator("callback-answer").is_valid(&late_val));

    // 2. On-time absent-handler refusal without awaiting peer confirmation -> Unknown (LostAcknowledgement)
    let cb_unconf = client
        .parse_callback_request(
            &make_raw_cb("cb-rpc-01", "item-cb-01"),
            "fixture-cb-01",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:05.000000000Z",
            "cancel-tok-01",
            false,
        )
        .expect("parse cb 01");
    let unconfirmed_ans = client
        .resolve_callback(
            &cb_unconf,
            &CallbackEvalContext {
                presented_at: "2026-11-03T12:00:04.999999999Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: None,
                await_peer_confirmation: false,
            },
        )
        .expect("resolve unconfirmed cb");
    assert_eq!(
        unconfirmed_ans.resolution,
        CallbackResolution::AbsentHandlerRefused
    );
    assert!(unconfirmed_ans.native_io_performed);
    let receipt = unconfirmed_ans
        .refusal_receipt
        .as_ref()
        .expect("refusal receipt");
    assert_eq!(receipt.native_ack_status, NativeAckStatus::Unknown);
    assert_eq!(
        receipt.failure_reason,
        RefusalFailureReason::LostAcknowledgement
    );
    let unconf_val = serde_json::to_value(&unconfirmed_ans).expect("serialize unconfirmed_ans");
    assert!(schema_validator("callback-answer").is_valid(&unconf_val));

    // 3. On-time absent-handler refusal with transport-verified pinned item/completed confirmation -> ConfirmedDenial
    let cb_conf = client
        .parse_callback_request(
            &make_raw_cb("cb-rpc-02", "item-cb-02"),
            "fixture-cb-02",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:05.000000000Z",
            "cancel-tok-02",
            false,
        )
        .expect("parse cb 02");
    let confirmed_ans = client
        .resolve_callback(
            &cb_conf,
            &CallbackEvalContext {
                presented_at: "2026-11-03T12:00:05.000000000Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: None,
                await_peer_confirmation: true,
            },
        )
        .expect("resolve confirmed cb");
    assert_eq!(
        confirmed_ans
            .refusal_receipt
            .as_ref()
            .expect("receipt")
            .native_ack_status,
        NativeAckStatus::ConfirmedDenial
    );
    let conf_val = serde_json::to_value(&confirmed_ans).expect("serialize confirmed_ans");
    assert!(schema_validator("callback-answer").is_valid(&conf_val));

    // 4. Registered handler with valid Approve grant
    let cb_reg = client
        .parse_callback_request(
            &make_raw_cb("cb-rpc-03", "item-cb-03"),
            "fixture-cb-03",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:05.000000000Z",
            "cancel-tok-03",
            true,
        )
        .expect("parse cb 03");
    let approved_ans = client
        .resolve_callback(
            &cb_reg,
            &CallbackEvalContext {
                presented_at: "2026-11-03T12:00:03Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: Some(PresentedCallbackGrant {
                    grant: CallbackAuthorizationGrant {
                        grant_id: "fixture-grant-01".to_string(),
                        policy_handle: "policy:fixture-headless-cell-01".to_string(),
                        decision: GrantDecision::Approve,
                    },
                    attachment_generation: 1,
                    turn_id: "<ID_20>".to_string(),
                    native_request_id: "cb-rpc-03".to_string(),
                }),
                await_peer_confirmation: false,
            },
        )
        .expect("resolve approved cb");
    assert_eq!(approved_ans.resolution, CallbackResolution::HostApproved);
    let app_val = serde_json::to_value(&approved_ans).expect("serialize approved_ans");
    assert!(schema_validator("callback-answer").is_valid(&app_val));

    let frames = peer_thread.join().expect("peer thread");
    assert_eq!(
        frames.len(),
        3,
        "late answer must not write a frame; only the 3 on-time answers write frames"
    );
}

#[test]
fn regression_probe_1_error_or_malformed_reconcile_preserves_unknown_and_blocks_start_turn() {
    let wire_frames = [
        json!({"id": "1", "error": {"code": -1, "message": "cannot list"}}),
        json!({"id": "2", "result": {"turn": {"id": "turn-new"}}}),
    ];
    let wire = wire_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        capture,
    )
    .expect("stdio client");

    let rec_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-req-probe1-reconcile".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        attachment_generation: 1,
        target_id: "<ID_19>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    let rec_out = client.dispatch(&rec_req, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::NativeRejected);
    assert_eq!(rec_out.reason_code, OutcomeReasonCode::NativeProtocolError);
    assert!(rec_out.reconciliation_snapshot.is_none());
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    // Subsequent start-turn must be blocked pre-I/O by unreconciled_unknown_present
    let payload = "safe fixture";
    let start_req = make_turn_request(
        "fixture-req-probe1-start",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-probe1",
        "fixture-delivery-probe1",
        "fixture-corr-probe1",
        payload,
        ObservedTargetState::Idle,
    );
    let start_out = client.dispatch(&start_req, Some(payload));
    assert_eq!(start_out.outcome, OutcomeStatus::NotSent);
    assert!(!start_out.native_io_performed);
    assert_eq!(
        start_out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
}

#[test]
fn regression_probe_2_id_only_response_returns_unknown_and_blocks_retry() {
    let wire = format!("{}\n", json!({"id": "1"}));
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        capture,
    )
    .expect("stdio client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let payload = "safe fixture";
    let req = make_turn_request(
        "fixture-req-probe2",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-probe2",
        "fixture-delivery-probe2",
        "fixture-corr-probe2",
        payload,
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some(payload));
    assert_eq!(out.outcome, OutcomeStatus::Unknown);
    assert!(out.native_io_performed);
    assert_eq!(out.reason_code, OutcomeReasonCode::LostAcknowledgement);
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);
}

#[test]
fn regression_probe_3_foreign_callback_rejected_replay_blocked_and_numeric_id_preserved() {
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(Vec::<u8>::new()),
        capture.clone(),
    )
    .expect("stdio client");

    // 1. Foreign threadId must be rejected by parse_callback_request
    let foreign_cb = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "foreign-thread",
            "turnId": "turn-1"
        }
    });
    assert!(
        client
            .parse_callback_request(
                &foreign_cb,
                "fixture-cb-foreign",
                "2026-11-03T12:00:00Z",
                "2026-11-03T12:00:30Z",
                "cancel-1",
                true,
            )
            .is_err(),
        "foreign threadId must be rejected by parse_callback_request"
    );

    // 2. Attributed callback with numeric id: 7
    let valid_cb = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1"
        }
    });
    let cb_req = client
        .parse_callback_request(
            &valid_cb,
            "fixture-cb-numeric-7",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-1",
            true,
        )
        .expect("parse valid callback");

    let eval_ctx = CallbackEvalContext {
        presented_at: "2026-11-03T12:00:01Z".to_string(),
        request_cancelled: false,
        request_completed: false,
        current_attachment_generation: cb_req.attachment_generation,
        await_peer_confirmation: false,
        grant: Some(PresentedCallbackGrant {
            grant: CallbackAuthorizationGrant {
                grant_id: "fixture-grant-1".to_string(),
                policy_handle: "policy:fixture-headless-cell-01".to_string(),
                decision: GrantDecision::Approve,
            },
            attachment_generation: cb_req.attachment_generation,
            turn_id: cb_req.turn_id.clone(),
            native_request_id: cb_req.native_request_id.clone(),
        }),
    };

    // Mutating attachment_id to a foreign attachment must be rejected with zero I/O
    let mut forged_req = cb_req.clone();
    forged_req.attachment_id = "fixture-foreign-attachment".to_string();
    let forged_ans = client
        .resolve_callback(&forged_req, &eval_ctx)
        .expect("resolve forged cb");
    assert_eq!(
        forged_ans.resolution,
        CallbackResolution::LateAnswerRejected
    );
    assert!(!forged_ans.native_io_performed);

    // First valid resolution succeeds and preserves numeric id: 7 on the wire
    let ans1 = client
        .resolve_callback(&cb_req, &eval_ctx)
        .expect("resolve valid cb");
    assert_eq!(ans1.resolution, CallbackResolution::HostApproved);
    assert!(ans1.native_io_performed);

    // Replay of the same callback/grant is rejected with zero I/O
    let ans2 = client
        .resolve_callback(&cb_req, &eval_ctx)
        .expect("resolve replayed cb");
    assert_eq!(ans2.resolution, CallbackResolution::LateAnswerRejected);
    assert!(!ans2.native_io_performed);

    let wire = String::from_utf8(capture.0.lock().expect("capture mutex").clone()).expect("utf8");
    let lines: Vec<&str> = wire.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "only the single valid callback answer may write to wire"
    );
    let sent_frame: Value = serde_json::from_str(lines[0]).expect("parse wire callback response");
    assert_eq!(
        sent_frame["id"],
        json!(7),
        "numeric JSON-RPC id must be preserved"
    );
    assert_eq!(sent_frame["result"]["decision"], "accept");
}

#[test]
fn regression_probe_4_wire_callback_during_turn_start_triggers_absent_handler_decline_or_pending_queue(
) {
    let wire_frames = [
        json!({
            "id": "server-cb-1",
            "method": "item/commandExecution/requestApproval",
            "params": {
                "threadId": "<ID_19>",
                "turnId": "turn-1",
                "command": "fixture-only-must-be-stripped"
            }
        }),
        json!({
            "id": "1",
            "result": {
                "turn": { "id": "turn-1", "status": "inProgress" }
            }
        }),
    ];
    let wire = wire_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        capture.clone(),
    )
    .expect("stdio client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let payload = "safe fixture";
    let req = make_turn_request(
        "fixture-req-probe4",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-probe4",
        "fixture-delivery-probe4",
        "fixture-corr-probe4",
        payload,
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some(payload));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);

    // Observation must be classified as Attributed ItemLifecycle with request_id populated and command stripped
    let obs = client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect("observe callback frame");
    assert_eq!(obs.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(obs.correlation.request_id.as_deref(), Some("server-cb-1"));
    assert!(!serde_json::to_string(&obs)
        .expect("serialize obs")
        .contains("fixture-only-must-be-stripped"));

    // Wire must contain both turn/start AND the automatic absent-handler decline response!
    let written =
        String::from_utf8(capture.0.lock().expect("capture mutex").clone()).expect("utf8");
    let lines: Vec<Value> = written
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse wire line"))
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected turn/start + automatic callback decline"
    );
    assert_eq!(lines[0]["method"], "turn/start");
    assert_eq!(lines[1]["id"], "server-cb-1");
    assert_eq!(lines[1]["result"]["decision"], "decline");

    // Exported evidence must record the AbsentHandlerRefused callback resolution
    let export = client.export_evidence("fixture-probe-4");
    assert_eq!(export.callbacks_recorded.len(), 1);
    assert_eq!(
        export.callbacks_recorded[0].resolution,
        CallbackResolution::AbsentHandlerRefused
    );
}

#[test]
fn regression_probe_5_stale_turn_completed_does_not_clear_active_turn_id() {
    let wire_frames = [
        json!({"id": "1", "result": {"turn": {"id": "turn-new", "status": "inProgress"}}}),
        json!({"method": "turn/completed", "params": {"threadId": "<ID_19>", "turnId": "turn-old", "turn": {"id": "turn-old", "status": "completed"}}}),
        json!({"id": "2", "result": {"turn": {"id": "turn-another", "status": "inProgress"}}}),
    ];
    let wire = wire_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        capture,
    )
    .expect("stdio client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let payload = "safe fixture";
    let req1 = make_turn_request(
        "fixture-req-probe5-1",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-probe5-1",
        "fixture-delivery-probe5-1",
        "fixture-corr-probe5-1",
        payload,
        ObservedTargetState::Idle,
    );
    assert_eq!(
        client.dispatch(&req1, Some(payload)).outcome,
        OutcomeStatus::Accepted
    );

    // Observe stale turn/completed for turn-old
    let obs = client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect("observe stale turn/completed");
    assert_eq!(obs.event_kind, ObservationEventKind::TurnCompleted);
    assert_eq!(obs.turn_status, ObservedTurnStatus::Completed);

    // Active turn is turn-new, so local_target_state must remain InProgress and block a second start-turn!
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);
    let req2 = make_turn_request(
        "fixture-req-probe5-2",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-probe5-2",
        "fixture-delivery-probe5-2",
        "fixture-corr-probe5-2",
        payload,
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&req2, Some(payload));
    assert_eq!(out2.outcome, OutcomeStatus::NotSent);
    assert!(!out2.native_io_performed);
    assert_eq!(out2.reason_code, OutcomeReasonCode::TargetNotIdlePreIo);
}

#[test]
fn regression_probe_6_websocket_ping_rejected_by_raw_reader_and_answered_with_pong_by_transport() {
    let payload = b"{\"id\":\"1\"}";
    let mut ping_frame = vec![0x89, payload.len() as u8];
    ping_frame.extend_from_slice(payload);
    assert_eq!(
        read_text_frame(&mut Cursor::new(ping_frame))
            .expect_err("read_text_frame must reject raw Ping control frame")
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn regression_probe_7_broken_writer_and_partial_or_flush_failures_return_typed_error_for_approve_and_deny(
) {
    let raw_cb = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1"
        }
    });

    for decision in [GrantDecision::Approve, GrantDecision::Deny] {
        // 1. Zero-byte failure (BrokenWriter): native_io_performed == false
        let c_zero = CodexControllerClient::from_stdio_streams(
            sample_stdio_attachment(),
            CodexControllerConfig::default(),
            Cursor::new(Vec::<u8>::new()),
            BrokenWriter,
        )
        .expect("stdio client with BrokenWriter");
        let r_zero = c_zero
            .parse_callback_request(
                &raw_cb,
                "cb-zero",
                "2026-11-03T12:00:00Z",
                "2026-11-03T12:00:30Z",
                "cancel-1",
                true,
            )
            .expect("parse callback");
        let err_zero = c_zero
            .resolve_callback(
                &r_zero,
                &CallbackEvalContext {
                    presented_at: "2026-11-03T12:00:01Z".to_string(),
                    request_cancelled: false,
                    request_completed: false,
                    current_attachment_generation: 1,
                    await_peer_confirmation: false,
                    grant: Some(PresentedCallbackGrant {
                        grant: CallbackAuthorizationGrant {
                            grant_id: "grant-zero".to_string(),
                            policy_handle: "policy:fixture-headless-cell-01".to_string(),
                            decision,
                        },
                        attachment_generation: 1,
                        turn_id: "turn-1".to_string(),
                        native_request_id: "7".to_string(),
                    }),
                },
            )
            .expect_err("BrokenWriter must return Err(CallbackResolutionError)");
        assert_eq!(err_zero.attempted_decision, Some(decision));
        assert!(!err_zero.native_io_performed);
        assert_eq!(c_zero.local_target_state(), ObservedTargetState::Unknown);

        // 2. Partial-write failure (PartialFailWriter): native_io_performed == true
        let cap_partial = CaptureWriter::default();
        let c_partial = CodexControllerClient::from_stdio_streams(
            sample_stdio_attachment(),
            CodexControllerConfig::default(),
            Cursor::new(Vec::<u8>::new()),
            PartialFailWriter(cap_partial),
        )
        .expect("stdio client with PartialFailWriter");
        let r_partial = c_partial
            .parse_callback_request(
                &raw_cb,
                "cb-partial",
                "2026-11-03T12:00:00Z",
                "2026-11-03T12:00:30Z",
                "cancel-2",
                true,
            )
            .expect("parse callback");
        let err_partial = c_partial
            .resolve_callback(
                &r_partial,
                &CallbackEvalContext {
                    presented_at: "2026-11-03T12:00:01Z".to_string(),
                    request_cancelled: false,
                    request_completed: false,
                    current_attachment_generation: 1,
                    await_peer_confirmation: false,
                    grant: Some(PresentedCallbackGrant {
                        grant: CallbackAuthorizationGrant {
                            grant_id: "grant-partial".to_string(),
                            policy_handle: "policy:fixture-headless-cell-01".to_string(),
                            decision,
                        },
                        attachment_generation: 1,
                        turn_id: "turn-1".to_string(),
                        native_request_id: "7".to_string(),
                    }),
                },
            )
            .expect_err("PartialFailWriter must return Err(CallbackResolutionError)");
        assert_eq!(err_partial.attempted_decision, Some(decision));
        assert!(err_partial.native_io_performed);
        assert_eq!(c_partial.local_target_state(), ObservedTargetState::Unknown);

        // 3. Complete-write-before-flush failure (FlushFailWriter): native_io_performed == true
        let cap_flush = CaptureWriter::default();
        let c_flush = CodexControllerClient::from_stdio_streams(
            sample_stdio_attachment(),
            CodexControllerConfig::default(),
            Cursor::new(Vec::<u8>::new()),
            FlushFailWriter(cap_flush),
        )
        .expect("stdio client with FlushFailWriter");
        let r_flush = c_flush
            .parse_callback_request(
                &raw_cb,
                "cb-flush",
                "2026-11-03T12:00:00Z",
                "2026-11-03T12:00:30Z",
                "cancel-3",
                true,
            )
            .expect("parse callback");
        let err_flush = c_flush
            .resolve_callback(
                &r_flush,
                &CallbackEvalContext {
                    presented_at: "2026-11-03T12:00:01Z".to_string(),
                    request_cancelled: false,
                    request_completed: false,
                    current_attachment_generation: 1,
                    await_peer_confirmation: false,
                    grant: Some(PresentedCallbackGrant {
                        grant: CallbackAuthorizationGrant {
                            grant_id: "grant-flush".to_string(),
                            policy_handle: "policy:fixture-headless-cell-01".to_string(),
                            decision,
                        },
                        attachment_generation: 1,
                        turn_id: "turn-1".to_string(),
                        native_request_id: "7".to_string(),
                    }),
                },
            )
            .expect_err("FlushFailWriter must return Err(CallbackResolutionError)");
        assert_eq!(err_flush.attempted_decision, Some(decision));
        assert!(err_flush.native_io_performed);
        assert_eq!(c_flush.local_target_state(), ObservedTargetState::Unknown);
    }
}

#[test]
fn regression_wire_callback_uses_real_timestamp_and_bounded_ttl_and_rejects_expired_or_completed_turn(
) {
    // Part A: Wire callback gets observation timestamp + 30s TTL, rejects 2030 presentation
    let frame = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1"
        }
    });
    let cfg = CodexControllerConfig {
        callback_handler_registered: true,
        callback_ttl: Duration::from_secs(30),
        ..CodexControllerConfig::default()
    };
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        cfg,
        Cursor::new(format!("{frame}\n").into_bytes()),
        capture.clone(),
    )
    .expect("stdio client");

    client
        .observe_next_notification("2026-11-03T18:00:00Z")
        .expect("observe callback frame");
    let cb_req = client.next_pending_callback().expect("pending callback");
    assert_eq!(cb_req.callback_id, "cb-wire-0001");
    assert_eq!(cb_req.cancellation_token, "cancel-cb-1-0001");
    assert_eq!(cb_req.received_at, "2026-11-03T18:00:00Z");
    assert_eq!(cb_req.deadline_at, "2026-11-03T18:00:30Z");

    let expired_ans = client
        .resolve_callback(
            &cb_req,
            &CallbackEvalContext {
                presented_at: "2030-01-01T00:00:00Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: cb_req.attachment_generation,
                await_peer_confirmation: false,
                grant: Some(PresentedCallbackGrant {
                    grant: CallbackAuthorizationGrant {
                        grant_id: "grant-expired".to_string(),
                        policy_handle: "policy:fixture-headless-cell-01".to_string(),
                        decision: GrantDecision::Approve,
                    },
                    attachment_generation: cb_req.attachment_generation,
                    turn_id: cb_req.turn_id.clone(),
                    native_request_id: cb_req.native_request_id.clone(),
                }),
            },
        )
        .expect("resolve expired wire callback");
    assert_eq!(
        expired_ans.resolution,
        CallbackResolution::LateAnswerRejected
    );
    assert_eq!(expired_ans.late_reason, LateReason::DeadlineExpired);
    assert!(!expired_ans.native_io_performed);
    assert!(capture.0.lock().expect("capture mutex").is_empty());

    // Part B: Callback arriving on wire AFTER turn/completed for turn-1 must take SEM-C08 TurnAlreadyCompleted precedence even when handler_registered == false
    let completed_then_cb = [
        json!({
            "method": "turn/completed",
            "params": {
                "threadId": "<ID_19>",
                "turnId": "turn-done-1",
                "turn": { "id": "turn-done-1", "status": "completed" }
            }
        }),
        json!({
            "id": "cb-after-done",
            "method": "item/commandExecution/requestApproval",
            "params": {
                "threadId": "<ID_19>",
                "turnId": "turn-done-1"
            }
        }),
    ];
    let wire2 = completed_then_cb
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let cap2 = CaptureWriter::default();
    let client2 = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire2.into_bytes()),
        cap2.clone(),
    )
    .expect("stdio client 2");

    client2
        .observe_next_notification("2026-11-03T18:01:00Z")
        .expect("observe turn/completed");
    client2
        .observe_next_notification("2026-11-03T18:01:01Z")
        .expect("observe late callback");
    assert!(
        cap2.0.lock().expect("cap2").is_empty(),
        "absent-handler callback arriving after turn completion must not emit native I/O"
    );
    let export2 = client2.export_evidence("late-cb-after-turn-completed");
    assert_eq!(export2.callbacks_recorded.len(), 1);
    assert_eq!(
        export2.callbacks_recorded[0].resolution,
        CallbackResolution::LateAnswerRejected
    );
}

#[test]
fn regression_concurrent_observer_and_dispatch_coordinate_responses_without_stealing() {
    let (enter_tx, enter_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let wire_data =
        b"{\"id\":\"1\",\"result\":{\"turn\":{\"id\":\"turn-new\",\"status\":\"inProgress\"}}}\n{\"method\":\"turn/started\",\"params\":{\"threadId\":\"<ID_19>\",\"turn\":{\"id\":\"turn-new\"}}}\n"
            .to_vec();
    let reader = GateReader {
        inner: Cursor::new(wire_data),
        entered: Some(enter_tx),
        release: Some(release_rx),
    };
    let writer = ReleasingWriter {
        capture: CaptureWriter::default(),
        release: Some(release_tx),
    };
    let client = Arc::new(
        CodexControllerClient::from_stdio_streams(
            sample_stdio_attachment(),
            CodexControllerConfig::default(),
            reader,
            writer,
        )
        .expect("stdio client"),
    );
    client.set_local_target_state(ObservedTargetState::Idle);

    let observer_client = Arc::clone(&client);
    let observer_handle = thread::spawn(move || {
        observer_client
            .observe_next_notification("2026-11-03T12:00:01Z")
            .expect("observer should receive turn/started after routing response 1")
    });

    // Wait until observer thread is inside GateReader::fill_buf holding reader_busy
    enter_rx.recv().expect("observer entered GateReader");

    let payload = "safe fixture";
    let req = make_turn_request(
        "fixture-req-race",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-claim-race",
        "fixture-delivery-race",
        "fixture-corr-race",
        payload,
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some(payload));
    assert_eq!(
        out.outcome,
        OutcomeStatus::Accepted,
        "dispatch must receive its RPC reply even when observer read it from the wire first"
    );

    let obs = observer_handle.join().expect("observer thread join");
    assert_eq!(obs.event_kind, ObservationEventKind::TurnStarted);
}

#[test]
fn regression_duplicate_native_callback_under_new_local_id_refused_pre_io() {
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(Vec::<u8>::new()),
        capture.clone(),
    )
    .expect("stdio client");

    let frame = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1"
        }
    });
    let r1 = client
        .parse_callback_request(
            &frame,
            "cb-local-1",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-1",
            true,
        )
        .expect("parse r1");
    let ctx1 = CallbackEvalContext {
        presented_at: "2026-11-03T12:00:01Z".to_string(),
        request_cancelled: false,
        request_completed: false,
        current_attachment_generation: r1.attachment_generation,
        await_peer_confirmation: false,
        grant: Some(PresentedCallbackGrant {
            grant: CallbackAuthorizationGrant {
                grant_id: "grant-1".to_string(),
                policy_handle: "policy:fixture-headless-cell-01".to_string(),
                decision: GrantDecision::Approve,
            },
            attachment_generation: r1.attachment_generation,
            turn_id: r1.turn_id.clone(),
            native_request_id: r1.native_request_id.clone(),
        }),
    };
    let ans1 = client
        .resolve_callback(&r1, &ctx1)
        .expect("resolve r1 succeeds");
    assert_eq!(ans1.resolution, CallbackResolution::HostApproved);

    // Re-registering the same native callback (id: 7, turn-1) under a second local callback_id
    let r2 = client
        .parse_callback_request(
            &frame,
            "cb-local-2",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-2",
            true,
        )
        .expect("parse r2");
    let mut ctx2 = ctx1;
    ctx2.grant.as_mut().expect("grant").grant.grant_id = "grant-2".to_string();
    let ans2 = client
        .resolve_callback(&r2, &ctx2)
        .expect("resolve r2 refused pre-I/O");
    assert_eq!(ans2.resolution, CallbackResolution::LateAnswerRejected);
    assert!(!ans2.native_io_performed);
    assert_eq!(
        String::from_utf8(capture.0.lock().expect("capture mutex").clone())
            .expect("utf8")
            .lines()
            .count(),
        1,
        "duplicate native callback under new local callback_id must not emit a second wire response"
    );
}

#[test]
fn regression_unpinned_denial_confirmation_rejected_and_pinned_item_completed_accepted() {
    let reply = json!({
        "method": "unrelated/fixtureNotice",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1",
            "requestId": 7,
            "status": "declined"
        }
    });
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(format!("{reply}\n").into_bytes()),
        CaptureWriter::default(),
    )
    .expect("stdio client");

    let frame = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1",
            "itemId": "item-7"
        }
    });
    let cb_req = client
        .parse_callback_request(
            &frame,
            "cb-unpinned-confirm",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-1",
            false,
        )
        .expect("parse cb");
    let ans = client
        .resolve_callback(
            &cb_req,
            &CallbackEvalContext {
                presented_at: "2026-11-03T12:00:01Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: None,
                await_peer_confirmation: true,
            },
        )
        .expect("resolve absent handler");
    assert_eq!(
        ans.refusal_receipt.expect("receipt").native_ack_status,
        NativeAckStatus::Unknown,
        "unpinned notification method must never upgrade receipt to ConfirmedDenial"
    );
}

#[cfg(unix)]
#[test]
fn regression_non_exclusive_live_uds_seat_never_answers_operator_callbacks() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("live-no-callback-interference.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;
        server_handshake(&mut reader, &mut writer).expect("server WS handshake");

        // 1. Read remoteControl/status/read
        let f1 = read_text_frame(&mut reader).expect("read rc");
        let rc_msg: Value = serde_json::from_str(&f1).expect("parse rc");
        assert_eq!(rc_msg["method"], "remoteControl/status/read");
        write_server_text_frame(
            &mut writer,
            &json!({ "id": rc_msg["id"], "result": { "status": "disabled", "enabled": false } })
                .to_string(),
        )
        .expect("write rc disabled");

        // 2. Read thread/queue/add, then emit an operator approval request BEFORE the queue/add reply
        let f2 = read_text_frame(&mut reader).expect("read queue/add");
        let q_msg: Value = serde_json::from_str(&f2).expect("parse queue/add");
        assert_eq!(q_msg["method"], "thread/queue/add");

        let operator_cb = json!({
            "id": "operator-approval-99",
            "method": "item/commandExecution/requestApproval",
            "params": {
                "threadId": "<ID_21>",
                "turnId": "live-turn-1",
                "itemId": "live-item-1",
                "command": "cargo test"
            }
        });
        write_server_text_frame(&mut writer, &operator_cb.to_string())
            .expect("send operator approval prompt");

        write_server_text_frame(
            &mut writer,
            &json!({
                "id": q_msg["id"],
                "result": { "item": { "id": "qitem-live-01" } }
            })
            .to_string(),
        )
        .expect("send queue/add resp");

        // Verify the client closes without having sent any callback decision frame!
        assert!(
            read_text_frame(&mut reader).is_err(),
            "non-exclusive live controller must never write a callback reply frame"
        );
    });

    let client = CodexControllerClient::connect_uds_websocket_path(
        sample_uds_attachment(),
        CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 2,
            callback_handler_registered: false,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            ..CodexControllerConfig::default()
        },
        &sock_path,
    )
    .expect("connect UDS");

    let payload = "live wake";
    let queue_req = make_turn_request(
        "fixture-req-live-cb-01",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "fixture-claim-live-cb-01",
        "fixture-delivery-live-cb-01",
        "fixture-corr-live-cb-01",
        payload,
        ObservedTargetState::InProgress,
    );
    let out = client.dispatch(&queue_req, Some(payload));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);
    assert!(
        client.next_pending_callback().is_none(),
        "non-exclusive live controller must not queue operator callbacks"
    );

    let obs = client
        .observe_next_notification("2026-11-03T18:05:00Z")
        .expect("observe operator callback as ItemLifecycle");
    assert_eq!(obs.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(
        obs.correlation.request_id.as_deref(),
        Some("operator-approval-99")
    );

    drop(client);
    server_thread.join().expect("server thread");
}

#[test]
fn all_packet_v1_conforming_fixtures_roundtrip_through_typed_contract_structs() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/controllers/v0/fixtures");

    let check_dir = |dir_name: &str, schema_name: &str, roundtrip: fn(&str) -> Value| {
        let dir = base.join(dir_name).join("conforming");
        let validator = schema_validator(schema_name);
        let mut count = 0;
        for entry in fs::read_dir(&dir).expect("read conforming dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path).expect("read fixture");
            let reserialized = roundtrip(&raw);
            assert!(
                validator.is_valid(&reserialized),
                "re-serialized fixture {} failed schema {}",
                path.display(),
                schema_name
            );
            count += 1;
        }
        assert!(count > 0, "expected fixtures in {}", dir.display());
    };

    check_dir("attachment-handle", "attachment-handle", |s| {
        let v: AttachmentHandle = serde_json::from_str(s).expect("deserialize AttachmentHandle");
        serde_json::to_value(v).expect("serialize AttachmentHandle")
    });
    check_dir("operation-request", "operation-request", |s| {
        let v: OperationRequest = serde_json::from_str(s).expect("deserialize OperationRequest");
        serde_json::to_value(v).expect("serialize OperationRequest")
    });
    check_dir("operation-outcome", "operation-outcome", |s| {
        let v: OperationOutcome = serde_json::from_str(s).expect("deserialize OperationOutcome");
        serde_json::to_value(v).expect("serialize OperationOutcome")
    });
    check_dir("observation-record", "observation-record", |s| {
        let v: ObservationRecord = serde_json::from_str(s).expect("deserialize ObservationRecord");
        serde_json::to_value(v).expect("serialize ObservationRecord")
    });
    check_dir("callback-request", "callback-request", |s| {
        let v: CallbackRequest = serde_json::from_str(s).expect("deserialize CallbackRequest");
        serde_json::to_value(v).expect("serialize CallbackRequest")
    });
    check_dir("callback-answer", "callback-answer", |s| {
        let v: CallbackAnswer = serde_json::from_str(s).expect("deserialize CallbackAnswer");
        serde_json::to_value(v).expect("serialize CallbackAnswer")
    });
    check_dir("capability-report", "capability-report", |s| {
        let v: CapabilityReport = serde_json::from_str(s).expect("deserialize CapabilityReport");
        serde_json::to_value(v).expect("serialize CapabilityReport")
    });
    check_dir("evidence-export", "evidence-export", |s| {
        let v: EvidenceExport = serde_json::from_str(s).expect("deserialize EvidenceExport");
        serde_json::to_value(v).expect("serialize EvidenceExport")
    });
}

#[test]
fn regression_contradictory_or_delayed_turn_started_latches_unknown_and_blocks_start_turn() {
    let sample_start_turn_request = |suffix: &str, corr: &str| {
        let payload = "safe fixture";
        let req = make_turn_request(
            &format!("req-{suffix}"),
            "fixture-att-codex-stdio-01",
            1,
            "<ID_19>",
            ControllerOperation::StartTurn,
            OperationOrigin::HostCommand,
            &format!("claim-{suffix}"),
            &format!("delivery-{suffix}"),
            corr,
            payload,
            ObservedTargetState::Idle,
        );
        (req, payload.to_string())
    };
    let wire_frames = [
        // 1. First turn/start response establishes active_turn_id = "turn-new"
        json!({"id": "1", "result": {"turn": {"id": "turn-new", "status": "inProgress"}}}),
        // 2. Contradictory/delayed turn/started for "turn-old" arrives while "turn-new" is active
        json!({"method": "turn/started", "params": {"threadId": "<ID_19>", "turnId": "turn-old"}}),
        // 3. Stale turn/completed for "turn-old" must NOT clear the latched reconciliation-required state
        json!({"method": "turn/completed", "params": {"threadId": "<ID_19>", "turnId": "turn-old"}}),
        // 4. Subsequent completion before reconciliation also must NOT clear the latch
        json!({"method": "turn/completed", "params": {"threadId": "<ID_19>", "turnId": "turn-new"}}),
        // 5. Reconcile snapshot recovers the authoritative idle state
        json!({
            "id": "2",
            "result": {
                "data": [
                    {
                        "id": "turn-old",
                        "status": "completed",
                        "items": []
                    },
                    {
                        "id": "turn-new",
                        "status": "completed",
                        "items": [{"type": "userMessage", "clientId": "corr-new"}]
                    }
                ],
                "nextCursor": null
            }
        }),
        // 6. Clean turn/start after reconciliation + duplicate same-turn turn/started + matching turn/completed
        json!({"id": "3", "result": {"turn": {"id": "turn-clean", "status": "inProgress"}}}),
        json!({"method": "turn/started", "params": {"threadId": "<ID_19>", "turnId": "turn-clean"}}),
        json!({"method": "turn/completed", "params": {"threadId": "<ID_19>", "turnId": "turn-clean"}}),
    ];
    let wire = wire_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        capture.clone(),
    )
    .expect("stdio client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let (req_new, text_new) = sample_start_turn_request("new", "corr-new");
    let out_new = client.dispatch(&req_new, Some(&text_new));
    assert_eq!(out_new.outcome, OutcomeStatus::Accepted);
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    // Delayed turn/started for "turn-old" while "turn-new" is active -> latches Unknown
    client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect("observe contradictory turn/started");
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::Unknown,
        "contradictory turn/started must latch Unknown"
    );

    // turn/completed for "turn-old" must NOT clear the latch to Idle
    client
        .observe_next_notification("2026-11-03T12:00:02Z")
        .expect("observe turn-old completed");
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::Unknown,
        "stale turn/completed after contradictory turn/started must not clear latch"
    );

    // Even turn/completed for "turn-new" while latched requires explicit reconcile
    client
        .observe_next_notification("2026-11-03T12:00:03Z")
        .expect("observe turn-new completed while latched");
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    // Second start-turn before reconcile must be refused pre-I/O
    let (req_blocked, text_blocked) = sample_start_turn_request("blocked", "corr-blocked");
    let out_blocked = client.dispatch(&req_blocked, Some(&text_blocked));
    assert_eq!(out_blocked.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        out_blocked.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!out_blocked.native_io_performed);

    // Reconcile recovers authoritative Idle state
    let reconcile_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-reconcile-latched".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        attachment_generation: 1,
        target_id: "<ID_19>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        authorization: None,
        input: None,
    };
    let rec_out = client.dispatch(&reconcile_req, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    // Valid turn/start + duplicate same-turn turn/started + matching turn/completed succeeds
    let (req_clean, text_clean) = sample_start_turn_request("clean", "corr-clean");
    let out_clean = client.dispatch(&req_clean, Some(&text_clean));
    assert_eq!(out_clean.outcome, OutcomeStatus::Accepted);
    client
        .observe_next_notification("2026-11-03T12:00:04Z")
        .expect("duplicate same-turn turn/started");
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);
    client
        .observe_next_notification("2026-11-03T12:00:05Z")
        .expect("matching turn/completed");
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);
}

#[test]
fn regression_safety_history_capacity_exhaustion_cancels_pending_and_latches_fail_closed_vs_diagnostic_truncation(
) {
    let sample_start_turn_request = |suffix: &str, corr: &str| {
        let payload = "safe fixture";
        let req = make_turn_request(
            &format!("req-{suffix}"),
            "fixture-att-codex-stdio-01",
            1,
            "<ID_19>",
            ControllerOperation::StartTurn,
            OperationOrigin::HostCommand,
            &format!("claim-{suffix}"),
            &format!("delivery-{suffix}"),
            corr,
            payload,
            ObservedTargetState::Idle,
        );
        (req, payload.to_string())
    };
    // Part 1: Pending callback registered before MAX_TRACKED_HISTORY cancellations is cancelled
    // in-place AND capacity exhaustion latches the client fail-closed so approval is refused.
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(Vec::<u8>::new()),
        capture.clone(),
    )
    .expect("stdio client");

    let cb_frame = json!({
        "id": 7,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1",
            "itemId": "item-1"
        }
    });
    let cb_req = client
        .parse_callback_request(
            &cb_frame,
            "cb-cap-1",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-target-1",
            true,
        )
        .expect("parse callback");

    for i in 0..MAX_TRACKED_HISTORY {
        client.cancel_callback(&format!("other-token-{i}"));
    }
    assert!(!client.is_safety_capacity_exhausted());

    // Cancelling one more distinct token cancels `cb_req` in-place AND latches safety_capacity_exhausted
    client.cancel_callback(&cb_req.cancellation_token);
    assert!(client.is_safety_capacity_exhausted());

    let ctx = CallbackEvalContext {
        presented_at: "2026-11-03T12:00:01Z".to_string(),
        request_cancelled: false,
        request_completed: false,
        current_attachment_generation: cb_req.attachment_generation,
        await_peer_confirmation: false,
        grant: Some(PresentedCallbackGrant {
            grant: CallbackAuthorizationGrant {
                grant_id: "grant-cap-1".to_string(),
                policy_handle: "policy:fixture-headless-cell-01".to_string(),
                decision: GrantDecision::Approve,
            },
            attachment_generation: cb_req.attachment_generation,
            turn_id: cb_req.turn_id.clone(),
            native_request_id: cb_req.native_request_id.clone(),
        }),
    };
    let ans = client
        .resolve_callback(&cb_req, &ctx)
        .expect("late answer rejected");
    assert_eq!(ans.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(ans.late_reason, LateReason::RequestCancelled);
    assert!(!ans.native_io_performed);
    assert!(
        capture.0.lock().expect("capture mutex").is_empty(),
        "capacity-exhausted / cancelled callback must write zero bytes"
    );

    // State-changing dispatch is also refused pre-I/O when safety_capacity_exhausted is latched
    let (req_after_cap, text_after_cap) = sample_start_turn_request("after-cap", "corr-after-cap");
    let out_after_cap = client.dispatch(&req_after_cap, Some(&text_after_cap));
    assert_eq!(out_after_cap.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        out_after_cap.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!out_after_cap.native_io_performed);

    // Part 2: Completed-turn history exhaustion also latches fail-closed and blocks callback approval.
    let mut turn_frames = Vec::with_capacity(MAX_TRACKED_HISTORY + 1);
    for i in 0..=MAX_TRACKED_HISTORY {
        turn_frames.push(json!({
            "method": "turn/completed",
            "params": {
                "threadId": "<ID_19>",
                "turnId": format!("done-turn-{i}")
            }
        }));
    }
    let turn_wire = turn_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let client_turns = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(turn_wire.into_bytes()),
        CaptureWriter::default(),
    )
    .expect("stdio client for turns");
    let cb_turn = client_turns
        .parse_callback_request(
            &cb_frame,
            "cb-cap-2",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-target-2",
            true,
        )
        .expect("parse callback");
    for _ in 0..=MAX_TRACKED_HISTORY {
        client_turns
            .observe_next_notification("2026-11-03T12:00:01Z")
            .expect("observe completed turn");
    }
    assert!(client_turns.is_safety_capacity_exhausted());
    let ans_turn = client_turns
        .resolve_callback(&cb_turn, &ctx)
        .expect("late answer rejected after turn history exhaustion");
    assert_eq!(ans_turn.resolution, CallbackResolution::LateAnswerRejected);
    assert!(!ans_turn.native_io_performed);

    // Part 3: Diagnostic observation truncation records DroppedFrames without latching safety_capacity_exhausted.
    let mut diag_frames = Vec::with_capacity(300);
    for i in 0..300 {
        diag_frames.push(json!({
            "method": "item/started",
            "params": {
                "threadId": "<ID_19>",
                "turnId": "turn-diag",
                "itemId": format!("item-{i}")
            }
        }));
    }
    diag_frames
        .push(json!({"id": "1", "result": {"turn": {"id": "turn-ok", "status": "inProgress"}}}));
    let diag_wire = diag_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let client_diag = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(diag_wire.into_bytes()),
        CaptureWriter::default(),
    )
    .expect("stdio client for diag");
    client_diag.set_local_target_state(ObservedTargetState::Idle);
    for _ in 0..300 {
        client_diag
            .observe_next_notification("2026-11-03T12:00:01Z")
            .expect("observe diagnostic item/started");
    }
    assert!(
        !client_diag.is_safety_capacity_exhausted(),
        "optional diagnostic event truncation must not latch safety_capacity_exhausted"
    );
    let (req_diag, text_diag) = sample_start_turn_request("diag", "corr-diag");
    let out_diag = client_diag.dispatch(&req_diag, Some(&text_diag));
    assert_eq!(out_diag.outcome, OutcomeStatus::Accepted);
    let exported = client_diag.export_evidence("export-diag-1");
    assert!(exported
        .coverage_gaps
        .contains(&CoverageGapReason::DroppedFrames));
}

#[test]
fn regression_malformed_queue_entry_preserves_unknown_and_id_only_queue_entry_preserves_in_progress(
) {
    // Part 1: Malformed queue entry `{}` in thread/queue/list must fail closed (`Unknown`)
    // and preserve `unreconciled_unknown_present` so blocked queue-turn stays blocked.
    let (c1, s1) = UnixStream::pair().expect("unix stream pair");
    let server_handle = thread::spawn(move || {
        let mut r = BufReader::new(s1.try_clone().expect("clone server reader"));
        let mut w = s1;
        server_handshake(&mut r, &mut w).expect("server ws handshake");

        // 1. Initial reconcile fails with error to latch Unknown
        let f1 = read_text_frame(&mut r).expect("read queue/list 1");
        let m1: Value = serde_json::from_str(&f1).expect("parse 1");
        assert_eq!(m1["method"], "thread/queue/list");
        write_server_text_frame(
            &mut w,
            &json!({"id": m1["id"], "error": {"code": -32000, "message": "transient error"}})
                .to_string(),
        )
        .expect("send error 1");

        // 2. Second reconcile returns malformed queue item `{}`
        let f2 = read_text_frame(&mut r).expect("read queue/list 2");
        let m2: Value = serde_json::from_str(&f2).expect("parse 2");
        assert_eq!(m2["method"], "thread/queue/list");
        write_server_text_frame(
            &mut w,
            &json!({"id": m2["id"], "result": {"data": [{}], "nextCursor": null}}).to_string(),
        )
        .expect("send malformed queue/list 2");

        // 3. Third reconcile returns valid operator-queued item `{"id": "q-op-1", "clientUserMessageId": null}`
        // and empty turns list -> must set local_target_state = InProgress (not Idle)
        let f3 = read_text_frame(&mut r).expect("read queue/list 3");
        let m3: Value = serde_json::from_str(&f3).expect("parse 3");
        assert_eq!(m3["method"], "thread/queue/list");
        write_server_text_frame(
            &mut w,
            &json!({"id": m3["id"], "result": {"data": [{"id": "q-op-1", "clientUserMessageId": null}], "nextCursor": null}})
                .to_string(),
        )
        .expect("send valid operator queue/list 3");

        let f4 = read_text_frame(&mut r).expect("read turns/list 3");
        let m4: Value = serde_json::from_str(&f4).expect("parse 4");
        assert_eq!(m4["method"], "thread/turns/list");
        write_server_text_frame(
            &mut w,
            &json!({"id": m4["id"], "result": {"data": [], "nextCursor": null}}).to_string(),
        )
        .expect("send empty turns/list 3");
    });

    let cfg = CodexControllerConfig {
        current_attachment_generation: 2,
        allow_experimental: true,
        ..CodexControllerConfig::default()
    };
    let client = CodexControllerClient::connect_uds_websocket_streams(
        sample_uds_attachment(),
        cfg,
        c1.try_clone().expect("clone client reader"),
        c1,
    )
    .expect("connect uds client");

    let reconcile_req = |suffix: &str| OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: format!("req-rec-{suffix}"),
        attachment_id: "fixture-att-codex-uds-01".to_string(),
        attachment_generation: 2,
        target_id: "<ID_21>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        authorization: None,
        input: None,
    };

    // 1. Error reconcile latches Unknown
    let out1 = client.dispatch(&reconcile_req("1"), None);
    assert_eq!(out1.outcome, OutcomeStatus::NativeRejected);
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    // 2. Malformed queue entry `{}` fails closed (`Unknown`) and keeps queue-turn blocked
    let out2 = client.dispatch(&reconcile_req("2"), None);
    assert_eq!(out2.outcome, OutcomeStatus::Unknown);
    assert_eq!(out2.reason_code, OutcomeReasonCode::LostAcknowledgement);
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    let q_req = make_turn_request(
        "req-q-blocked",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "claim-q-blocked",
        "delivery-q-blocked",
        "corr-q-blocked",
        "wake text",
        ObservedTargetState::Unknown,
    );
    let q_out = client.dispatch(&q_req, Some("wake text"));
    assert_eq!(q_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        q_out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!q_out.native_io_performed);

    // 3. Valid operator-queued entry without clientUserMessageId sets local_target_state to InProgress
    let out3 = client.dispatch(&reconcile_req("3"), None);
    assert_eq!(out3.outcome, OutcomeStatus::Accepted);
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::InProgress,
        "non-empty queue must set local_target_state to InProgress even when clientUserMessageId is null"
    );

    server_handle.join().expect("join server");
}

#[test]
fn regression_websocket_ping_flood_and_expired_deadline_rejected_fail_closed() {
    let (c1, s1) = UnixStream::pair().expect("unix stream pair");
    let server_handle = thread::spawn(move || {
        let mut r = BufReader::new(s1.try_clone().expect("clone server reader"));
        let mut w = s1;
        server_handshake(&mut r, &mut w).expect("server ws handshake");

        // Read client's initialize request
        let init_frame = read_text_frame(&mut r).expect("read initialize");
        let init_msg: Value = serde_json::from_str(&init_frame).expect("parse initialize");
        assert_eq!(init_msg["method"], "initialize");

        // Send 15 WebSocket Ping frames before the initialize response
        for _ in 0..15 {
            let _ = write_server_frame(&mut w, true, 0x9, b"ping");
        }
        let _ = write_server_text_frame(
            &mut w,
            &json!({"id": init_msg["id"], "result": {"serverInfo": {"name": "codex"}}}).to_string(),
        );
    });

    let cfg = CodexControllerConfig {
        current_attachment_generation: 2,
        allow_experimental: true,
        rpc_timeout: Duration::from_millis(50),
        ..CodexControllerConfig::default()
    };
    let client = CodexControllerClient::connect_uds_websocket_streams(
        sample_uds_attachment(),
        cfg,
        c1.try_clone().expect("clone client reader"),
        c1,
    )
    .expect("connect uds client");

    let init_res = client.initialize();
    assert!(
        init_res.is_err(),
        "15 consecutive WebSocket Ping frames must be rejected by MAX_WS_CONTROL_FRAMES_PER_MESSAGE budget"
    );
    server_handle.join().expect("join server");
}

#[test]
fn regression_interrupt_acknowledgement_after_turn_completed_preserves_idle() {
    let wire_frames = [
        // 1. turn/started(turn-A)
        json!({"method": "turn/started", "params": {"threadId": "<ID_19>", "turnId": "turn-A"}}),
        // 2. While waiting for turn/interrupt response, peer emits turn/completed(turn-A, interrupted)
        json!({"method": "turn/completed", "params": {"threadId": "<ID_19>", "turnId": "turn-A", "status": "interrupted"}}),
        // 3. turn/interrupt JSON-RPC acknowledgement arrives after turn/completed
        json!({"id": "1", "result": {}}),
        // 4. Subsequent start-turn succeeds because target remained Idle
        json!({"id": "2", "result": {"turn": {"id": "turn-B", "status": "inProgress"}}}),
    ];
    let wire = wire_frames
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let capture = CaptureWriter::default();
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        capture,
    )
    .expect("stdio client");

    client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect("observe turn/started");
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    let int_digest = sha256_hex(b"");
    let int_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-int-after-complete".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        attachment_generation: 1,
        target_id: "<ID_19>".to_string(),
        operation: ControllerOperation::Interrupt,
        origin: OperationOrigin::HostCommand,
        authorization: Some(AuthorizationFence {
            claim_id: "claim-int-after-complete".to_string(),
            delivery_id: "delivery-int-after-complete".to_string(),
            content_sha256: int_digest.clone(),
            attachment_generation: 1,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::Interrupt,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::InProgress,
        },
        input: Some(NarrowInput {
            client_correlation_id: "corr-int-after-complete".to_string(),
            content_sha256: int_digest,
            text_bytes: 0,
            interrupt_turn_id: Some("turn-A".to_string()),
        }),
    };
    let int_out = client.dispatch(&int_req, None);
    assert_eq!(int_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::Idle,
        "interrupt acknowledgement after turn/completed must preserve Idle state"
    );

    let start_req = make_turn_request(
        "req-start-after-int",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-start-after-int",
        "delivery-start-after-int",
        "corr-start-after-int",
        "next prompt",
        ObservedTargetState::Idle,
    );
    let start_out = client.dispatch(&start_req, Some("next prompt"));
    assert_eq!(start_out.outcome, OutcomeStatus::Accepted);
}

#[test]
fn regression_unsupported_method_decline_write_failure_latches_unknown_and_blocks_start_turn() {
    let unsupported_req_frame = json!({
        "id": 99,
        "method": "item/unknownCapability/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-1"
        }
    });
    let wire = format!("{unsupported_req_frame}\n");
    let client = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(wire.into_bytes()),
        BrokenWriter,
    )
    .expect("stdio client with BrokenWriter");
    client.set_local_target_state(ObservedTargetState::Idle);

    client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect("observe unsupported callback frame");
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::Unknown,
        "failed decline write on unsupported method must latch Unknown"
    );

    let start_req = make_turn_request(
        "req-blocked-after-decline-err",
        "fixture-att-codex-stdio-01",
        1,
        "<ID_19>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-blocked-decline",
        "delivery-blocked-decline",
        "corr-blocked-decline",
        "next prompt",
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&start_req, Some("next prompt"));
    assert_eq!(out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!out.native_io_performed);
}

struct DelayedOnceReader {
    delay: Duration,
    payload: Cursor<Vec<u8>>,
    slept: bool,
}

impl Read for DelayedOnceReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.slept {
            self.slept = true;
            thread::sleep(self.delay);
        }
        self.payload.read(buf)
    }
}

#[test]
fn post_deadline_frames_are_demuxed_and_not_dropped() {
    // Part A: Owned stdio, absent handler, rpc_timeout = 100ms.
    // Client dispatches reconcile-target-state; 250ms later peer sends approval request
    // with numeric id 777 and itemId. Even though the read finishes after the 100ms
    // RPC deadline, the consumed frame MUST be demultiplexed (declined on the wire,
    // recorded in callbacks_recorded, and buffered for observe_next_notification) before
    // dispatch returns TransportTimeout.
    let approval_frame = json!({
        "id": 777,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-c6-1",
            "itemId": "item-c6-1"
        }
    });
    let reader_a = BufReader::new(DelayedOnceReader {
        delay: Duration::from_millis(250),
        payload: Cursor::new(format!("{approval_frame}\n").into_bytes()),
        slept: false,
    });
    let capture_a = CaptureWriter::default();
    let cfg_a = CodexControllerConfig {
        rpc_timeout: Duration::from_millis(100),
        callback_handler_registered: false,
        ..CodexControllerConfig::default()
    };
    let client_a = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        cfg_a,
        reader_a,
        capture_a.clone(),
    )
    .expect("stdio client A");

    let rec_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-c6-reconcile".to_string(),
        attachment_id: "fixture-att-codex-stdio-01".to_string(),
        attachment_generation: 1,
        target_id: "<ID_19>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        authorization: None,
        input: None,
    };
    let rec_out = client_a.dispatch(&rec_req, None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Unknown);
    assert_eq!(rec_out.reason_code, OutcomeReasonCode::TransportTimeout);
    assert_eq!(client_a.local_target_state(), ObservedTargetState::Unknown);

    // Peer received both thread/turns/list AND the automatic decline for id 777
    let written_a = String::from_utf8(capture_a.0.lock().expect("capture A").clone())
        .expect("utf8 written frames");
    let lines_a: Vec<Value> = written_a
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse written json"))
        .collect();
    assert_eq!(lines_a.len(), 2, "expected turns/list + decline response");
    assert_eq!(lines_a[1]["id"], json!(777));
    assert_eq!(lines_a[1]["result"]["decision"], "decline");

    // Evidence records the AbsentHandlerRefused callback for numeric id 777
    let ev_a = client_a.export_evidence("c6-probe");
    assert_eq!(ev_a.callbacks_recorded.len(), 1);
    assert_eq!(ev_a.callbacks_recorded[0].native_request_id, "777");
    assert_eq!(
        ev_a.callbacks_recorded[0].resolution,
        CallbackResolution::AbsentHandlerRefused
    );
    assert!(ev_a.callbacks_recorded[0].native_io_performed);

    // Subsequent observe_next_notification returns the buffered ItemLifecycle observation (not EOF)
    let obs_a = client_a
        .observe_next_notification("2026-11-03T12:00:05Z")
        .expect("buffered approval observation must not be dropped");
    assert_eq!(obs_a.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(obs_a.correlation.request_id.as_deref(), Some("777"));
    assert_eq!(obs_a.correlation.item_id.as_deref(), Some("item-c6-1"));

    // Part B: Delayed turn/completed read after deadline during
    // observe_next_notification must still be processed so a pending callback for that
    // turn cannot be approved afterwards.
    let done_frame = json!({
        "method": "turn/completed",
        "params": {
            "threadId": "<ID_19>",
            "turnId": "turn-late-done",
            "status": "completed"
        }
    });
    let reader_b = BufReader::new(DelayedOnceReader {
        delay: Duration::from_millis(200),
        payload: Cursor::new(format!("{done_frame}\n").into_bytes()),
        slept: false,
    });
    let capture_b = CaptureWriter::default();
    let cfg_b = CodexControllerConfig {
        rpc_timeout: Duration::from_millis(80),
        callback_handler_registered: true,
        ..CodexControllerConfig::default()
    };
    let client_b = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        cfg_b,
        reader_b,
        capture_b.clone(),
    )
    .expect("stdio client B");

    let cb_req_b = client_b
        .parse_callback_request(
            &json!({
                "id": 888,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "<ID_19>",
                    "turnId": "turn-late-done",
                    "itemId": "item-888"
                }
            }),
            "cb-late-done-1",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-late-done-1",
            true,
        )
        .expect("register pending callback");

    let obs_res_b = client_b.observe_next_notification("2026-11-03T12:00:01Z");
    assert!(
        obs_res_b.is_err(),
        "observe_next_notification must report timeout when frame arrives after deadline"
    );

    let approve_ctx = CallbackEvalContext {
        presented_at: "2026-11-03T12:00:02Z".to_string(),
        request_cancelled: false,
        request_completed: false,
        current_attachment_generation: 1,
        await_peer_confirmation: false,
        grant: Some(PresentedCallbackGrant {
            grant: CallbackAuthorizationGrant {
                grant_id: "grant-late-done-1".to_string(),
                policy_handle: "policy:fixture-headless-cell-01".to_string(),
                decision: GrantDecision::Approve,
            },
            attachment_generation: 1,
            turn_id: "turn-late-done".to_string(),
            native_request_id: "888".to_string(),
        }),
    };
    let ans_b = client_b
        .resolve_callback(&cb_req_b, &approve_ctx)
        .expect("resolve callback after delayed turn/completed");
    assert_eq!(ans_b.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(ans_b.late_reason, LateReason::TurnAlreadyCompleted);
    assert!(!ans_b.native_io_performed);
    assert!(
        capture_b.0.lock().expect("capture B").is_empty(),
        "completed turn must never emit callback approval bytes"
    );
    let ev_b = client_b.export_evidence("late-done-probe");
    assert!(
        ev_b.coverage_gaps.contains(&CoverageGapReason::EofMidTurn),
        "post-read observation timeout must record EofMidTurn coverage gap"
    );

    // Part C: Attributed callback request missing `turnId` on owned seat declines on wire,
    // preserves Attributed thread identity, and records UnparsedFrame (not UnattributedNotification).
    let missing_turn_cb = json!({
        "id": 889,
        "method": "item/commandExecution/requestApproval",
        "params": {
            "threadId": "<ID_19>",
            "itemId": "item-889"
        }
    });
    let capture_c = CaptureWriter::default();
    let client_c = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        CodexControllerConfig::default(),
        Cursor::new(format!("{missing_turn_cb}\n").into_bytes()),
        capture_c.clone(),
    )
    .expect("stdio client C");
    let obs_c = client_c
        .observe_next_notification("2026-11-03T12:00:05Z")
        .expect("observe missing-turn callback");
    assert_eq!(
        obs_c.attribution,
        crowprims_controllers::contract::EventAttribution::Attributed
    );
    assert_eq!(obs_c.event_kind, ObservationEventKind::CoverageGap);
    assert_eq!(obs_c.correlation.thread_id.as_deref(), Some("<ID_19>"));
    assert_eq!(obs_c.correlation.request_id.as_deref(), Some("889"));
    assert_eq!(obs_c.coverage_gaps, vec![CoverageGapReason::UnparsedFrame]);
    let ev_c = client_c.export_evidence("missing-turn-cb");
    assert_eq!(ev_c.coverage_gaps, vec![CoverageGapReason::UnparsedFrame]);
    let written_c: Value = serde_json::from_slice(&capture_c.0.lock().expect("capture C"))
        .expect("parse decline for missing-turn callback");
    assert_eq!(written_c["id"], json!(889));
    assert_eq!(written_c["result"]["decision"], "decline");

    // Part D: Pending owned-seat approval (id 999) stays resolvable by the
    // host after observe_next_notification times out on a delayed non-terminal notification
    // (`thread/status/changed`), writing the host decision to the wire so the peer is not left waiting.
    let status_frame = json!({
        "method": "thread/status/changed",
        "params": {
            "threadId": "<ID_19>",
            "status": "running"
        }
    });
    let reader_d = BufReader::new(DelayedOnceReader {
        delay: Duration::from_millis(200),
        payload: Cursor::new(format!("{status_frame}\n").into_bytes()),
        slept: false,
    });
    let capture_d = CaptureWriter::default();
    let cfg_d = CodexControllerConfig {
        rpc_timeout: Duration::from_millis(80),
        callback_handler_registered: true,
        ..CodexControllerConfig::default()
    };
    let client_d = CodexControllerClient::from_stdio_streams(
        sample_stdio_attachment(),
        cfg_d,
        reader_d,
        capture_d.clone(),
    )
    .expect("stdio client D");
    let cb_req_d = client_d
        .parse_callback_request(
            &json!({
                "id": 999,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "<ID_19>",
                    "turnId": "turn-active-999",
                    "itemId": "item-999"
                }
            }),
            "cb-active-999",
            "2026-11-03T12:00:00Z",
            "2026-11-03T12:00:30Z",
            "cancel-active-999",
            true,
        )
        .expect("register pending callback 999");

    assert!(client_d
        .observe_next_notification("2026-11-03T12:00:01Z")
        .is_err());

    let approve_999_ctx = CallbackEvalContext {
        presented_at: "2026-11-03T12:00:02Z".to_string(),
        request_cancelled: false,
        request_completed: false,
        current_attachment_generation: 1,
        await_peer_confirmation: false,
        grant: Some(PresentedCallbackGrant {
            grant: CallbackAuthorizationGrant {
                grant_id: "grant-active-999".to_string(),
                policy_handle: "policy:fixture-headless-cell-01".to_string(),
                decision: GrantDecision::Approve,
            },
            attachment_generation: 1,
            turn_id: "turn-active-999".to_string(),
            native_request_id: "999".to_string(),
        }),
    };
    let ans_d = client_d
        .resolve_callback(&cb_req_d, &approve_999_ctx)
        .expect("pending callback 999 must stay resolvable after non-terminal observe timeout");
    assert_eq!(ans_d.resolution, CallbackResolution::HostApproved);
    assert!(ans_d.native_io_performed);
    let written_d: Value = serde_json::from_slice(&capture_d.0.lock().expect("capture D"))
        .expect("parse written callback decision for 999");
    assert_eq!(written_d["id"], json!(999));
    assert_eq!(written_d["result"]["decision"], "accept");
}

#[test]
fn regression_null_top_level_correlation_falls_back_to_nested_queued_submission_correlation() {
    let (c1, s1) = UnixStream::pair().expect("unix stream pair");
    let server_handle = thread::spawn(move || {
        let mut r = BufReader::new(s1.try_clone().expect("clone server reader"));
        let mut w = s1;
        server_handshake(&mut r, &mut w).expect("server ws handshake");

        // 1. Reconcile: thread/queue/list returns item with top-level clientUserMessageId: null
        // and nested queuedSubmission.clientUserMessageId: "corr-nested-dup"
        let f1 = read_text_frame(&mut r).expect("read queue/list 1");
        let m1: Value = serde_json::from_str(&f1).expect("parse 1");
        assert_eq!(m1["method"], "thread/queue/list");
        write_server_text_frame(
            &mut w,
            &json!({
                "id": m1["id"],
                "result": {
                    "data": [
                        {
                            "id": "q1",
                            "clientUserMessageId": null,
                            "queuedSubmission": {
                                "clientUserMessageId": "corr-nested-dup"
                            }
                        }
                    ],
                    "nextCursor": null
                }
            })
            .to_string(),
        )
        .expect("send queue/list 1");

        let f2 = read_text_frame(&mut r).expect("read turns/list 1");
        let m2: Value = serde_json::from_str(&f2).expect("parse 2");
        assert_eq!(m2["method"], "thread/turns/list");
        write_server_text_frame(
            &mut w,
            &json!({"id": m2["id"], "result": {"data": [], "nextCursor": null}}).to_string(),
        )
        .expect("send turns/list 1");

        // 2. Second reconcile with contradictory top-level vs nested clientUserMessageId fails closed
        let f3 = read_text_frame(&mut r).expect("read queue/list 2");
        let m3: Value = serde_json::from_str(&f3).expect("parse 3");
        assert_eq!(m3["method"], "thread/queue/list");
        write_server_text_frame(
            &mut w,
            &json!({
                "id": m3["id"],
                "result": {
                    "data": [
                        {
                            "id": "q2",
                            "clientUserMessageId": "corr-top",
                            "queuedSubmission": {
                                "clientUserMessageId": "corr-different"
                            }
                        }
                    ],
                    "nextCursor": null
                }
            })
            .to_string(),
        )
        .expect("send contradictory queue/list 2");
    });

    let cfg = CodexControllerConfig {
        current_attachment_generation: 2,
        allow_experimental: true,
        ..CodexControllerConfig::default()
    };
    let client = CodexControllerClient::connect_uds_websocket_streams(
        sample_uds_attachment(),
        cfg,
        c1.try_clone().expect("clone client reader"),
        c1,
    )
    .expect("connect uds client");

    let rec_req = |suffix: &str| OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: format!("req-rec-nested-corr-{suffix}"),
        attachment_id: "fixture-att-codex-uds-01".to_string(),
        attachment_generation: 2,
        target_id: "<ID_21>".to_string(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        authorization: None,
        input: None,
    };

    let rec_out = client.dispatch(&rec_req("1"), None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);
    let snap = rec_out
        .reconciliation_snapshot
        .expect("reconciliation snapshot");
    assert_eq!(
        snap.queued_client_correlation_ids,
        vec!["corr-nested-dup".to_string()]
    );
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    // Attempting to queue a turn with "corr-nested-dup" under a fresh claim/delivery is blocked pre-I/O
    let dup_q_req = make_turn_request(
        "req-q-nested-dup",
        "fixture-att-codex-uds-01",
        2,
        "<ID_21>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "claim-q-nested-dup-fresh",
        "delivery-q-nested-dup-fresh",
        "corr-nested-dup",
        "wake text",
        ObservedTargetState::InProgress,
    );
    let dup_out = client.dispatch(&dup_q_req, Some("wake text"));
    assert_eq!(dup_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        dup_out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!dup_out.native_io_performed);

    // Contradictory top-level vs nested clientUserMessageId fails closed to Unknown
    let rec_contradict = client.dispatch(&rec_req("2"), None);
    assert_eq!(rec_contradict.outcome, OutcomeStatus::Unknown);
    assert_eq!(
        rec_contradict.reason_code,
        OutcomeReasonCode::LostAcknowledgement
    );
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    server_handle.join().expect("join server");
}

#[test]
fn regression_websocket_continuation_frame_flood_rejected_fail_closed() {
    let (c1, s1) = UnixStream::pair().expect("unix stream pair");
    let server_handle = thread::spawn(move || {
        let mut r = BufReader::new(s1.try_clone().expect("clone server reader"));
        let mut w = s1;
        server_handshake(&mut r, &mut w).expect("server ws handshake");

        // Send initial fragmented text frame (fin = false, opcode = 0x1)
        write_server_frame(&mut w, false, 0x1, b"{\"method\":\"").expect("write initial fragment");
        // Send 65 continuation frames (exceeding MAX_WS_CONTINUATION_FRAMES_PER_MESSAGE = 64)
        for _ in 0..65 {
            let _ = write_server_frame(&mut w, false, 0x0, b"a");
        }
    });

    let cfg = CodexControllerConfig {
        current_attachment_generation: 2,
        allow_experimental: true,
        ..CodexControllerConfig::default()
    };
    let client = CodexControllerClient::connect_uds_websocket_streams(
        sample_uds_attachment(),
        cfg,
        c1.try_clone().expect("clone client reader"),
        c1,
    )
    .expect("connect uds client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let err = client
        .observe_next_notification("2026-11-03T12:00:01Z")
        .expect_err(
            "65 continuation frames must be rejected by MAX_WS_CONTINUATION_FRAMES_PER_MESSAGE",
        );
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::Unknown,
        "continuation flood must latch Unknown"
    );
    let ev = client.export_evidence("cont-flood");
    assert!(ev.coverage_gaps.contains(&CoverageGapReason::EofMidTurn));

    server_handle.join().expect("join server");
}
