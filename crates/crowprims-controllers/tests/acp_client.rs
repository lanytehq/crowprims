#![cfg(feature = "acp")]
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::format_collect,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::io::{self, Cursor, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crowprims_controllers::acp::{
    AcpControllerClient, AcpControllerConfig, CallbackEvalContext, PresentedCallbackGrant,
    GROK_ACP_V1_ADAPTER_ID, GROK_ACP_V1_BINARY_SHA256, GROK_ACP_V1_DIALECT_PIN,
    GROK_ACP_V1_PINNED_REFUSAL_METHOD, GROK_ACP_V1_RUNTIME_VERSION,
};
use crowprims_controllers::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    AuthorizationFence, CallbackAuthorizationGrant, CallbackKind, CallbackResolution,
    ControllerOperation, CoverageGapReason, EndpointCoordinate, EndpointKind, EventAttribution,
    GrantDecision, HarnessKind, LateReason, NarrowInput, NativeAckStatus, ObservationEventKind,
    ObservedTargetState, ObservedTurnStatus, OperationOrigin, OperationPrecondition,
    OperationRequest, OutcomeReasonCode, OutcomeStatus, RefusalFailureReason, SurfaceStability,
    TargetIdentity, TargetKind,
};
use crowprims_controllers::ws_uds::sha256_hex;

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

fn sample_acp_attachment() -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-grok-acp-01".to_string(),
        harness: HarnessKind::Grok,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: 1,
        exclusive_writer: true,
        policy_handle: "policy:fixture-headless-acp-01".to_string(),
        credentials_handle: "cred-handle:fixture-grok-acp-01".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: "<ID_31>".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio-cell:fixture-grok-acp-01".to_string(),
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

#[test]
fn capability_report_and_attachment_admission_enforce_owned_stdio_invariants() {
    let cap_validator = schema_validator("capability-report");
    let att_validator = schema_validator("attachment-handle");

    let att = sample_acp_attachment();
    assert!(att_validator.is_valid(&serde_json::to_value(&att).expect("serialize attachment")));

    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };
    let cap = AcpControllerClient::build_capability_report(&att, &cfg).expect("valid capability");
    let cap_json = serde_json::to_value(&cap).expect("serialize capability");
    assert!(
        cap_validator.is_valid(&cap_json),
        "capability report must validate against capability-report.schema.json"
    );
    assert_eq!(cap.adapter_id, GROK_ACP_V1_ADAPTER_ID);
    assert_eq!(cap.protocol_pin, GROK_ACP_V1_DIALECT_PIN);
    assert_eq!(cap.runtime_version_pin, GROK_ACP_V1_RUNTIME_VERSION);
    assert_eq!(cap.runtime_executable_sha256, GROK_ACP_V1_BINARY_SHA256);
    assert_eq!(cap.surface_stability, SurfaceStability::Stable);
    assert!(cap.operations.start_turn.supported);
    assert_eq!(
        cap.operations.start_turn.native_method.as_deref(),
        Some("session/prompt")
    );
    assert!(cap.operations.interrupt.supported);
    assert_eq!(
        cap.operations.interrupt.native_method.as_deref(),
        Some("session/cancel")
    );
    assert!(!cap.operations.queue_turn.supported);
    assert!(!cap.operations.modify_in_progress_turn.supported);
    assert!(!cap.operations.reconcile_target_state.supported);
    assert!(!cap.operations.rejoin_owned_attachment.supported);

    // Reject shared daemon opt-in (shared local Grok daemon / `127.0.0.1:2419` exclusion).
    let mut shared_daemon_att = att.clone();
    shared_daemon_att.endpoint.shared_daemon_opt_in = true;
    assert!(AcpControllerClient::build_capability_report(&shared_daemon_att, &cfg).is_err());

    // Reject non-exclusive writer.
    let mut non_excl_att = att.clone();
    non_excl_att.exclusive_writer = false;
    assert!(AcpControllerClient::build_capability_report(&non_excl_att, &cfg).is_err());

    // Reject live seat class.
    let mut live_att = att.clone();
    live_att.seat_class = AgentSeatClass::Live;
    assert!(AcpControllerClient::build_capability_report(&live_att, &cfg).is_err());

    // Reject non-stdio transport / endpoint.
    let mut uds_att = att.clone();
    uds_att.transport = AgentTransport::UnixSocket;
    uds_att.endpoint.kind = EndpointKind::UnixSocketWebsocket;
    assert!(AcpControllerClient::build_capability_report(&uds_att, &cfg).is_err());

    // Reject non-session target kind.
    let mut thread_att = att;
    thread_att.target_identity.target_kind = TargetKind::Thread;
    assert!(AcpControllerClient::build_capability_report(&thread_att, &cfg).is_err());
}

#[test]
fn initialize_sends_strict_jsonrpc_2_0_and_rejects_missing_jsonrpc_or_wrong_version() {
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig::default();

    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","id":"1","result":{"protocolVersion":1,"agentCapabilities":{},"authMethods":[]}}"#,
        "\n"
    );
    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg.clone(),
        Cursor::new(wire_in.as_bytes().to_vec()),
        writer.clone(),
    )
    .expect("construct client");

    client.initialize().expect("initialize should succeed");

    let sent_str = String::from_utf8(writer.0.lock().expect("mutex").clone()).expect("valid utf-8");
    let sent_json: Value = serde_json::from_str(sent_str.trim()).expect("valid JSON");
    assert_eq!(sent_json["jsonrpc"], "2.0");
    assert_eq!(sent_json["method"], "initialize");
    assert_eq!(sent_json["params"]["protocolVersion"], 1);
    assert_eq!(
        sent_json["params"]["clientCapabilities"]["fs"]["readTextFile"],
        false
    );
    assert_eq!(
        sent_json["params"]["clientCapabilities"]["fs"]["writeTextFile"],
        false
    );
    assert_eq!(sent_json["params"]["clientCapabilities"]["terminal"], false);

    // Reject response with wrong protocolVersion.
    let bad_ver_in = concat!(
        r#"{"jsonrpc":"2.0","id":"1","result":{"protocolVersion":2}}"#,
        "\n"
    );
    let bad_client = AcpControllerClient::from_stdio_streams(
        att,
        cfg,
        Cursor::new(bad_ver_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");
    assert!(bad_client.initialize().is_err());
}

#[test]
fn start_turn_streams_live_grok_acp_sequence_and_completes_to_idle() {
    let outcome_validator = schema_validator("operation-outcome");
    let obs_validator = schema_validator("observation-record");
    let export_validator = schema_validator("evidence-export");

    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // Replays the exact notification + response structure captured in `prompt-complete`.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[{"id":"<ID_11>","version":0,"kind":"prompt","text":"Reply with ok","position":0}]}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningText":"Reply with ok","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"skills-reload","result":{"result":{"reloaded":1}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ok"}},"_meta":{"promptId":"<ID_11>","updateType":"AgentMessageChunk"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/session_notification","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"turn_completed","prompt_id":"<ID_11>","stop_reason":"end_turn"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"1","result":{"stopReason":"end_turn","_meta":{"sessionId":"<ID_31>","promptId":"<ID_11>"}}}"#,
        "\n"
    );

    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        writer.clone(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let req = make_turn_request(
        "req-acp-start-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "claim-acp-01",
        "deliv-acp-01",
        "corr-acp-01",
        "Reply with ok",
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some("Reply with ok"));
    assert!(outcome_validator.is_valid(&serde_json::to_value(&out).expect("serialize outcome")));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);
    assert!(out.native_io_performed);
    assert_eq!(out.reason_code, OutcomeReasonCode::None);
    let corr = out.native_correlation.expect("correlation");
    assert_eq!(corr.native_method, "session/prompt");
    assert_eq!(corr.thread_id, "<ID_31>");
    assert_eq!(corr.turn_id.as_deref(), Some("<ID_11>"));
    assert_eq!(corr.client_correlation_id.as_deref(), Some("corr-acp-01"));
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    // Verify outbound wire frame is narrow and posture-free.
    let sent_str = String::from_utf8(writer.0.lock().expect("mutex").clone()).expect("valid utf-8");
    let sent_json: Value = serde_json::from_str(sent_str.trim()).expect("valid JSON");
    assert_eq!(sent_json["jsonrpc"], "2.0");
    assert_eq!(sent_json["method"], "session/prompt");
    assert_eq!(sent_json["params"]["sessionId"], "<ID_31>");
    assert_eq!(
        sent_json["params"]["prompt"],
        json!([{"type": "text", "text": "Reply with ok"}])
    );
    assert!(sent_json["params"].get("model").is_none());
    assert!(sent_json["params"].get("cwd").is_none());

    // Drain observations through completion.
    let obs1 = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs1");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs1).expect("serialize obs1")));
    assert_eq!(obs1.event_kind, ObservationEventKind::QueueItemAdded);
    assert!(!obs1.proves_new_turn);

    let obs2 = client
        .observe_next_notification("2026-11-06T12:00:02Z")
        .expect("obs2");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs2).expect("serialize obs2")));
    assert_eq!(obs2.event_kind, ObservationEventKind::TurnStarted);
    assert!(obs2.proves_new_turn);
    assert_eq!(obs2.correlation.turn_id.as_deref(), Some("<ID_11>"));

    // Unsolicited `"skills-reload"` response is surfaced as SessionUnsolicited without breaking demux.
    let obs3 = client
        .observe_next_notification("2026-11-06T12:00:03Z")
        .expect("obs3");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs3).expect("serialize obs3")));
    assert_eq!(
        obs3.attribution,
        EventAttribution::SessionScopedUnattributed
    );
    assert_eq!(obs3.event_kind, ObservationEventKind::SessionUnsolicited);
    assert_eq!(
        obs3.correlation.request_id.as_deref(),
        Some("skills-reload")
    );

    let obs4 = client
        .observe_next_notification("2026-11-06T12:00:04Z")
        .expect("obs4");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs4).expect("serialize obs4")));
    assert_eq!(obs4.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(obs4.turn_status, ObservedTurnStatus::InProgress);
    assert!(!obs4.content_retained);

    let obs5 = client
        .observe_next_notification("2026-11-06T12:00:05Z")
        .expect("obs5");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs5).expect("serialize obs5")));
    assert_eq!(obs5.event_kind, ObservationEventKind::TurnCompleted);
    assert_eq!(obs5.turn_status, ObservedTurnStatus::Completed);
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    let export = client.export_evidence("fixture-grok-acp-turn-complete-01");
    let export_json = serde_json::to_value(&export).expect("serialize export");
    assert!(export_validator.is_valid(&export_json));
}

#[test]
fn interrupt_sends_session_cancel_and_waits_for_cancelled_prompt_response() {
    let outcome_validator = schema_validator("operation-outcome");
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // Replays the captured `prompt-cancel` sequence.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_19>","runningText":"Count slowly","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"Counting..."}},"_meta":{"promptId":"<ID_19>"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/session_notification","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"turn_completed","prompt_id":"<ID_19>","stop_reason":"cancelled"},"_meta":{"cancellationCategory":"MidTurnAbort"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"1","result":{"stopReason":"cancelled","_meta":{"sessionId":"<ID_31>","promptId":"<ID_19>","cancellationCategory":"MidTurnAbort"}}}"#,
        "\n"
    );

    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        writer.clone(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let start_req = make_turn_request(
        "req-acp-start-cancel-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-acp-c01",
        "deliv-acp-c01",
        "corr-acp-c01",
        "Count slowly",
        ObservedTargetState::Idle,
    );
    let start_out = client.dispatch(&start_req, Some("Count slowly"));
    assert_eq!(start_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    let mut cancel_req = make_turn_request(
        "req-acp-interrupt-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-acp-c02",
        "deliv-acp-c02",
        "corr-acp-c02",
        "",
        ObservedTargetState::InProgress,
    );
    cancel_req.input.as_mut().expect("input").interrupt_turn_id = Some("<ID_19>".to_string());

    let cancel_out = client.dispatch(&cancel_req, None);
    assert!(outcome_validator.is_valid(&serde_json::to_value(&cancel_out).expect("serialize")));
    assert_eq!(cancel_out.outcome, OutcomeStatus::Accepted);
    assert!(cancel_out.native_io_performed);
    assert_eq!(
        cancel_out
            .native_correlation
            .as_ref()
            .expect("corr")
            .native_method,
        "session/cancel"
    );
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    // Verify `session/cancel` notification was written on the wire.
    let sent_str = String::from_utf8(writer.0.lock().expect("mutex").clone()).expect("valid utf-8");
    let lines: Vec<&str> = sent_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let cancel_json: Value = serde_json::from_str(lines[1]).expect("valid JSON");
    assert_eq!(cancel_json["jsonrpc"], "2.0");
    assert_eq!(cancel_json["method"], "session/cancel");
    assert!(cancel_json.get("id").is_none());
    assert_eq!(cancel_json["params"]["sessionId"], "<ID_31>");
}

#[test]
fn permission_callback_absent_handler_refuses_with_reject_once_and_confirms_denial() {
    let cb_req_validator = schema_validator("callback-request");
    let cb_ans_validator = schema_validator("callback-answer");

    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        callback_handler_registered: false,
        ..AcpControllerConfig::default()
    };

    // Replays the captured `permission-refusal` confirmation frames (`interaction_resolved` + failed `tool_call_update`).
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/session_notification","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"interaction_resolved","tool_call_id":"<ID_29>"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"tool_call_update","toolCallId":"<ID_29>","status":"failed","_meta":{"toolNotRun":"rejected"}},"_meta":{"promptId":"<ID_27>"}}}"#,
        "\n"
    );
    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att,
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        writer.clone(),
    )
    .expect("construct client");

    let perm_frame = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "session/request_permission",
        "params": {
            "sessionId": "<ID_31>",
            "promptId": "<ID_27>",
            "toolCall": {
                "toolCallId": "<ID_29>",
                "kind": "execute",
                "title": "Execute `uname -s`"
            },
            "options": [
                {"optionId": "allow-once", "name": "Yes, proceed", "kind": "allow_once"},
                {"optionId": "reject-once", "name": "No, reject", "kind": "reject_once"}
            ]
        }
    });

    let cb_req = client
        .parse_callback_request(
            &perm_frame,
            "fixture-cb-grok-acp-01",
            "2026-11-06T12:00:00Z",
            "2026-11-06T12:00:30Z",
            "cancel-tok-fixture-01",
            false,
        )
        .expect("parse callback request");
    assert!(cb_req_validator.is_valid(&serde_json::to_value(&cb_req).expect("serialize cb_req")));
    assert_eq!(cb_req.turn_id, "<ID_27>");
    assert_eq!(cb_req.callback_kind, CallbackKind::CommandApproval);
    assert_eq!(cb_req.native_method, "session/request_permission");
    assert_eq!(
        cb_req.pinned_refusal_method,
        GROK_ACP_V1_PINNED_REFUSAL_METHOD
    );

    let ans = client
        .resolve_callback(
            &cb_req,
            &CallbackEvalContext {
                presented_at: "2026-11-06T12:00:01Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: None,
                await_peer_confirmation: true,
            },
        )
        .expect("resolve callback");
    assert!(cb_ans_validator.is_valid(&serde_json::to_value(&ans).expect("serialize ans")));
    assert_eq!(ans.resolution, CallbackResolution::AbsentHandlerRefused);
    assert!(ans.native_io_performed);
    let receipt = ans.refusal_receipt.expect("refusal receipt");
    assert_eq!(
        receipt.pinned_refusal_method,
        "session/request_permission:reject"
    );
    assert!(receipt.pinned_refusal_emitted);
    assert_eq!(receipt.native_ack_status, NativeAckStatus::ConfirmedDenial);
    assert_eq!(receipt.failure_reason, RefusalFailureReason::None);

    let sent_str = String::from_utf8(writer.0.lock().expect("mutex").clone()).expect("valid utf-8");
    let sent_json: Value = serde_json::from_str(sent_str.trim()).expect("valid JSON");
    assert_eq!(
        sent_json,
        json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": {
                "outcome": {
                    "outcome": "selected",
                    "optionId": "reject-once"
                }
            }
        })
    );
}

#[test]
fn late_callback_and_evidence_export_match_grok_acp_late_callback_fixture() {
    let export_validator = schema_validator("evidence-export");
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/controllers/v0/fixtures/evidence-export/conforming/grok-acp-late-callback.json");
    let fixture_json: Value =
        serde_json::from_slice(&fs::read(&fixture_path).expect("read fixture"))
            .expect("parse fixture");

    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        callback_handler_registered: true,
        ..AcpControllerConfig::default()
    };

    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"thinking"}},"_meta":{"promptId":"<ID_31>","promptText":"run tool"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"acp-req-07","method":"session/request_permission","params":{"sessionId":"<ID_31>","toolCall":{"toolCallId":"tc-1","kind":"execute"},"options":[{"optionId":"allow-once","kind":"allow_once"},{"optionId":"reject-once","kind":"reject_once"}]}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/session/setup","params":{"method":"session/new","phase":"response_ready","sessionId":"<ID_31>"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/sessions/changed","params":{"sessionId":"<ID_31>","upserted":[],"removed":[]}}"#,
        "\n"
    );

    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        writer.clone(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let req = make_turn_request(
        "fixture-req-acp-start-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-late-01",
        "deliv-late-01",
        "fixture-corr-acp-01",
        "run tool",
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some("run tool"));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);

    // Drain the 4 observations (`session/update`, `session/request_permission`, `_x.ai/session/setup`, `_x.ai/sessions/changed`).
    let obs1 = client
        .observe_next_notification("2026-11-03T12:00:00Z")
        .expect("obs1");
    assert_eq!(obs1.event_kind, ObservationEventKind::TurnStarted);
    assert_eq!(obs1.native_method, "session/update");
    assert!(obs1.proves_new_turn);

    let obs2 = client
        .observe_next_notification("2026-11-03T12:00:00Z")
        .expect("obs2");
    assert_eq!(obs2.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(obs2.native_method, "session/request_permission");
    assert!(!obs2.proves_new_turn);

    let _obs3 = client
        .observe_next_notification("2026-11-03T12:00:00Z")
        .expect("obs3");
    let _obs4 = client
        .observe_next_notification("2026-11-03T12:00:00Z")
        .expect("obs4");

    // Pop pending callback queued by wire demux and resolve 1 nanosecond after its deadline.
    let pending_cb = client
        .next_pending_callback()
        .expect("queued callback request");
    assert_eq!(pending_cb.deadline_at, "2026-11-03T12:00:30Z");
    let before_bytes = writer.0.lock().expect("mutex").len();
    let late_ans = client
        .resolve_callback(
            &pending_cb,
            &CallbackEvalContext {
                presented_at: "2026-11-03T12:00:30.000000001Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: Some(PresentedCallbackGrant {
                    grant: CallbackAuthorizationGrant {
                        grant_id: "grant-01".to_string(),
                        policy_handle: att.policy_handle.clone(),
                        decision: GrantDecision::Approve,
                    },
                    attachment_generation: 1,
                    turn_id: "<ID_31>".to_string(),
                    native_request_id: "acp-req-07".to_string(),
                }),
                await_peer_confirmation: false,
            },
        )
        .expect("late callback resolution");
    let after_bytes = writer.0.lock().expect("mutex").len();
    assert_eq!(
        before_bytes, after_bytes,
        "late callback must perform zero native I/O"
    );
    assert_eq!(late_ans.resolution, CallbackResolution::LateAnswerRejected);
    assert_eq!(late_ans.late_reason, LateReason::DeadlineExpired);
    assert!(!late_ans.native_io_performed);

    let export = client.export_evidence("fixture-grok-acp-late-callback-01");
    let mut export_json = serde_json::to_value(&export).expect("serialize export");
    assert!(export_validator.is_valid(&export_json));

    // Normalize generated wire callback_id and trim observation_events to the 2 turn-scoped
    // events in the static fixture, then compare the full exported JSON against `grok-acp-late-callback.json`.
    export_json["callbacks_recorded"][0]["callback_id"] = json!("fixture-cb-grok-acp-01");
    export_json["observation_events"]
        .as_array_mut()
        .expect("observation_events array")
        .truncate(2);
    assert_eq!(export_json, fixture_json);
}

#[test]
fn pre_io_and_post_io_semantic_guards_hold_for_acp_client() {
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        callback_handler_registered: true,
        ..AcpControllerConfig::default()
    };

    // 1. Target mismatch pre-I/O (`SEM-C01`) and unsupported operation (`QueueTurn`, `SEM-C10`).
    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg.clone(),
        Cursor::new(Vec::<u8>::new()),
        writer.clone(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let bad_target_req = make_turn_request(
        "req-bad-target",
        &att.attachment_id,
        1,
        "foreign-session-99",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-1",
        "deliv-1",
        "corr-1",
        "hi",
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&bad_target_req, Some("hi"));
    assert_eq!(out1.outcome, OutcomeStatus::NotSent);
    assert!(!out1.native_io_performed);
    assert_eq!(out1.reason_code, OutcomeReasonCode::TargetMismatchPreIo);

    let queue_req = make_turn_request(
        "req-queue-unsupported",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "claim-2",
        "deliv-2",
        "corr-2",
        "hi",
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&queue_req, Some("hi"));
    assert_eq!(out2.outcome, OutcomeStatus::NotSent);
    assert!(!out2.native_io_performed);
    assert_eq!(
        out2.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(writer.0.lock().expect("mutex").is_empty());

    // 2. Callback transport failure surfaces `Err(CallbackResolutionError)` with honest `native_io_performed`.
    let fail_client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg.clone(),
        Cursor::new(Vec::<u8>::new()),
        BrokenWriter,
    )
    .expect("construct client");
    let cb_req = fail_client
        .parse_callback_request(
            &json!({
                "jsonrpc": "2.0",
                "id": "cb-err-1",
                "method": "session/request_permission",
                "params": {
                    "sessionId": "<ID_31>",
                    "promptId": "turn-err-1",
                    "toolCall": {"toolCallId": "tc-err-1", "kind": "edit"}
                }
            }),
            "cb-id-err-1",
            "2026-11-06T12:00:00Z",
            "2026-11-06T12:00:30Z",
            "cancel-err-1",
            true,
        )
        .expect("parse callback");
    assert_eq!(cb_req.callback_kind, CallbackKind::FilePermission);
    let err = fail_client
        .resolve_callback(
            &cb_req,
            &CallbackEvalContext {
                presented_at: "2026-11-06T12:00:05Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: Some(PresentedCallbackGrant {
                    grant: CallbackAuthorizationGrant {
                        grant_id: "grant-err-1".to_string(),
                        policy_handle: att.policy_handle.clone(),
                        decision: GrantDecision::Approve,
                    },
                    attachment_generation: 1,
                    turn_id: "turn-err-1".to_string(),
                    native_request_id: "cb-err-1".to_string(),
                }),
                await_peer_confirmation: false,
            },
        )
        .expect_err("broken writer must return CallbackResolutionError");
    assert!(!err.native_io_performed);
    assert_eq!(err.attempted_decision, Some(GrantDecision::Approve));

    // Partial write failure sets `native_io_performed == true`.
    let partial_client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(Vec::<u8>::new()),
        PartialFailWriter(CaptureWriter::default()),
    )
    .expect("construct client");
    let cb_req2 = partial_client
        .parse_callback_request(
            &json!({
                "jsonrpc": "2.0",
                "id": "cb-err-2",
                "method": "session/request_permission",
                "params": {
                    "sessionId": "<ID_31>",
                    "promptId": "turn-err-2",
                    "toolCall": {"toolCallId": "tc-err-2", "kind": "execute"}
                }
            }),
            "cb-id-err-2",
            "2026-11-06T12:00:00Z",
            "2026-11-06T12:00:30Z",
            "cancel-err-2",
            true,
        )
        .expect("parse callback");
    let err2 = partial_client
        .resolve_callback(
            &cb_req2,
            &CallbackEvalContext {
                presented_at: "2026-11-06T12:00:05Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: Some(PresentedCallbackGrant {
                    grant: CallbackAuthorizationGrant {
                        grant_id: "grant-err-2".to_string(),
                        policy_handle: att.policy_handle,
                        decision: GrantDecision::Deny,
                    },
                    attachment_generation: 1,
                    turn_id: "turn-err-2".to_string(),
                    native_request_id: "cb-err-2".to_string(),
                }),
                await_peer_confirmation: false,
            },
        )
        .expect_err("partial writer must return CallbackResolutionError");
    assert!(err2.native_io_performed);
    assert_eq!(err2.attempted_decision, Some(GrantDecision::Deny));
}

#[test]
fn malformed_and_missing_jsonrpc_frames_record_unparsed_coverage_gaps() {
    let obs_validator = schema_validator("observation-record");
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        rpc_timeout: Duration::from_millis(200),
        ..AcpControllerConfig::default()
    };

    let wire_in = concat!(
        "{not json\n",
        r#"{"method":"session/update","params":{"sessionId":"<ID_31>"}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att,
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");

    let obs1 = client
        .observe_next_notification("2026-11-06T12:00:00Z")
        .expect("obs1");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs1).expect("serialize obs1")));
    assert_eq!(obs1.event_kind, ObservationEventKind::CoverageGap);
    assert_eq!(obs1.coverage_gaps, vec![CoverageGapReason::UnparsedFrame]);

    let obs2 = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs2");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs2).expect("serialize obs2")));
    assert_eq!(obs2.event_kind, ObservationEventKind::CoverageGap);
    assert_eq!(obs2.coverage_gaps, vec![CoverageGapReason::UnparsedFrame]);
}

#[test]
fn foreign_turn_on_queue_changed_returns_unknown_and_latches_adapter_without_deadlock() {
    let outcome_validator = schema_validator("operation-outcome");
    let obs_validator = schema_validator("observation-record");
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // Peer emits a foreign runningPromptId whose runningText does NOT match our dispatched prompt.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"prompt-foreign-99","runningText":"some other prompt","runningKind":"prompt"}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let req1 = make_turn_request(
        "req-c1-start-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "claim-c1-01",
        "deliv-c1-01",
        "corr-c1-01",
        "our prompt",
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&req1, Some("our prompt"));
    assert!(outcome_validator.is_valid(&serde_json::to_value(&out1).expect("serialize out1")));
    assert_eq!(out1.outcome, OutcomeStatus::Unknown);
    assert!(out1.native_io_performed);
    assert_eq!(out1.reason_code, OutcomeReasonCode::LostAcknowledgement);
    assert_eq!(
        out1.native_correlation.as_ref().expect("corr").turn_id,
        None
    );
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    // Buffered observation must NOT claim `proves_new_turn == true`.
    let obs = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs).expect("serialize obs")));
    assert!(!obs.proves_new_turn);
    assert_eq!(obs.event_kind, ObservationEventKind::CoverageGap);

    // Subsequent mutating request must be refused pre-I/O with `UnreconciledPriorUnknownPreIo`
    // without deadlocking on `state`.
    let req2 = make_turn_request(
        "req-c1-retry-02",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "claim-c1-02",
        "deliv-c1-02",
        "corr-c1-02",
        "our prompt retry",
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&req2, Some("our prompt retry"));
    assert!(outcome_validator.is_valid(&serde_json::to_value(&out2).expect("serialize out2")));
    assert_eq!(out2.outcome, OutcomeStatus::NotSent);
    assert!(!out2.native_io_performed);
    assert_eq!(
        out2.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
}

#[test]
fn terminal_prompt_response_with_mismatched_prompt_id_latches_unknown_off_idle() {
    let obs_validator = schema_validator("observation-record");
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // StartTurn correlates `<ID_11>`, then terminal `session/prompt` response arrives with `prompt-foreign-77`.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningText":"Reply with ok","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"1","result":{"stopReason":"end_turn","_meta":{"sessionId":"<ID_31>","promptId":"prompt-foreign-77"}}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let req = make_turn_request(
        "req-c2-start-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "claim-c2-01",
        "deliv-c2-01",
        "corr-c2-01",
        "Reply with ok",
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some("Reply with ok"));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);
    assert_eq!(
        out.native_correlation
            .as_ref()
            .expect("corr")
            .turn_id
            .as_deref(),
        Some("<ID_11>")
    );

    let obs1 = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs1");
    assert_eq!(obs1.event_kind, ObservationEventKind::TurnStarted);
    assert!(obs1.proves_new_turn);

    // Pumping the terminal response with mismatched `_meta.promptId` must latch Unknown (never Idle).
    let obs2 = client
        .observe_next_notification("2026-11-06T12:00:02Z")
        .expect("obs2");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs2).expect("serialize obs2")));
    assert_eq!(obs2.event_kind, ObservationEventKind::CoverageGap);
    assert!(!obs2.proves_new_turn);
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);
}

#[test]
fn untagged_session_update_keeps_turn_id_none_and_does_not_start_phantom_turn() {
    let obs_validator = schema_validator("observation-record");
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // An untagged `agent_message_chunk` (no `promptId`) arrives before `_x.ai/queue/changed` (`<ID_11>`),
    // followed by a tagged chunk and completion for `<ID_11>`.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"pre-banner"}}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningText":"Reply with ok","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ok"}},"_meta":{"promptId":"<ID_11>"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"1","result":{"stopReason":"end_turn","_meta":{"sessionId":"<ID_31>","promptId":"<ID_11>"}}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let req = make_turn_request(
        "req-c3-start-01",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "claim-c3-01",
        "deliv-c3-01",
        "corr-c3-01",
        "Reply with ok",
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some("Reply with ok"));
    assert_eq!(out.outcome, OutcomeStatus::Accepted);
    assert_eq!(
        out.native_correlation
            .as_ref()
            .expect("corr")
            .turn_id
            .as_deref(),
        Some("<ID_11>")
    );

    // First observation is the untagged `session/update`: `turn_id` must be `None` and `proves_new_turn == false`.
    let obs1 = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs1");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs1).expect("serialize obs1")));
    assert_eq!(obs1.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(obs1.correlation.turn_id, None);
    assert!(!obs1.proves_new_turn);

    // Second observation is the real `_x.ai/queue/changed` starting `<ID_11>`.
    let obs2 = client
        .observe_next_notification("2026-11-06T12:00:02Z")
        .expect("obs2");
    assert_eq!(obs2.event_kind, ObservationEventKind::TurnStarted);
    assert_eq!(obs2.correlation.turn_id.as_deref(), Some("<ID_11>"));
    assert!(obs2.proves_new_turn);

    let obs3 = client
        .observe_next_notification("2026-11-06T12:00:03Z")
        .expect("obs3");
    assert_eq!(obs3.event_kind, ObservationEventKind::ItemLifecycle);
    assert_eq!(obs3.correlation.turn_id.as_deref(), Some("<ID_11>"));

    let obs4 = client
        .observe_next_notification("2026-11-06T12:00:04Z")
        .expect("obs4");
    assert_eq!(obs4.event_kind, ObservationEventKind::TurnCompleted);
    assert_eq!(obs4.correlation.turn_id.as_deref(), Some("<ID_11>"));
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);
}

#[test]
fn interrupt_rejects_mismatched_turn_id_pre_io_and_silent_peer_times_out_bounded() {
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_millis(40),
        ..AcpControllerConfig::default()
    };

    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_19>","runningText":"Count slowly","runningKind":"prompt"}}"#,
        "\n"
    );
    let writer = CaptureWriter::default();
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg.clone(),
        Cursor::new(wire_in.as_bytes().to_vec()),
        writer.clone(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let start_req = make_turn_request(
        "req-cancel-mismatch-start",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-cancel-mismatch-1",
        "deliv-cancel-mismatch-1",
        "corr-cancel-mismatch-1",
        "Count slowly",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        client.dispatch(&start_req, Some("Count slowly")).outcome,
        OutcomeStatus::Accepted
    );
    let bytes_after_start = writer.0.lock().expect("mutex").len();

    // Mismatched `interrupt_turn_id` must be refused pre-I/O (`NotSent` / `TargetMismatchPreIo`).
    let mut bad_cancel = make_turn_request(
        "req-cancel-mismatch-cancel",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-cancel-mismatch-2",
        "deliv-cancel-mismatch-2",
        "corr-cancel-mismatch-2",
        "",
        ObservedTargetState::InProgress,
    );
    bad_cancel.input.as_mut().expect("input").interrupt_turn_id =
        Some("wrong-turn-999".to_string());
    let cancel_out = client.dispatch(&bad_cancel, None);
    assert_eq!(cancel_out.outcome, OutcomeStatus::NotSent);
    assert!(!cancel_out.native_io_performed);
    assert_eq!(
        cancel_out.reason_code,
        OutcomeReasonCode::TargetMismatchPreIo
    );
    assert_eq!(writer.0.lock().expect("mutex").len(), bytes_after_start);

    // Silent peer that never closes stdout must time out within bounded `rpc_timeout`.
    #[cfg(unix)]
    {
        let (sock_r, _sock_w) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let silent_client = AcpControllerClient::from_stdio_streams(
            att,
            cfg,
            io::BufReader::new(sock_r),
            CaptureWriter::default(),
        )
        .expect("construct silent client");
        let t0 = std::time::Instant::now();
        let err = silent_client
            .initialize()
            .expect_err("silent peer must time out");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "silent peer timeout took too long: {err}"
        );
    }
}

#[test]
fn tool_call_update_failed_without_rejected_flag_does_not_confirm_denial() {
    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        callback_handler_registered: false,
        rpc_timeout: Duration::from_millis(40),
        ..AcpControllerConfig::default()
    };

    // Peer sends `tool_call_update` with `status == "failed"` (ordinary execution failure)
    // WITHOUT `_meta.toolNotRun == "rejected"`.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"tool_call_update","toolCallId":"<ID_29>","status":"failed"},"_meta":{"promptId":"<ID_27>"}}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att,
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");

    let perm_frame = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "session/request_permission",
        "params": {
            "sessionId": "<ID_31>",
            "promptId": "<ID_27>",
            "toolCall": {
                "toolCallId": "<ID_29>",
                "kind": "execute"
            }
        }
    });
    let cb_req = client
        .parse_callback_request(
            &perm_frame,
            "cb-tool-failed",
            "2026-11-06T12:00:00Z",
            "2026-11-06T12:00:30Z",
            "cancel-tool-failed",
            false,
        )
        .expect("parse callback");
    let ans = client
        .resolve_callback(
            &cb_req,
            &CallbackEvalContext {
                presented_at: "2026-11-06T12:00:01Z".to_string(),
                request_cancelled: false,
                request_completed: false,
                current_attachment_generation: 1,
                grant: None,
                await_peer_confirmation: true,
            },
        )
        .expect("resolve callback");
    let receipt = ans.refusal_receipt.expect("receipt");
    assert_eq!(receipt.native_ack_status, NativeAckStatus::Unknown);
}

#[test]
fn idle_permission_callback_does_not_verify_prompt_id_for_subsequent_turn_start() {
    let outcome_validator = schema_validator("operation-outcome");
    let obs_validator = schema_validator("observation-record");

    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        callback_handler_registered: false,
        ..AcpControllerConfig::default()
    };

    // Content-free `_x.ai/queue/changed` naming `<ID_99>` (with no `runningText` or `entries`).
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_99>","runningKind":"prompt"}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    // An idle `session/request_permission` naming `promptId: "<ID_99>"` must NEVER pre-seed
    // `verified_prompt_ids` without a matching prompt-text digest.
    let perm_frame = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "session/request_permission",
        "params": {
            "sessionId": "<ID_31>",
            "promptId": "<ID_99>",
            "toolCall": {
                "toolCallId": "<ID_29>",
                "kind": "execute"
            }
        }
    });
    let _cb = client
        .parse_callback_request(
            &perm_frame,
            "cb-idle-perm-1",
            "2026-11-06T12:00:00Z",
            "2026-11-06T12:00:30Z",
            "cancel-idle-perm-1",
            false,
        )
        .expect("parse callback");

    let req = make_turn_request(
        "req-idle-perm-start",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-idle-perm-1",
        "deliv-idle-perm-1",
        "corr-idle-perm-1",
        "Expected prompt text",
        ObservedTargetState::Idle,
    );
    let out = client.dispatch(&req, Some("Expected prompt text"));
    assert!(outcome_validator.is_valid(&serde_json::to_value(&out).expect("serialize out")));
    assert_eq!(out.outcome, OutcomeStatus::Unknown);
    assert_eq!(out.reason_code, OutcomeReasonCode::LostAcknowledgement);
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    let obs = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs).expect("serialize obs")));
    assert_eq!(obs.event_kind, ObservationEventKind::CoverageGap);
    assert!(!obs.proves_new_turn);
}

#[test]
fn historical_completed_prompt_id_cannot_acknowledge_subsequent_turn_dispatch() {
    let outcome_validator = schema_validator("operation-outcome");
    let obs_validator = schema_validator("observation-record");

    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // Turn 1 (`<ID_11>`) starts and completes cleanly (`id: "1"`).
    // Turn 2 (`id: "2"`) receives an immediate terminal response reusing Turn 1's historical
    // completed `promptId: "<ID_11>"` with no `promptText`.
    let wire_in = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningText":"Turn A","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"1","result":{"stopReason":"end_turn","_meta":{"sessionId":"<ID_31>","promptId":"<ID_11>"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":"2","result":{"stopReason":"end_turn","_meta":{"sessionId":"<ID_31>","promptId":"<ID_11>"}}}"#,
        "\n"
    );
    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_in.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let req1 = make_turn_request(
        "req-hist-1",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-hist-1",
        "deliv-hist-1",
        "corr-hist-1",
        "Turn A",
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&req1, Some("Turn A"));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    let _obs_start = client
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs_start");
    let obs_end = client
        .observe_next_notification("2026-11-06T12:00:02Z")
        .expect("obs_end");
    assert_eq!(obs_end.event_kind, ObservationEventKind::TurnCompleted);
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    // Dispatch Turn 2 ("Turn B") — response with historical `<ID_11>` must return `Unknown` and latch.
    let req2 = make_turn_request(
        "req-hist-2",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-hist-2",
        "deliv-hist-2",
        "corr-hist-2",
        "Turn B",
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&req2, Some("Turn B"));
    assert!(outcome_validator.is_valid(&serde_json::to_value(&out2).expect("serialize out2")));
    assert_eq!(out2.outcome, OutcomeStatus::Unknown);
    assert_eq!(out2.reason_code, OutcomeReasonCode::LostAcknowledgement);
    assert_eq!(client.local_target_state(), ObservedTargetState::Unknown);

    let obs_gap = client
        .observe_next_notification("2026-11-06T12:00:03Z")
        .expect("obs_gap");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs_gap).expect("serialize obs_gap")));
    assert_eq!(obs_gap.event_kind, ObservationEventKind::CoverageGap);
    assert!(!obs_gap.proves_new_turn);
}

#[test]
fn conflicting_prompt_text_invalidates_already_verified_prompt_id() {
    let outcome_validator = schema_validator("operation-outcome");
    let obs_validator = schema_validator("observation-record");

    let att = sample_acp_attachment();
    let cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    };

    // Subcase A: Queue entry `<ID_11>` first matches `"Expected prompt"`,
    // then a second `_x.ai/queue/changed` updates `<ID_11>` with conflicting text `"Tampered prompt"`,
    // followed by `runningPromptId: "<ID_11>"` without `runningText`.
    let wire_a = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[{"id":"<ID_11>","version":0,"kind":"prompt","text":"Expected prompt","position":0}]}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[{"id":"<ID_11>","version":1,"kind":"prompt","text":"Tampered prompt","position":0}]}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningKind":"prompt"}}"#,
        "\n"
    );
    let client_a = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg.clone(),
        Cursor::new(wire_a.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client_a");
    client_a.set_local_target_state(ObservedTargetState::Idle);

    let req_a = make_turn_request(
        "req-conflict-a",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-conflict-a",
        "deliv-conflict-a",
        "corr-conflict-a",
        "Expected prompt",
        ObservedTargetState::Idle,
    );
    let out_a = client_a.dispatch(&req_a, Some("Expected prompt"));
    assert!(outcome_validator.is_valid(&serde_json::to_value(&out_a).expect("serialize out_a")));
    assert_eq!(out_a.outcome, OutcomeStatus::Unknown);
    assert_eq!(out_a.reason_code, OutcomeReasonCode::LostAcknowledgement);
    assert_eq!(client_a.local_target_state(), ObservedTargetState::Unknown);

    // Subcase B: Turn `<ID_11>` starts cleanly, then a `session/update`
    // for `<ID_11>` arrives with conflicting `_meta.promptText`.
    let wire_b = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningText":"Expected prompt","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"<ID_31>","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"chunk"}},"_meta":{"promptId":"<ID_11>","promptText":"Conflicting prompt"}}}"#,
        "\n"
    );
    let client_b = AcpControllerClient::from_stdio_streams(
        att.clone(),
        cfg,
        Cursor::new(wire_b.as_bytes().to_vec()),
        CaptureWriter::default(),
    )
    .expect("construct client_b");
    client_b.set_local_target_state(ObservedTargetState::Idle);

    let req_b = make_turn_request(
        "req-conflict-b",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-conflict-b",
        "deliv-conflict-b",
        "corr-conflict-b",
        "Expected prompt",
        ObservedTargetState::Idle,
    );
    let out_b = client_b.dispatch(&req_b, Some("Expected prompt"));
    assert_eq!(out_b.outcome, OutcomeStatus::Accepted);

    let obs_b1 = client_b
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs_b1");
    assert_eq!(obs_b1.event_kind, ObservationEventKind::TurnStarted);

    let obs_b2 = client_b
        .observe_next_notification("2026-11-06T12:00:02Z")
        .expect("obs_b2");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs_b2).expect("serialize obs_b2")));
    assert_eq!(obs_b2.event_kind, ObservationEventKind::CoverageGap);
    assert!(!obs_b2.proves_new_turn);
    assert_eq!(client_b.local_target_state(), ObservedTargetState::Unknown);

    // Subcase C: Start prompt `<ID_11>` with matching `runningText`, then receive a
    // queue entry for `<ID_11>` with conflicting text and NO `runningPromptId`. Must immediately
    // latch `Unknown`, emit `CoverageGap`, and refuse subsequent `Interrupt` pre-I/O without any
    // extra frame.
    let wire_c = concat!(
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[],"runningPromptId":"<ID_11>","runningText":"Expected prompt","runningKind":"prompt"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"_x.ai/queue/changed","params":{"sessionId":"<ID_31>","entries":[{"id":"<ID_11>","version":1,"kind":"prompt","text":"Tampered prompt","position":0}]}}"#,
        "\n"
    );
    let writer_c = CaptureWriter::default();
    let client_c = AcpControllerClient::from_stdio_streams(
        att.clone(),
        AcpControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            ..AcpControllerConfig::default()
        },
        Cursor::new(wire_c.as_bytes().to_vec()),
        writer_c.clone(),
    )
    .expect("construct client_c");
    client_c.set_local_target_state(ObservedTargetState::Idle);

    let req_c = make_turn_request(
        "req-conflict-c",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-conflict-c-1",
        "deliv-conflict-c-1",
        "corr-conflict-c-1",
        "Expected prompt",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        client_c.dispatch(&req_c, Some("Expected prompt")).outcome,
        OutcomeStatus::Accepted
    );

    let obs_entry_start = client_c
        .observe_next_notification("2026-11-06T12:00:01Z")
        .expect("obs_entry_start");
    assert_eq!(
        obs_entry_start.event_kind,
        ObservationEventKind::TurnStarted
    );

    let obs_entry_gap = client_c
        .observe_next_notification("2026-11-06T12:00:02Z")
        .expect("obs_entry_gap");
    assert!(obs_validator.is_valid(&serde_json::to_value(&obs_entry_gap).expect("serialize")));
    assert_eq!(obs_entry_gap.event_kind, ObservationEventKind::CoverageGap);
    assert!(!obs_entry_gap.coverage_gaps.is_empty());
    assert_eq!(client_c.local_target_state(), ObservedTargetState::Unknown);

    let bytes_before_interrupt = writer_c.0.lock().expect("mutex").len();
    let mut cancel_c = make_turn_request(
        "req-conflict-c-cancel",
        &att.attachment_id,
        1,
        "<ID_31>",
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-conflict-c-2",
        "deliv-conflict-c-2",
        "corr-conflict-c-2",
        "",
        ObservedTargetState::InProgress,
    );
    cancel_c.input.as_mut().expect("input").interrupt_turn_id = Some("<ID_11>".to_string());
    let cancel_out = client_c.dispatch(&cancel_c, None);
    assert!(outcome_validator.is_valid(&serde_json::to_value(&cancel_out).expect("serialize")));
    assert_eq!(cancel_out.outcome, OutcomeStatus::NotSent);
    assert!(!cancel_out.native_io_performed);
    assert_eq!(
        writer_c.0.lock().expect("mutex").len(),
        bytes_before_interrupt
    );
}
