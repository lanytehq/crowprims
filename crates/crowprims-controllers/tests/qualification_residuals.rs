#![cfg(all(
    feature = "codex-app-server",
    feature = "acp",
    feature = "opencode-http",
    feature = "claude-stream-json"
))]
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::format_collect,
    clippy::similar_names
)]

use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use crowprims_controllers::acp::{
    AcpControllerClient, AcpControllerConfig, GROK_ACP_V1_BINARY_SHA256, GROK_ACP_V1_DIALECT_PIN,
};
use crowprims_controllers::claude::{
    build_capability_report as build_claude_capability_report, ClaudeClientConfig,
    ClaudeControllerClient, CLAUDE_STREAM_JSON_BINARY_SHA256, CLAUDE_STREAM_JSON_DIALECT_PIN,
};
use crowprims_controllers::codex_app_server::{
    CodexControllerClient, CodexControllerConfig, CODEX_STDIO_0163_BINARY_SHA256,
    CODEX_STDIO_0163_DIALECT_PIN, CODEX_STDIO_0166_BINARY_SHA256, CODEX_STDIO_0166_DIALECT_PIN,
    CODEX_UDS_0166_BINARY_SHA256, CODEX_UDS_0166_DIALECT_PIN, MAX_STREAMING_WAIT_FRAMES,
};
use crowprims_controllers::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    AuthorizationFence, CapabilityReport, ControllerOperation, CoverageGapReason,
    EndpointCoordinate, EndpointKind, EventAttribution, HarnessKind, LateReason, NarrowInput,
    ObservationEventKind, ObservedTargetState, OperationOrigin, OperationOutcome,
    OperationPrecondition, OperationRequest, OutcomeReasonCode, OutcomeStatus,
    ReconciledTargetState, ReconciliationSnapshot, TargetIdentity, TargetKind,
};
use crowprims_controllers::measure_executable_sha256;
use crowprims_controllers::opencode::{
    build_capability_report as build_opencode_capability_report, OpencodeClientConfig,
    OpencodeControllerClient, OPENCODE_HTTP_V2_BINARY_SHA256, OPENCODE_HTTP_V2_DIALECT_PIN,
};
use crowprims_controllers::recovery::{
    HostOperationLedger, LedgerError, SupervisorRecoveryAction, LEDGER_SNAPSHOT_SCHEMA_VERSION,
    MAX_HOST_LEDGER_ENTRIES,
};
use crowprims_controllers::ws_uds::{sha256_hex, WireTransport};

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

struct PartialFailWriter {
    accept_bytes: usize,
    written: usize,
    err_kind: io::ErrorKind,
}

impl Write for PartialFailWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written < self.accept_bytes {
            let n = buf.len().min(self.accept_bytes - self.written);
            self.written += n;
            Ok(n)
        } else {
            Err(io::Error::new(
                self.err_kind,
                "simulated write stall after partial bytes",
            ))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn b1a_attachment(gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b1a-codex-stdio".to_string(),
        harness: HarnessKind::Codex,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b1a-stdio".to_string(),
        credentials_handle: "cred-handle:fixture-b1a-stdio".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Thread,
            native_target_id: "thread-b1a-01".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio-cell:fixture-b1a-01".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn b1b_attachment(gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b1b-codex-uds".to_string(),
        harness: HarnessKind::Codex,
        seat_class: AgentSeatClass::Live,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::UnixSocket,
        owner_generation: gen,
        exclusive_writer: false,
        policy_handle: "policy:fixture-b1b-uds".to_string(),
        credentials_handle: "cred-handle:fixture-b1b-uds".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Thread,
            native_target_id: "thread-b1b-01".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::UnixSocketWebsocket,
            locator_handle: "uds-seat:fixture-b1b-01".to_string(),
            shared_daemon_opt_in: true,
        },
    }
}

fn b2_attachment(port: u16, gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b2-opencode-http".to_string(),
        harness: HarnessKind::Opencode,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Tcp,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b2-http".to_string(),
        credentials_handle: "cred-handle:fixture-b2-http".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: "ses_fixture_b2_01".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::LoopbackHttp,
            locator_handle: format!("loopback-http:127.0.0.1:{port}"),
            shared_daemon_opt_in: false,
        },
    }
}

fn b3_attachment(gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b3-grok-acp".to_string(),
        harness: HarnessKind::Grok,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b3-acp".to_string(),
        credentials_handle: "cred-handle:fixture-b3-acp".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: "ses-b3-grok-01".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio-cell:fixture-b3-01".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn b4_attachment(gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b4-claude-stdio".to_string(),
        harness: HarnessKind::Claude,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b4-claude".to_string(),
        credentials_handle: "cred-handle:fixture-b4-claude".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: "11111111-2222-4333-8444-555555555555".to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio:fixture-b4-01".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn make_turn_request(
    req_id: &str,
    att: &AttachmentHandle,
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
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: att.target_identity.native_target_id.clone(),
        operation: op,
        origin,
        authorization: Some(AuthorizationFence {
            claim_id: claim_id.to_string(),
            delivery_id: delivery_id.to_string(),
            content_sha256: digest.clone(),
            attachment_generation: att.owner_generation,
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

#[test]
fn executable_measurement_and_drift_or_stale_downgrade_across_a1_a4_perform_zero_io() {
    let cap_validator = schema_validator("capability-report");
    let att_validator = schema_validator("attachment-handle");
    let out_validator = schema_validator("operation-outcome");

    let dir = TempDir::new().expect("tempdir");
    let bin_path = dir.path().join("synthetic-bin");
    fs::write(&bin_path, b"#!/bin/sh\necho ok\n").expect("write synthetic binary");
    let expected_digest = sha256_hex(b"#!/bin/sh\necho ok\n");
    assert_eq!(
        measure_executable_sha256(&bin_path).expect("measure regular file"),
        expected_digest
    );

    #[cfg(unix)]
    {
        let link_path = dir.path().join("synthetic-link");
        symlink(&bin_path, &link_path).expect("create symlink");
        assert_eq!(
            measure_executable_sha256(&link_path).expect("measure symlink"),
            expected_digest
        );
    }

    // Directory must fail closed with InvalidInput.
    let sub_dir = dir.path().join("not-a-file");
    fs::create_dir(&sub_dir).expect("create subdir");
    let dir_err = measure_executable_sha256(&sub_dir).expect_err("directory must be rejected");
    assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

    // Writerless FIFO must fail closed immediately with InvalidInput without blocking in open(2).
    #[cfg(unix)]
    {
        let fifo_path = dir.path().join("writerless-fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo must succeed");
        let fifo_start = Instant::now();
        let fifo_err =
            measure_executable_sha256(&fifo_path).expect_err("writerless FIFO must be rejected");
        assert_eq!(fifo_err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            fifo_start.elapsed() < Duration::from_millis(200),
            "FIFO rejection must not block on open(2): {:?}",
            fifo_start.elapsed()
        );
    }

    // Malformed SHA-256 hex strings must be rejected pre-construction across A1-A4.
    let bad_hex = Some("not-a-valid-sha256".to_string());
    assert!(CodexControllerClient::build_capability_report(
        &b1a_attachment(1),
        &CodexControllerConfig {
            measured_runtime_executable_sha256: bad_hex.clone(),
            ..CodexControllerConfig::default()
        }
    )
    .is_err());
    assert!(AcpControllerClient::build_capability_report(
        &b3_attachment(1),
        &AcpControllerConfig {
            measured_runtime_executable_sha256: bad_hex.clone(),
            ..AcpControllerConfig::default()
        }
    )
    .is_err());
    assert!(build_opencode_capability_report(
        &b2_attachment(18080, 1),
        AgentAdapterConfidence::Qualified,
        bad_hex.as_deref(),
    )
    .is_err());
    assert!(build_claude_capability_report(
        &b4_attachment(1),
        AgentAdapterConfidence::Qualified,
        bad_hex.as_deref(),
    )
    .is_err());

    // Exact pinned SHA-256 preserves Qualified across B1a (0.163.0 + 0.166.0), B1b, B2, B3, B4.
    let b1a_att = b1a_attachment(1);
    assert!(att_validator.is_valid(&serde_json::to_value(&b1a_att).unwrap()));

    let b1a_0163_cap = CodexControllerClient::build_capability_report(
        &b1a_att,
        &CodexControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_STDIO_0163_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .expect("b1a 0.163.0 cap");
    assert_eq!(b1a_0163_cap.protocol_pin, CODEX_STDIO_0163_DIALECT_PIN);
    assert_eq!(
        b1a_0163_cap.adapter_confidence,
        AgentAdapterConfidence::Qualified
    );
    assert!(!b1a_0163_cap.operations.rejoin_owned_attachment.supported);
    assert!(cap_validator.is_valid(&serde_json::to_value(&b1a_0163_cap).unwrap()));

    let b1a_0166_cap = CodexControllerClient::build_capability_report(
        &b1a_att,
        &CodexControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_STDIO_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .expect("b1a 0.166.0 cap");
    assert_eq!(b1a_0166_cap.protocol_pin, CODEX_STDIO_0166_DIALECT_PIN);
    assert_eq!(
        b1a_0166_cap.adapter_confidence,
        AgentAdapterConfidence::Qualified
    );
    assert!(b1a_0166_cap.operations.rejoin_owned_attachment.supported);
    assert!(cap_validator.is_valid(&serde_json::to_value(&b1a_0166_cap).unwrap()));

    let b1b_att = b1b_attachment(1);
    assert!(att_validator.is_valid(&serde_json::to_value(&b1b_att).unwrap()));
    let b1b_cap = CodexControllerClient::build_capability_report(
        &b1b_att,
        &CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_UDS_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .expect("b1b cap");
    assert_eq!(b1b_cap.protocol_pin, CODEX_UDS_0166_DIALECT_PIN);
    assert_eq!(
        b1b_cap.adapter_confidence,
        AgentAdapterConfidence::Qualified
    );
    assert!(cap_validator.is_valid(&serde_json::to_value(&b1b_cap).unwrap()));

    let b2_att = b2_attachment(18081, 1);
    assert!(att_validator.is_valid(&serde_json::to_value(&b2_att).unwrap()));
    let b2_cap = build_opencode_capability_report(
        &b2_att,
        AgentAdapterConfidence::Qualified,
        Some(OPENCODE_HTTP_V2_BINARY_SHA256),
    )
    .expect("b2 cap");
    assert_eq!(b2_cap.protocol_pin, OPENCODE_HTTP_V2_DIALECT_PIN);
    assert_eq!(b2_cap.adapter_confidence, AgentAdapterConfidence::Qualified);
    assert!(cap_validator.is_valid(&serde_json::to_value(&b2_cap).unwrap()));

    let b3_att = b3_attachment(1);
    assert!(att_validator.is_valid(&serde_json::to_value(&b3_att).unwrap()));
    let b3_cap = AcpControllerClient::build_capability_report(
        &b3_att,
        &AcpControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(GROK_ACP_V1_BINARY_SHA256.to_string()),
            ..AcpControllerConfig::default()
        },
    )
    .expect("b3 cap");
    assert_eq!(b3_cap.protocol_pin, GROK_ACP_V1_DIALECT_PIN);
    assert_eq!(b3_cap.adapter_confidence, AgentAdapterConfidence::Qualified);
    assert!(cap_validator.is_valid(&serde_json::to_value(&b3_cap).unwrap()));

    let b4_att = b4_attachment(1);
    assert!(att_validator.is_valid(&serde_json::to_value(&b4_att).unwrap()));
    let b4_cap = build_claude_capability_report(
        &b4_att,
        AgentAdapterConfidence::Qualified,
        Some(CLAUDE_STREAM_JSON_BINARY_SHA256),
    )
    .expect("b4 cap");
    assert_eq!(b4_cap.protocol_pin, CLAUDE_STREAM_JSON_DIALECT_PIN);
    assert_eq!(b4_cap.adapter_confidence, AgentAdapterConfidence::Qualified);
    assert!(cap_validator.is_valid(&serde_json::to_value(&b4_cap).unwrap()));

    // Mismatched executable digest downgrades Qualified -> DriftOrStale and blocks dispatch pre-I/O (zero bytes).
    let codex_drift_writer = CaptureWriter::default();
    let codex_drift_cfg = CodexControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..CodexControllerConfig::default()
    }
    .with_measured_executable(&bin_path)
    .expect("measure synthetic bin for codex");
    let codex_drift_client = CodexControllerClient::from_stdio_streams(
        b1a_att.clone(),
        codex_drift_cfg,
        Cursor::new(Vec::<u8>::new()),
        codex_drift_writer.clone(),
    )
    .expect("codex drift client");
    assert_eq!(
        codex_drift_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    assert_eq!(
        codex_drift_client
            .capability_report()
            .runtime_executable_sha256,
        expected_digest
    );
    assert!(cap_validator
        .is_valid(&serde_json::to_value(codex_drift_client.capability_report()).unwrap()));
    codex_drift_client.set_local_target_state(ObservedTargetState::Idle);
    let codex_out = codex_drift_client.dispatch(
        &make_turn_request(
            "fixture-req-drift-b1a",
            &b1a_att,
            ControllerOperation::StartTurn,
            OperationOrigin::HostCommand,
            "fixture-claim-drift-b1a",
            "fixture-deliv-drift-b1a",
            "fixture-corr-drift-b1a",
            "ping",
            ObservedTargetState::Idle,
        ),
        Some("ping"),
    );
    assert_eq!(codex_out.outcome, OutcomeStatus::NotSent);
    assert!(!codex_out.native_io_performed);
    assert_eq!(
        codex_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(codex_drift_writer.0.lock().unwrap().is_empty());
    assert!(out_validator.is_valid(&serde_json::to_value(&codex_out).unwrap()));

    // ACP DriftOrStale zero-I/O check.
    let acp_drift_writer = CaptureWriter::default();
    let acp_drift_cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..AcpControllerConfig::default()
    }
    .with_measured_executable(&bin_path)
    .expect("measure synthetic bin for acp");
    let acp_drift_client = AcpControllerClient::from_stdio_streams(
        b3_att.clone(),
        acp_drift_cfg,
        Cursor::new(Vec::<u8>::new()),
        acp_drift_writer.clone(),
    )
    .expect("acp drift client");
    assert_eq!(
        acp_drift_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    acp_drift_client.set_local_target_state(ObservedTargetState::Idle);
    let acp_out = acp_drift_client.dispatch(
        &make_turn_request(
            "fixture-req-drift-b3",
            &b3_att,
            ControllerOperation::StartTurn,
            OperationOrigin::SignalWake,
            "fixture-claim-drift-b3",
            "fixture-deliv-drift-b3",
            "fixture-corr-drift-b3",
            "ping",
            ObservedTargetState::Idle,
        ),
        Some("ping"),
    );
    assert_eq!(acp_out.outcome, OutcomeStatus::NotSent);
    assert!(!acp_out.native_io_performed);
    assert_eq!(
        acp_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(acp_drift_writer.0.lock().unwrap().is_empty());
    assert!(out_validator.is_valid(&serde_json::to_value(&acp_out).unwrap()));

    // OpenCode DriftOrStale zero-I/O check (closed port proves zero TCP connect attempted).
    let oc_drift_cfg = OpencodeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..OpencodeClientConfig::new("pw-test", 12345)
    }
    .with_measured_executable(&bin_path)
    .expect("measure synthetic bin for opencode");
    let oc_drift_client =
        OpencodeControllerClient::new(b2_att.clone(), oc_drift_cfg).expect("opencode drift client");
    assert_eq!(
        oc_drift_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    let oc_out = oc_drift_client.dispatch(
        &make_turn_request(
            "fixture-req-drift-b2",
            &b2_att,
            ControllerOperation::StartTurn,
            OperationOrigin::SignalWake,
            "fixture-claim-drift-b2",
            "fixture-deliv-drift-b2",
            "fixture-corr-drift-b2",
            "ping",
            ObservedTargetState::Idle,
        ),
        Some("ping"),
    );
    assert_eq!(oc_out.outcome, OutcomeStatus::NotSent);
    assert!(!oc_out.native_io_performed);
    assert_eq!(
        oc_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(out_validator.is_valid(&serde_json::to_value(&oc_out).unwrap()));

    // Claude DriftOrStale zero-I/O check.
    let cl_drift_writer = CaptureWriter::default();
    let cl_drift_cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..ClaudeClientConfig::default()
    }
    .with_measured_executable(&bin_path)
    .expect("measure synthetic bin for claude");
    let cl_drift_client = ClaudeControllerClient::from_stdio_streams(
        b4_att.clone(),
        cl_drift_cfg,
        Cursor::new(Vec::<u8>::new()),
        cl_drift_writer.clone(),
    )
    .expect("claude drift client");
    assert_eq!(
        cl_drift_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    let cl_out = cl_drift_client.dispatch(
        &make_turn_request(
            "fixture-req-drift-b4",
            &b4_att,
            ControllerOperation::StartTurn,
            OperationOrigin::SignalWake,
            "fixture-claim-drift-b4",
            "fixture-deliv-drift-b4",
            "fixture-corr-drift-b4",
            "ping",
            ObservedTargetState::Idle,
        ),
        Some("ping"),
    );
    assert_eq!(cl_out.outcome, OutcomeStatus::NotSent);
    assert!(!cl_out.native_io_performed);
    assert_eq!(
        cl_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(cl_drift_writer.0.lock().unwrap().is_empty());
    assert!(out_validator.is_valid(&serde_json::to_value(&cl_out).unwrap()));
}

#[test]
fn codex_streaming_delta_budget_survives_500_deltas_without_dropping_lifecycle_or_tripping_rpc_budget(
) {
    let att = b1a_attachment(1);
    let mut wire = String::new();
    wire.push_str(
        &json!({
            "method": "turn/started",
            "params": { "threadId": "thread-b1a-01", "turn": { "id": "turn-stream-1" } }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "method": "item/started",
            "params": {
                "threadId": "thread-b1a-01",
                "turnId": "turn-stream-1",
                "item": { "id": "item-msg-1", "type": "agentMessage" }
            }
        })
        .to_string(),
    );
    wire.push('\n');
    for i in 0..500 {
        wire.push_str(
            &json!({
                "method": "item/agentMessage/delta",
                "params": {
                    "threadId": "thread-b1a-01",
                    "turnId": "turn-stream-1",
                    "itemId": "item-msg-1",
                    "delta": format!("chunk-{i}")
                }
            })
            .to_string(),
        );
        wire.push('\n');
    }
    wire.push_str(
        &json!({
            "method": "item/completed",
            "params": {
                "threadId": "thread-b1a-01",
                "turnId": "turn-stream-1",
                "item": { "id": "item-msg-1", "type": "agentMessage", "status": "completed" }
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "method": "turn/completed",
            "params": {
                "threadId": "thread-b1a-01",
                "turn": { "id": "turn-stream-1", "status": "completed" }
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "id": "1",
            "result": { "turn": { "id": "turn-stream-1" } }
        })
        .to_string(),
    );
    wire.push('\n');

    let client = CodexControllerClient::from_stdio_streams(
        att.clone(),
        CodexControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_STDIO_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
        Cursor::new(wire.into_bytes()),
        CaptureWriter::default(),
    )
    .expect("codex client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let out = client.dispatch(
        &make_turn_request(
            "fixture-req-stream-01",
            &att,
            ControllerOperation::StartTurn,
            OperationOrigin::HostCommand,
            "fixture-claim-stream-01",
            "fixture-deliv-stream-01",
            "fixture-corr-stream-01",
            "Write a long answer",
            ObservedTargetState::Idle,
        ),
        Some("Write a long answer"),
    );
    assert_eq!(out.outcome, OutcomeStatus::Accepted);
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    // Drain all 256 buffered observations and confirm TurnStarted, both ItemLifecycle events,
    // and TurnCompleted survived streaming-delta eviction intact!
    let mut kinds = Vec::new();
    while let Ok(obs) = client.observe_next_notification("2026-11-08T12:00:00Z") {
        kinds.push(obs.event_kind);
    }
    assert!(kinds.contains(&ObservationEventKind::TurnStarted));
    assert_eq!(
        kinds
            .iter()
            .filter(|&&k| k == ObservationEventKind::ItemLifecycle)
            .count(),
        2
    );
    assert!(kinds.contains(&ObservationEventKind::TurnCompleted));
    let export = client.export_evidence("fixture-scen-stream-01");
    assert!(export
        .coverage_gaps
        .contains(&CoverageGapReason::DroppedFrames));
}

#[cfg(unix)]
#[test]
fn websocket_fragment_inter_frame_timeout_recovers_while_mid_frame_timeout_and_partial_write_poison_stream(
) {
    fn unmasked_server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + payload.len());
        out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        assert!(payload.len() < 126);
        out.push(u8::try_from(payload.len()).expect("len < 126"));
        out.extend_from_slice(payload);
        out
    }

    fn complete_ws_handshake(server: &mut UnixStream) {
        let mut req_buf = [0u8; 1024];
        let mut total = 0usize;
        while !req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
            let n = server.read(&mut req_buf[total..]).expect("read ws req");
            total += n;
        }
        let req_str = String::from_utf8_lossy(&req_buf[..total]);
        let key = req_str
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .expect("Sec-WebSocket-Key")
            .trim();
        let accept = crowprims_controllers::ws_uds::sec_websocket_accept(key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        server.write_all(resp.as_bytes()).expect("write ws 101");
        server.flush().expect("flush ws 101");
    }

    // 1. Clean timeout BETWEEN WebSocket fragments preserves fragment 1 without corrupting framing.
    let (client_sock, mut server_sock) = UnixStream::pair().expect("unix pair 1");
    client_sock
        .set_read_timeout(Some(Duration::from_millis(60)))
        .expect("set read timeout");
    let client_reader = client_sock.try_clone().expect("clone client sock");
    let hs_handle = thread::spawn(move || {
        complete_ws_handshake(&mut server_sock);
        server_sock
    });
    let transport =
        WireTransport::connect_websocket(client_reader, client_sock).expect("ws connect");
    let mut server_sock = hs_handle.join().expect("join handshake");
    let (mut ws_reader, ws_writer) = transport.into_split();
    let writer_mutex = Mutex::new(ws_writer);

    // Send fragment 1 ("hello ", FIN=0, opcode=0x01), then pause past the read timeout.
    server_sock
        .write_all(&unmasked_server_frame(false, 0x01, b"hello "))
        .expect("write frag 1");
    server_sock.flush().expect("flush frag 1");

    let inter_err = ws_reader
        .recv_frame_until(
            &writer_mutex,
            Some(Instant::now() + Duration::from_millis(120)),
        )
        .expect_err("must time out waiting for continuation frame");
    assert!(matches!(
        inter_err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));

    // Now send continuation fragment 2 ("world", FIN=1, opcode=0x00) -> reassembles cleanly!
    server_sock
        .write_all(&unmasked_server_frame(true, 0x00, b"world"))
        .expect("write frag 2");
    server_sock.flush().expect("flush frag 2");
    let assembled = ws_reader
        .recv_frame_until(&writer_mutex, Some(Instant::now() + Duration::from_secs(1)))
        .expect("clean inter-fragment timeout must recover when continuation arrives");
    assert_eq!(assembled, "hello world");

    // 2. Mid-frame timeout (1 byte of header consumed, rest stalled) permanently latches framing_corrupted!
    server_sock.write_all(&[0x81]).expect("write 1 header byte");
    server_sock.flush().expect("flush 1 header byte");
    let mid_err = ws_reader
        .recv_frame_until(
            &writer_mutex,
            Some(Instant::now() + Duration::from_millis(120)),
        )
        .expect_err("mid-frame timeout");
    assert!(matches!(
        mid_err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    // Even if remaining bytes arrive afterward, the desynchronized stream fails closed with InvalidData!
    server_sock
        .write_all(&[0x02, b'o', b'k'])
        .expect("write remaining bytes");
    server_sock.flush().expect("flush remaining bytes");
    let poisoned_err = ws_reader
        .recv_frame_until(&writer_mutex, Some(Instant::now() + Duration::from_secs(1)))
        .expect_err("desynchronized WebSocket reader must fail closed");
    assert_eq!(poisoned_err.kind(), io::ErrorKind::InvalidData);

    // 2b. Trickle-byte WebSocket stream exceeding a 30 ms cumulative deadline must time out
    // promptly (never returning Ok("ok") after 105 ms) and permanently latch framing_corrupted!
    let (trickle_client, mut trickle_server) = UnixStream::pair().expect("unix pair trickle");
    trickle_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("long base read timeout");
    let trickle_reader = trickle_client.try_clone().expect("clone trickle client");
    let trickle_hs = thread::spawn(move || {
        complete_ws_handshake(&mut trickle_server);
        trickle_server
    });
    let trickle_transport =
        WireTransport::connect_websocket(trickle_reader, trickle_client).expect("ws trickle");
    let mut trickle_server = trickle_hs.join().expect("join trickle hs");
    let (mut trickle_ws_reader, trickle_ws_writer) = trickle_transport.into_split();
    let trickle_writer_mutex = Mutex::new(trickle_ws_writer);

    let sender = thread::spawn(move || {
        for (idx, b) in [0x81u8, 0x02, b'o', b'k'].into_iter().enumerate() {
            if idx > 0 {
                thread::sleep(Duration::from_millis(25));
            }
            if trickle_server.write_all(&[b]).is_err() {
                break;
            }
            let _ = trickle_server.flush();
        }
        trickle_server
    });
    let trickle_started = Instant::now();
    let trickle_err = trickle_ws_reader
        .recv_frame_until(
            &trickle_writer_mutex,
            Some(trickle_started + Duration::from_millis(30)),
        )
        .expect_err("trickled 100 ms frame must fail 30 ms cumulative deadline");
    let trickle_elapsed = trickle_started.elapsed();
    assert!(matches!(
        trickle_err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    assert!(
        trickle_elapsed < Duration::from_millis(90),
        "cumulative 30 ms WebSocket deadline took too long: {trickle_elapsed:?}"
    );
    let _trickle_server = sender.join().expect("join trickle sender");
    assert!(
        trickle_ws_reader.is_framing_corrupted(),
        "partial byte consumption before cumulative deadline expiry must corrupt WebSocket framing"
    );

    // 3. Partial write on WireWriter permanently poisons subsequent writes (`BrokenPipe`).
    let partial_transport = WireTransport::new_ndjson(
        Cursor::new(Vec::<u8>::new()),
        PartialFailWriter {
            accept_bytes: 5,
            written: 0,
            err_kind: io::ErrorKind::TimedOut,
        },
    );
    let (_nd_reader, mut nd_writer) = partial_transport.into_split();
    let (w_err, partial) = nd_writer
        .send_frame_tracked(r#"{"id":"1","method":"turn/start"}"#)
        .expect_err("partial write must error");
    assert_eq!(w_err.kind(), io::ErrorKind::TimedOut);
    assert!(partial, "must report native_io_performed == true");
    assert!(nd_writer.is_corrupted());
    let second_write = nd_writer
        .send_frame(r#"{"id":"2"}"#)
        .expect_err("poisoned writer must fail closed");
    assert_eq!(second_write.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn acp_completed_verified_turns_retained_across_next_turn_and_unattributed_permission_rejected_on_wire(
) {
    // Part A: Trailing duplicate turn_completed / prompt_complete for verified Turn 1
    // arriving AFTER Turn 2 is dispatched does NOT latch Unknown or clear Turn 2!
    let att = b3_attachment(1);
    let mut wire = String::new();
    // Turn 1 ("Prompt one")
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/queue/changed",
            "params": {
                "sessionId": "ses-b3-grok-01",
                "entries": [],
                "runningPromptId": "p-turn-1",
                "runningText": "Prompt one",
                "runningKind": "prompt"
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/session_notification",
            "params": {
                "sessionId": "ses-b3-grok-01",
                "update": {
                    "sessionUpdate": "turn_completed",
                    "prompt_id": "p-turn-1",
                    "stop_reason": "end_turn"
                }
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "id": "1",
            "result": {
                "stopReason": "end_turn",
                "_meta": { "sessionId": "ses-b3-grok-01", "promptId": "p-turn-1" }
            }
        })
        .to_string(),
    );
    wire.push('\n');

    // Turn 2 ("Prompt two") WITH trailing Turn 1 duplicate completion notifications interleaved!
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/queue/changed",
            "params": {
                "sessionId": "ses-b3-grok-01",
                "entries": [],
                "runningPromptId": "p-turn-2",
                "runningText": "Prompt two",
                "runningKind": "prompt"
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/session/prompt_complete",
            "params": {
                "sessionId": "ses-b3-grok-01",
                "promptId": "p-turn-1",
                "stopReason": "end_turn"
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/session_notification",
            "params": {
                "sessionId": "ses-b3-grok-01",
                "update": {
                    "sessionUpdate": "turn_completed",
                    "prompt_id": "p-turn-1",
                    "stop_reason": "end_turn"
                }
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/session_notification",
            "params": {
                "sessionId": "ses-b3-grok-01",
                "update": {
                    "sessionUpdate": "turn_completed",
                    "prompt_id": "p-turn-2",
                    "stop_reason": "end_turn"
                }
            }
        })
        .to_string(),
    );
    wire.push('\n');
    wire.push_str(
        &json!({
            "jsonrpc": "2.0",
            "id": "2",
            "result": {
                "stopReason": "end_turn",
                "_meta": { "sessionId": "ses-b3-grok-01", "promptId": "p-turn-2" }
            }
        })
        .to_string(),
    );
    wire.push('\n');

    let client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        AcpControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(GROK_ACP_V1_BINARY_SHA256.to_string()),
            ..AcpControllerConfig::default()
        },
        Cursor::new(wire.into_bytes()),
        CaptureWriter::default(),
    )
    .expect("acp client");
    client.set_local_target_state(ObservedTargetState::Idle);

    let out1 = client.dispatch(
        &make_turn_request(
            "fixture-req-r1b-01",
            &att,
            ControllerOperation::StartTurn,
            OperationOrigin::SignalWake,
            "fixture-claim-r1b-01",
            "fixture-deliv-r1b-01",
            "fixture-corr-r1b-01",
            "Prompt one",
            ObservedTargetState::Idle,
        ),
        Some("Prompt one"),
    );
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    let _ = client
        .observe_next_notification("2026-11-08T12:00:01Z")
        .expect("turn 1 started");
    let _ = client
        .observe_next_notification("2026-11-08T12:00:02Z")
        .expect("turn 1 completed");
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    let out2 = client.dispatch(
        &make_turn_request(
            "fixture-req-r1b-02",
            &att,
            ControllerOperation::StartTurn,
            OperationOrigin::SignalWake,
            "fixture-claim-r1b-02",
            "fixture-deliv-r1b-02",
            "fixture-corr-r1b-02",
            "Prompt two",
            ObservedTargetState::Idle,
        ),
        Some("Prompt two"),
    );
    assert_eq!(out2.outcome, OutcomeStatus::Accepted);
    // Drain Turn 2: TurnStarted -> duplicate Turn 1 prompt_complete -> duplicate Turn 1 turn_completed -> Turn 2 turn_completed!
    let t2_start = client
        .observe_next_notification("2026-11-08T12:00:03Z")
        .expect("t2 start");
    assert_eq!(t2_start.event_kind, ObservationEventKind::TurnStarted);
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    let dup1 = client
        .observe_next_notification("2026-11-08T12:00:04Z")
        .expect("dup 1");
    assert_eq!(dup1.correlation.turn_id.as_deref(), Some("p-turn-1"));
    assert_eq!(
        client.local_target_state(),
        ObservedTargetState::InProgress,
        "trailing Turn 1 completion must neither latch Unknown nor prematurely mark Turn 2 Idle"
    );

    let dup2 = client
        .observe_next_notification("2026-11-08T12:00:05Z")
        .expect("dup 2");
    assert_eq!(dup2.correlation.turn_id.as_deref(), Some("p-turn-1"));
    assert_eq!(client.local_target_state(), ObservedTargetState::InProgress);

    let t2_done = client
        .observe_next_notification("2026-11-08T12:00:06Z")
        .expect("t2 done");
    assert_eq!(t2_done.event_kind, ObservationEventKind::TurnCompleted);
    assert_eq!(t2_done.correlation.turn_id.as_deref(), Some("p-turn-2"));
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    // Part B: Foreign-session `session/request_permission` on owned stdio emits fail-closed
    // `reject-once` on wire, latches Unknown, and never enters `pending_callbacks`.
    let foreign_perm = json!({
        "jsonrpc": "2.0",
        "id": "perm-foreign-99",
        "method": "session/request_permission",
        "params": {
            "sessionId": "ses-FOREIGN-999",
            "promptId": "p-foreign-1",
            "toolCall": { "toolCallId": "tc-99", "kind": "execute", "title": "Execute rm" },
            "options": [
                { "optionId": "allow-once", "name": "Yes", "kind": "allow_once" },
                { "optionId": "reject-once", "name": "No", "kind": "reject_once" }
            ]
        }
    });
    let perm_writer = CaptureWriter::default();
    let perm_client = AcpControllerClient::from_stdio_streams(
        att.clone(),
        AcpControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            callback_handler_registered: true,
            measured_runtime_executable_sha256: Some(GROK_ACP_V1_BINARY_SHA256.to_string()),
            ..AcpControllerConfig::default()
        },
        Cursor::new(format!("{foreign_perm}\n").into_bytes()),
        perm_writer.clone(),
    )
    .expect("perm client");
    perm_client.set_local_target_state(ObservedTargetState::Idle);

    let obs = perm_client
        .observe_next_notification("2026-11-08T12:00:10Z")
        .expect("observe foreign permission");
    assert_eq!(obs.attribution, EventAttribution::SessionScopedUnattributed);
    assert!(obs
        .coverage_gaps
        .contains(&CoverageGapReason::UnattributedNotification));
    assert!(perm_client.next_pending_callback().is_none());
    assert_eq!(
        perm_client.local_target_state(),
        ObservedTargetState::Unknown
    );

    let written_raw =
        String::from_utf8(perm_writer.0.lock().unwrap().clone()).expect("utf-8 wire reply");
    let reply_val: Value = serde_json::from_str(written_raw.trim()).expect("parse wire reply");
    assert_eq!(reply_val["jsonrpc"], "2.0");
    assert_eq!(reply_val["id"], "perm-foreign-99");
    assert_eq!(reply_val["result"]["outcome"]["outcome"], "selected");
    assert_eq!(reply_val["result"]["outcome"]["optionId"], "reject-once");
}

#[cfg(unix)]
#[test]
fn background_reader_and_sse_threads_teardown_cleanly_across_acp_opencode_and_claude() {
    // 1. ACP reader thread joins cleanly when child pipe closes.
    let (acp_r, acp_w) = UnixStream::pair().expect("acp unix pair");
    let acp_client = AcpControllerClient::from_stdio_streams(
        b3_attachment(1),
        AcpControllerConfig::default(),
        BufReader::new(acp_r),
        CaptureWriter::default(),
    )
    .expect("acp client");
    drop(acp_w);
    acp_client
        .join_reader_thread()
        .expect("acp reader thread must exit cleanly without panic");
    assert!(acp_client.is_reader_thread_finished());

    // 2. Claude reader thread joins cleanly when child pipe closes.
    let (cl_r, cl_w) = UnixStream::pair().expect("claude unix pair");
    let cl_client = ClaudeControllerClient::from_stdio_streams(
        b4_attachment(1),
        ClaudeClientConfig::default(),
        BufReader::new(cl_r),
        CaptureWriter::default(),
    )
    .expect("claude client");
    drop(cl_w);
    cl_client
        .join_reader_thread()
        .expect("claude reader thread must exit cleanly without panic");
    assert!(cl_client.is_reader_thread_finished());

    // 3. OpenCode SSE reader thread shuts down and joins cleanly even while server holds SSE socket open!
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let server_hold = Arc::new(Mutex::new(Vec::<std::net::TcpStream>::new()));
    let server_hold_clone = Arc::clone(&server_hold);
    let server_thread = thread::spawn(move || {
        // Connection 1: GET /api/session
        // Connection 2: GET /api/session/active
        // Connection 3: GET /api/event (kept open indefinitely until client shuts it down!)
        for idx in 0..3 {
            let (mut s, _) = listener.accept().expect("accept");
            let mut br = BufReader::new(s.try_clone().expect("clone"));
            let mut req_line = String::new();
            br.read_line(&mut req_line).expect("read req line");
            loop {
                let mut hdr = String::new();
                br.read_line(&mut hdr).expect("read hdr");
                if hdr == "\r\n" || hdr.is_empty() {
                    break;
                }
            }
            if idx == 0 {
                let body = r#"{"data":[{"id":"ses_fixture_b2_01"}]}"#;
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            } else if idx == 1 {
                let body = r#"{"data":{}}"#;
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            } else {
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\ndata: {{\"type\":\"server.connected\",\"properties\":{{}}}}\n\n"
                )
                .unwrap();
                s.flush().unwrap();
                server_hold_clone.lock().unwrap().push(s);
            }
        }
    });

    let mut oc_cfg = OpencodeClientConfig::new("pw-test", std::process::id());
    oc_cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    let oc_client =
        OpencodeControllerClient::new(b2_attachment(port, 1), oc_cfg).expect("oc client");
    oc_client
        .verify_owned_session()
        .expect("verify owned session + open SSE");
    // Hold listener open in server thread until verify_owned_session finishes all lsof checks!
    server_thread.join().expect("server accepted 3 conns");
    assert!(!oc_client.is_sse_reader_finished());

    let start = Instant::now();
    oc_client
        .shutdown_sse_reader()
        .expect("shutdown_sse_reader must join cleanly");
    assert!(oc_client.is_sse_reader_finished());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "SSE reader shutdown must be bounded and immediate"
    );
}

#[test]
fn host_operation_ledger_enforces_no_redispatch_recovery_across_all_five_b_cells() {
    assert_eq!(
        HostOperationLedger::new("fixture-att-0", 0),
        Err(LedgerError::InvalidInitialGeneration)
    );
    assert_eq!(MAX_HOST_LEDGER_ENTRIES, 4_096);

    // Build CapabilityReports for all 5 B-cells and verify recovery classification.
    let b1a_att = b1a_attachment(1);
    let b1a_cap = CodexControllerClient::build_capability_report(
        &b1a_att,
        &CodexControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_STDIO_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .unwrap();
    let b1b_att = b1b_attachment(1);
    let b1b_cap = CodexControllerClient::build_capability_report(
        &b1b_att,
        &CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_UDS_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .unwrap();
    let b2_att = b2_attachment(18082, 1);
    let b2_cap =
        build_opencode_capability_report(&b2_att, AgentAdapterConfidence::Qualified, None).unwrap();
    let b3_att = b3_attachment(1);
    let b3_cap =
        AcpControllerClient::build_capability_report(&b3_att, &AcpControllerConfig::default())
            .unwrap();
    let b4_att = b4_attachment(1);
    let b4_cap =
        build_claude_capability_report(&b4_att, AgentAdapterConfidence::Qualified, None).unwrap();

    // B1a, B1b, B2 support reconcile-target-state -> ReconcileInPlaceOrReplace unless capacity exhausted.
    for cap in [&b1a_cap, &b1b_cap, &b2_cap] {
        assert_eq!(
            HostOperationLedger::classify_unknown_recovery(cap, false),
            SupervisorRecoveryAction::ReconcileInPlaceOrReplace
        );
        assert_eq!(
            HostOperationLedger::classify_unknown_recovery(cap, true),
            SupervisorRecoveryAction::ReplaceAttachmentAndAdvanceGeneration
        );
    }
    // B3 and B4 do NOT support reconcile-target-state -> always ReplaceAttachmentAndAdvanceGeneration.
    for cap in [&b3_cap, &b4_cap] {
        assert_eq!(
            HostOperationLedger::classify_unknown_recovery(cap, false),
            SupervisorRecoveryAction::ReplaceAttachmentAndAdvanceGeneration
        );
    }

    // Exercise durable no-redispatch AND ambiguity-fence enforcement across client reset + generation advance for all 5 B-cells!
    let cells: Vec<(AttachmentHandle, ControllerOperation, CapabilityReport)> = vec![
        (b1a_att, ControllerOperation::StartTurn, b1a_cap),
        (b1b_att, ControllerOperation::QueueTurn, b1b_cap),
        (b2_att, ControllerOperation::StartTurn, b2_cap),
        (b3_att, ControllerOperation::StartTurn, b3_cap),
        (b4_att, ControllerOperation::StartTurn, b4_cap),
    ];

    for (gen1_att, op, cap) in cells {
        let mut ledger =
            HostOperationLedger::new(gen1_att.attachment_id.clone(), 1).expect("ledger");

        let ambig_req = make_turn_request(
            "fixture-req-gen1-01",
            &gen1_att,
            op,
            OperationOrigin::SignalWake,
            "fixture-claim-ambig-01",
            "fixture-deliv-ambig-01",
            "fixture-corr-ambig-01",
            "ambiguous payload",
            ObservedTargetState::Idle,
        );
        assert!(ledger.authorize_dispatch(&ambig_req).is_ok());
        assert!(ledger
            .authorize_callback_grant(1, "fixture-grant-01")
            .is_ok());

        // Record `OutcomeStatus::Unknown` on generation 1 and verify `ambiguous_dispatch_pending` latches!
        let unknown_out = OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: ambig_req.request_id.clone(),
            attachment_id: gen1_att.attachment_id.clone(),
            attachment_generation: 1,
            operation: op,
            outcome: OutcomeStatus::Unknown,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::DisconnectAfterSend,
            native_correlation: None,
            reconciliation_snapshot: None,
        };
        ledger
            .record_dispatch_outcome(&unknown_out)
            .expect("record unknown outcome");
        assert!(ledger.is_ambiguous_dispatch_pending());

        // Supervisor replaces the attachment/client and advances generation to 2:
        let new_gen = ledger.advance_owner_generation().expect("advance to gen 2");
        assert_eq!(new_gen, 2);

        // Round-trip ledger through JSON to prove durable persistence across supervisor restarts!
        let persisted = serde_json::to_string(&ledger).expect("serialize ledger");
        let mut ledger: HostOperationLedger =
            serde_json::from_str(&persisted).expect("deserialize ledger");
        assert!(
            ledger.is_ambiguous_dispatch_pending(),
            "ambiguous_dispatch_pending must survive advance_owner_generation and JSON round-trip"
        );

        // 1. Stale generation 1 request is rejected pre-I/O.
        assert_eq!(
            ledger.authorize_dispatch(&ambig_req),
            Err(OutcomeReasonCode::GenerationMismatchPreIo)
        );

        let mut gen2_att = gen1_att.clone();
        gen2_att.owner_generation = 2;

        // 2. Fresh state-changing work at generation 2 MUST BE REJECTED pre-I/O BEFORE reconciliation/recovery!
        let premature_fresh_req = make_turn_request(
            "fixture-req-gen2-premature",
            &gen2_att,
            op,
            OperationOrigin::SignalWake,
            "fixture-claim-premature-02",
            "fixture-deliv-premature-02",
            "fixture-corr-premature-02",
            "premature work before reconciliation",
            ObservedTargetState::Idle,
        );
        assert_eq!(
            ledger.authorize_dispatch(&premature_fresh_req),
            Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
            "fresh work must be rejected while ambiguous_dispatch_pending is true"
        );

        // 3. Complete explicit recovery according to cell capability:
        if cap.operations.reconcile_target_state.supported {
            // Reconcile-capable targets MUST reject record_verified_replacement_recovery and require ReconcileTargetState!
            assert_eq!(
                ledger.record_verified_replacement_recovery(&cap, 2, true),
                Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
            );
            let rec_req = OperationRequest {
                contract: "crowprims/controllers/operation-request/v0".to_string(),
                request_id: "fixture-req-gen2-reconcile".to_string(),
                attachment_id: gen2_att.attachment_id.clone(),
                attachment_generation: 2,
                target_id: gen2_att.target_identity.native_target_id.clone(),
                operation: ControllerOperation::ReconcileTargetState,
                origin: OperationOrigin::HostCommand,
                authorization: None,
                precondition: OperationPrecondition {
                    requires_verified_idle: false,
                    observed_target_state: ObservedTargetState::Unknown,
                },
                input: None,
            };
            assert!(
                ledger.authorize_dispatch(&rec_req).is_ok(),
                "ReconcileTargetState must be permitted while ambiguous_dispatch_pending is true"
            );
            let rec_out = OperationOutcome {
                contract: "crowprims/controllers/operation-outcome/v0".to_string(),
                request_id: rec_req.request_id,
                attachment_id: gen2_att.attachment_id.clone(),
                attachment_generation: 2,
                operation: ControllerOperation::ReconcileTargetState,
                outcome: OutcomeStatus::Accepted,
                native_io_performed: true,
                retry_permitted_without_reconcile: false,
                reason_code: OutcomeReasonCode::None,
                native_correlation: None,
                reconciliation_snapshot: Some(ReconciliationSnapshot {
                    thread_status: ReconciledTargetState::Idle,
                    queued_client_correlation_ids: Vec::new(),
                    observed_turn_client_ids: vec!["fixture-corr-server-observed".to_string()],
                }),
            };
            ledger
                .record_reconciled_target_state(&rec_out)
                .expect("record reconciled target state");
            assert!(!ledger.is_ambiguous_dispatch_pending());

            // Snapshot-discovered server correlation IDs are also fenced against replay!
            let server_dup_req = make_turn_request(
                "fixture-req-gen2-server-dup",
                &gen2_att,
                op,
                OperationOrigin::SignalWake,
                "fixture-claim-server-dup",
                "fixture-deliv-server-dup",
                "fixture-corr-server-observed",
                "server observed payload",
                ObservedTargetState::Idle,
            );
            assert_eq!(
                ledger.authorize_dispatch(&server_dup_req),
                Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
            );
        } else {
            // Non-reconcile targets (B3, B4) require prior child termination + generation > ambig_gen!
            assert_eq!(
                ledger.record_verified_replacement_recovery(&cap, 2, false),
                Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
            );
            ledger
                .record_verified_replacement_recovery(&cap, 2, true)
                .expect("verified replacement recovery");
            assert!(!ledger.is_ambiguous_dispatch_pending());
        }

        // 4. Replaying the consumed `claim_id` or `delivery_id` at generation 2 is still rejected pre-I/O!
        let replayed_claim_req = make_turn_request(
            "fixture-req-gen2-replay-claim",
            &gen2_att,
            op,
            OperationOrigin::SignalWake,
            "fixture-claim-ambig-01",
            "fixture-deliv-fresh-02",
            "fixture-corr-fresh-02",
            "ambiguous payload",
            ObservedTargetState::Idle,
        );
        assert_eq!(
            ledger.authorize_dispatch(&replayed_claim_req),
            Err(OutcomeReasonCode::DigestMismatchPreIo)
        );

        // 5. Replaying the ambiguous `client_correlation_id` even under a brand-new claim/delivery at gen 2 is rejected!
        let blind_redispatch_req = make_turn_request(
            "fixture-req-gen2-blind-retry",
            &gen2_att,
            op,
            OperationOrigin::SignalWake,
            "fixture-claim-fresh-02",
            "fixture-deliv-fresh-02",
            "fixture-corr-ambig-01",
            "ambiguous payload",
            ObservedTargetState::Idle,
        );
        assert_eq!(
            ledger.authorize_dispatch(&blind_redispatch_req),
            Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
        );

        // 6. Replaying a consumed callback grant across generation advance is rejected!
        assert_eq!(
            ledger.authorize_callback_grant(2, "fixture-grant-01"),
            Err(LateReason::GenerationStale)
        );

        // 7. Prematurely attempted fresh request's claim/delivery were NOT consumed when rejected by ambiguity fence,
        // and freshly authorized work with new claim, delivery, and correlation IDs at generation 2 now succeeds!
        assert!(ledger.authorize_dispatch(&premature_fresh_req).is_ok());
        assert!(
            ledger.has_unsettled_dispatch() && ledger.is_ambiguous_dispatch_pending(),
            "write-ahead pre-I/O intent must mark ledger unsettled until outcome is recorded"
        );
        let fresh_req = make_turn_request(
            "fixture-req-gen2-fresh",
            &gen2_att,
            op,
            OperationOrigin::SignalWake,
            "fixture-claim-fresh-03",
            "fixture-deliv-fresh-03",
            "fixture-corr-fresh-03",
            "fresh work after recovery",
            ObservedTargetState::Idle,
        );
        assert_eq!(
            ledger.authorize_dispatch(&fresh_req),
            Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
            "second dispatch must be blocked while first pre-I/O dispatch remains unsettled"
        );
        let premature_settled_out = OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: premature_fresh_req.request_id.clone(),
            attachment_id: gen2_att.attachment_id.clone(),
            attachment_generation: 2,
            operation: op,
            outcome: OutcomeStatus::Accepted,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::None,
            native_correlation: None,
            reconciliation_snapshot: None,
        };
        ledger
            .record_dispatch_outcome(&premature_settled_out)
            .expect("settle first gen2 dispatch");
        assert!(!ledger.has_unsettled_dispatch() && !ledger.is_ambiguous_dispatch_pending());

        assert!(ledger.authorize_dispatch(&fresh_req).is_ok());
        let fresh_settled_out = OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: fresh_req.request_id.clone(),
            attachment_id: gen2_att.attachment_id.clone(),
            attachment_generation: 2,
            operation: op,
            outcome: OutcomeStatus::Accepted,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::None,
            native_correlation: None,
            reconciliation_snapshot: None,
        };
        ledger
            .record_dispatch_outcome(&fresh_settled_out)
            .expect("settle second gen2 dispatch");
        assert!(ledger
            .authorize_callback_grant(2, "fixture-grant-02")
            .is_ok());
    }
}

#[test]
fn host_operation_ledger_enforces_pre_io_intent_epoch_bound_reconcile_and_validated_restore() {
    assert_eq!(LEDGER_SNAPSHOT_SCHEMA_VERSION, 1);
    assert_eq!(
        HostOperationLedger::new("", 1),
        Err(LedgerError::InvalidAttachmentId)
    );
    assert_eq!(
        HostOperationLedger::new("x".repeat(129), 1),
        Err(LedgerError::InvalidAttachmentId)
    );

    // 1. Pre-I/O persisted intent blocks fresh work across crash/restore + generation advance when outcome is lost.
    let gen1_att = b1a_attachment(1);
    let mut gen2_att = gen1_att.clone();
    gen2_att.owner_generation = 2;
    let b1a_cap = CodexControllerClient::build_capability_report(
        &gen1_att,
        &CodexControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_STDIO_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .unwrap();
    let b3_cap = AcpControllerClient::build_capability_report(
        &b3_attachment(1),
        &AcpControllerConfig::default(),
    )
    .unwrap();

    let mut ledger = HostOperationLedger::new(&gen1_att.attachment_id, 1).unwrap();
    let r1 = make_turn_request(
        "fixture-preio-req-1",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-preio-claim-1",
        "fixture-preio-deliv-1",
        "fixture-preio-corr-1",
        "lost outcome turn",
        ObservedTargetState::Idle,
    );
    ledger.authorize_dispatch(&r1).unwrap();
    let durable_pre_io = serde_json::to_string(&ledger).unwrap();

    // Same-generation unsettled intent (`explicit_unknown_latched == false`, `unsettled_dispatch.is_some()`)
    // MUST block a second dispatch at generation 1 both in memory and after save/restore without generation advance!
    let r1_same_gen_second = make_turn_request(
        "fixture-preio-req-1b",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-preio-claim-1b",
        "fixture-preio-deliv-1b",
        "fixture-preio-corr-1b",
        "second turn while first is unsettled",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        ledger.authorize_dispatch(&r1_same_gen_second),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
        "unsettled pre-I/O intent must block same-generation state-changing dispatch before outcome settlement"
    );
    let mut restored_same_gen = HostOperationLedger::from_saved_json(&durable_pre_io).unwrap();
    assert!(
        restored_same_gen.has_unsettled_dispatch()
            && restored_same_gen.is_ambiguous_dispatch_pending()
    );
    assert_eq!(
        restored_same_gen.authorize_dispatch(&r1_same_gen_second),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
        "restored unsettled pre-I/O intent must block same-generation dispatch even before advance_owner_generation"
    );

    // Crash after native I/O before `record_dispatch_outcome`: restore pre-I/O snapshot and advance generation.
    let mut restored = HostOperationLedger::from_saved_json(&durable_pre_io).unwrap();
    assert!(restored.has_unsettled_dispatch() && restored.is_ambiguous_dispatch_pending());
    restored.advance_owner_generation().unwrap();
    assert!(restored.is_ambiguous_dispatch_pending());

    let r2 = make_turn_request(
        "fixture-preio-req-2",
        &gen2_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-preio-claim-2",
        "fixture-preio-deliv-2",
        "fixture-preio-corr-2",
        "premature post-crash turn",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        restored.authorize_dispatch(&r2),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
        "unsettled pre-I/O intent must block fresh work after restart and generation advance"
    );
    // Recovery on B1a: RejoinOwnedAttachment (allowed at gen 2 > 1) -> ReconcileTargetState -> fresh work unblocked.
    let rejoin_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-preio-rejoin".to_string(),
        attachment_id: gen2_att.attachment_id.clone(),
        attachment_generation: 2,
        target_id: gen2_att.target_identity.native_target_id.clone(),
        operation: ControllerOperation::RejoinOwnedAttachment,
        origin: OperationOrigin::HostCommand,
        authorization: Some(AuthorizationFence {
            claim_id: "fixture-preio-rejoin-claim".to_string(),
            delivery_id: "fixture-preio-rejoin-deliv".to_string(),
            content_sha256: sha256_hex(b""),
            attachment_generation: 2,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::RejoinOwnedAttachment,
        }),
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    restored.authorize_dispatch(&rejoin_req).unwrap();
    restored
        .record_dispatch_outcome(&OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: rejoin_req.request_id.clone(),
            attachment_id: gen2_att.attachment_id.clone(),
            attachment_generation: 2,
            operation: ControllerOperation::RejoinOwnedAttachment,
            outcome: OutcomeStatus::Accepted,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::None,
            native_correlation: None,
            reconciliation_snapshot: None,
        })
        .unwrap();
    assert!(
        restored.is_ambiguous_dispatch_pending(),
        "settling RejoinOwnedAttachment must NOT clear prior-generation lost-outcome fence before ReconcileTargetState"
    );
    assert_eq!(
        restored.record_verified_replacement_recovery(&b1a_cap, 2, true),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );
    let rec_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-preio-rec-gen2".to_string(),
        attachment_id: gen2_att.attachment_id.clone(),
        attachment_generation: 2,
        target_id: gen2_att.target_identity.native_target_id.clone(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::HostCommand,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    restored.authorize_dispatch(&rec_req).unwrap();
    restored
        .record_reconciled_target_state(&OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: rec_req.request_id.clone(),
            attachment_id: gen2_att.attachment_id.clone(),
            attachment_generation: 2,
            operation: ControllerOperation::ReconcileTargetState,
            outcome: OutcomeStatus::Accepted,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::None,
            native_correlation: None,
            reconciliation_snapshot: Some(ReconciliationSnapshot {
                thread_status: ReconciledTargetState::Idle,
                queued_client_correlation_ids: Vec::new(),
                observed_turn_client_ids: vec!["fixture-preio-corr-1".to_string()],
            }),
        })
        .unwrap();
    assert!(!restored.is_ambiguous_dispatch_pending());
    assert!(restored.authorize_dispatch(&r2).is_ok());

    // Also verify non-reconcile B3/B4 lost-outcome recovery via `record_verified_replacement_recovery`
    // (including rejecting same-generation `verified_generation == ambig_gen`).
    let mut restored_b3 = HostOperationLedger::from_saved_json(&durable_pre_io).unwrap();
    assert_eq!(
        restored_b3.record_verified_replacement_recovery(&b3_cap, 1, true),
        Err(OutcomeReasonCode::GenerationMismatchPreIo),
        "replacement recovery without advancing past the ambiguous generation must fail closed"
    );
    restored_b3.advance_owner_generation().unwrap();
    assert_eq!(
        restored_b3.authorize_dispatch(&r2),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );
    restored_b3
        .record_verified_replacement_recovery(&b3_cap, 2, true)
        .unwrap();
    assert!(!restored_b3.is_ambiguous_dispatch_pending());

    // 2. Late stale-generation `Unknown` outcome arriving after watchdog generation advance still latches ambiguity.
    let mut wd_ledger = HostOperationLedger::new(&gen1_att.attachment_id, 1).unwrap();
    wd_ledger.advance_owner_generation().unwrap();
    let late_unknown = OperationOutcome {
        contract: "crowprims/controllers/operation-outcome/v0".to_string(),
        request_id: "fixture-late-gen1-unk".to_string(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        operation: ControllerOperation::StartTurn,
        outcome: OutcomeStatus::Unknown,
        native_io_performed: true,
        retry_permitted_without_reconcile: false,
        reason_code: OutcomeReasonCode::TransportTimeout,
        native_correlation: None,
        reconciliation_snapshot: None,
    };
    assert_eq!(
        wd_ledger.record_dispatch_outcome(&late_unknown),
        Err(OutcomeReasonCode::GenerationMismatchPreIo)
    );
    assert!(
        wd_ledger.is_ambiguous_dispatch_pending(),
        "stale-generation Unknown outcome must still latch ambiguity so watchdog replacement cannot drop Unknown"
    );
    assert_eq!(
        wd_ledger.authorize_dispatch(&r2),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );

    // 3. Replayed AND delayed/out-of-order reconciliation snapshots cannot discharge a later `Unknown`.
    let mut epoch_ledger = HostOperationLedger::new(&gen1_att.attachment_id, 1).unwrap();
    let old_rec = OperationOutcome {
        contract: "crowprims/controllers/operation-outcome/v0".to_string(),
        request_id: "fixture-old-rec".to_string(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        operation: ControllerOperation::ReconcileTargetState,
        outcome: OutcomeStatus::Accepted,
        native_io_performed: true,
        retry_permitted_without_reconcile: false,
        reason_code: OutcomeReasonCode::None,
        native_correlation: None,
        reconciliation_snapshot: Some(ReconciliationSnapshot {
            thread_status: ReconciledTargetState::Idle,
            queued_client_correlation_ids: Vec::new(),
            observed_turn_client_ids: Vec::new(),
        }),
    };
    epoch_ledger
        .record_reconciled_target_state(&old_rec)
        .unwrap();

    // Start reconcile `rec-delayed` BEFORE `Unknown` occurs:
    let delayed_rec_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-delayed-rec".to_string(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        target_id: gen1_att.target_identity.native_target_id.clone(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::HostCommand,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    epoch_ledger.authorize_dispatch(&delayed_rec_req).unwrap();

    // Now dispatch `r1` and observe `Unknown`, advancing `uncertainty_epoch`:
    epoch_ledger.authorize_dispatch(&r1).unwrap();
    epoch_ledger
        .record_dispatch_outcome(&OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: r1.request_id.clone(),
            attachment_id: gen1_att.attachment_id.clone(),
            attachment_generation: 1,
            operation: ControllerOperation::StartTurn,
            outcome: OutcomeStatus::Unknown,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::DisconnectAfterSend,
            native_correlation: None,
            reconciliation_snapshot: None,
        })
        .unwrap();
    assert!(epoch_ledger.is_ambiguous_dispatch_pending());

    // Neither replayed `old_rec` nor pre-Unknown `delayed_rec` nor an un-authorized reconcile ID can clear it!
    assert_eq!(
        epoch_ledger.record_reconciled_target_state(&old_rec),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );
    let mut delayed_rec_out = old_rec.clone();
    delayed_rec_out.request_id = "fixture-delayed-rec".to_string();
    assert_eq!(
        epoch_ledger.record_reconciled_target_state(&delayed_rec_out),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );
    let mut unauth_rec_out = old_rec.clone();
    unauth_rec_out.request_id = "fixture-unauth-rec".to_string();
    assert_eq!(
        epoch_ledger.record_reconciled_target_state(&unauth_rec_out),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );
    // Current-epoch reconcile returning `ReconciledTargetState::Unknown` must ALSO fail closed without clearing ambiguity!
    let unknown_snap_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "fixture-unknown-snap-rec".to_string(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        target_id: gen1_att.target_identity.native_target_id.clone(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::HostCommand,
        authorization: None,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        input: None,
    };
    epoch_ledger.authorize_dispatch(&unknown_snap_req).unwrap();
    let mut unknown_snap_out = old_rec.clone();
    unknown_snap_out.request_id = unknown_snap_req.request_id.clone();
    unknown_snap_out.reconciliation_snapshot = Some(ReconciliationSnapshot {
        thread_status: ReconciledTargetState::Unknown,
        queued_client_correlation_ids: Vec::new(),
        observed_turn_client_ids: Vec::new(),
    });
    assert_eq!(
        epoch_ledger.record_reconciled_target_state(&unknown_snap_out),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );
    assert!(epoch_ledger.is_ambiguous_dispatch_pending());
    // Failed reconcile request ID must remain permanently consumed and cannot be re-authorized:
    assert_eq!(
        epoch_ledger.authorize_dispatch(&unknown_snap_req),
        Err(OutcomeReasonCode::DigestMismatchPreIo)
    );

    // Concurrent reconciles A and B: settling A retires B into the single-use consumed set
    // (including across save/restore), preventing B from being re-authorized to admit B's stale snapshot.
    let mut rec_a_req = delayed_rec_req.clone();
    rec_a_req.request_id = "fixture-concurrent-rec-a".to_string();
    let mut rec_b_req = delayed_rec_req.clone();
    rec_b_req.request_id = "fixture-concurrent-rec-b".to_string();
    epoch_ledger.authorize_dispatch(&rec_a_req).unwrap();
    epoch_ledger.authorize_dispatch(&rec_b_req).unwrap();

    let mut rec_a_out = old_rec.clone();
    rec_a_out.request_id = rec_a_req.request_id.clone();
    let mut stale_rec_b_out = old_rec.clone();
    stale_rec_b_out.request_id = rec_b_req.request_id.clone();

    epoch_ledger
        .record_reconciled_target_state(&rec_a_out)
        .expect("current-epoch reconcile A settles ambiguity");
    assert!(!epoch_ledger.is_ambiguous_dispatch_pending());

    let saved_after_a = serde_json::to_string(&epoch_ledger).unwrap();
    let mut restored_after_a = HostOperationLedger::from_saved_json(&saved_after_a).unwrap();

    // New write enters `Unknown`; re-authorizing B or submitting B's stale snapshot must both fail!
    let r_next = make_turn_request(
        "fixture-req-after-a",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "fixture-claim-after-a",
        "fixture-deliv-after-a",
        "fixture-corr-after-a",
        "payload after a",
        ObservedTargetState::Idle,
    );
    restored_after_a.authorize_dispatch(&r_next).unwrap();
    restored_after_a
        .record_dispatch_outcome(&OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: r_next.request_id.clone(),
            attachment_id: gen1_att.attachment_id.clone(),
            attachment_generation: 1,
            operation: ControllerOperation::StartTurn,
            outcome: OutcomeStatus::Unknown,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::DisconnectAfterSend,
            native_correlation: None,
            reconciliation_snapshot: None,
        })
        .unwrap();
    assert!(restored_after_a.is_ambiguous_dispatch_pending());
    assert_eq!(
        restored_after_a.authorize_dispatch(&rec_b_req),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "retired concurrent reconcile ID B must never be re-authorized"
    );
    assert_eq!(
        restored_after_a.record_reconciled_target_state(&stale_rec_b_out),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
        "stale snapshot from retired reconcile ID B must never clear later ambiguity"
    );
    assert!(restored_after_a.is_ambiguous_dispatch_pending());

    // Pending reconcile authorized before `advance_owner_generation()` is retired into the
    // single-use consumed set so neither re-authorizing its `request_id` nor presenting a
    // reconcile outcome carrying that pre-replacement `request_id` at the new generation can
    // discharge ambiguity (`uncertainty_epoch == 1` across the generation advance).
    let mut gen_retire_ledger = HostOperationLedger::new(&gen1_att.attachment_id, 1).unwrap();
    gen_retire_ledger.authorize_dispatch(&r1).unwrap();
    gen_retire_ledger
        .record_dispatch_outcome(&OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: r1.request_id.clone(),
            attachment_id: gen1_att.attachment_id.clone(),
            attachment_generation: 1,
            operation: ControllerOperation::StartTurn,
            outcome: OutcomeStatus::Unknown,
            native_io_performed: true,
            retry_permitted_without_reconcile: false,
            reason_code: OutcomeReasonCode::DisconnectAfterSend,
            native_correlation: None,
            reconciliation_snapshot: None,
        })
        .unwrap();
    let mut pre_adv_rec = delayed_rec_req.clone();
    pre_adv_rec.request_id = "fixture-pre-advance-rec".to_string();
    gen_retire_ledger.authorize_dispatch(&pre_adv_rec).unwrap();
    gen_retire_ledger.advance_owner_generation().unwrap();
    let saved_gen_retire = serde_json::to_string(&gen_retire_ledger).unwrap();
    let mut restored_gen_retire = HostOperationLedger::from_saved_json(&saved_gen_retire).unwrap();
    let mut post_adv_reauth = pre_adv_rec.clone();
    post_adv_reauth.attachment_generation = 2;
    assert_eq!(
        restored_gen_retire.authorize_dispatch(&post_adv_reauth),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "pending reconcile request_id retired by advance_owner_generation must never be re-authorized"
    );
    let mut post_adv_stale_out = old_rec.clone();
    post_adv_stale_out.request_id = pre_adv_rec.request_id.clone();
    post_adv_stale_out.attachment_generation = 2;
    assert_eq!(
        restored_gen_retire.record_reconciled_target_state(&post_adv_stale_out),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo),
        "reconcile authorized prior to advance_owner_generation must be retired so it cannot settle ambiguity at gen 2"
    );
    assert!(restored_gen_retire.is_ambiguous_dispatch_pending());

    // 3b. Single-use mutating `request_id` consumption, cross-namespace disjointness, and exact
    // `(request_id, attachment_generation, operation)` settlement binding:
    let mut bind_ledger = HostOperationLedger::new(&gen1_att.attachment_id, 1).unwrap();
    let turn_first = make_turn_request(
        "fixture-bind-req-first",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-bind-claim-1",
        "fixture-bind-deliv-1",
        "fixture-bind-corr-1",
        "first turn",
        ObservedTargetState::Idle,
    );
    bind_ledger.authorize_dispatch(&turn_first).unwrap();

    // Wrong-operation definite outcome (`Interrupt` carrying `StartTurn`'s `request_id` & generation)
    // MUST fail closed AND leave `turn_first`'s unsettled intent intact!
    let wrong_op_accepted = OperationOutcome {
        contract: "crowprims/controllers/operation-outcome/v0".to_string(),
        request_id: turn_first.request_id.clone(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        operation: ControllerOperation::Interrupt,
        outcome: OutcomeStatus::Accepted,
        native_io_performed: true,
        retry_permitted_without_reconcile: false,
        reason_code: OutcomeReasonCode::None,
        native_correlation: None,
        reconciliation_snapshot: None,
    };
    assert_eq!(
        bind_ledger.record_dispatch_outcome(&wrong_op_accepted),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "definite outcome with mismatched ControllerOperation must not settle pending intent"
    );
    assert!(
        bind_ledger.has_unsettled_dispatch() && bind_ledger.is_ambiguous_dispatch_pending(),
        "rejected wrong-operation outcome must leave unsettled intent intact"
    );
    // Spoofing `ReconcileTargetState` with a mutating `request_id` in either `record_dispatch_outcome`
    // or `record_reconciled_target_state` must also fail closed without clearing unsettled intent:
    let spoofed_rec_out = OperationOutcome {
        contract: "crowprims/controllers/operation-outcome/v0".to_string(),
        request_id: turn_first.request_id.clone(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        operation: ControllerOperation::ReconcileTargetState,
        outcome: OutcomeStatus::Accepted,
        native_io_performed: true,
        retry_permitted_without_reconcile: false,
        reason_code: OutcomeReasonCode::None,
        native_correlation: None,
        reconciliation_snapshot: Some(ReconciliationSnapshot {
            thread_status: ReconciledTargetState::Idle,
            queued_client_correlation_ids: Vec::new(),
            observed_turn_client_ids: Vec::new(),
        }),
    };
    assert_eq!(
        bind_ledger.record_dispatch_outcome(&spoofed_rec_out),
        Err(OutcomeReasonCode::DigestMismatchPreIo)
    );
    assert_eq!(
        bind_ledger.record_reconciled_target_state(&spoofed_rec_out),
        Err(OutcomeReasonCode::DigestMismatchPreIo)
    );
    assert!(bind_ledger.has_unsettled_dispatch() && bind_ledger.is_ambiguous_dispatch_pending());

    // Settle `turn_first` with its exact `(request_id, generation, StartTurn)` outcome:
    let first_accepted = OperationOutcome {
        contract: "crowprims/controllers/operation-outcome/v0".to_string(),
        request_id: turn_first.request_id.clone(),
        attachment_id: gen1_att.attachment_id.clone(),
        attachment_generation: 1,
        operation: ControllerOperation::StartTurn,
        outcome: OutcomeStatus::Accepted,
        native_io_performed: true,
        retry_permitted_without_reconcile: false,
        reason_code: OutcomeReasonCode::None,
        native_correlation: None,
        reconciliation_snapshot: None,
    };
    bind_ledger
        .record_dispatch_outcome(&first_accepted)
        .unwrap();
    assert!(!bind_ledger.has_unsettled_dispatch() && !bind_ledger.is_ambiguous_dispatch_pending());

    // Reusing `turn_first.request_id` with fresh claim/delivery/correlation IDs is rejected pre-I/O
    // both in memory, as a `ReconcileTargetState` request, and across save/restore + generation advance:
    let reused_id_turn = make_turn_request(
        &turn_first.request_id,
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-bind-claim-reused",
        "fixture-bind-deliv-reused",
        "fixture-bind-corr-reused",
        "reused request id turn",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        bind_ledger.authorize_dispatch(&reused_id_turn),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "consumed mutating request_id must never be re-authorized"
    );
    let mut cross_ns_rec = delayed_rec_req.clone();
    cross_ns_rec.request_id = turn_first.request_id.clone();
    assert_eq!(
        bind_ledger.authorize_dispatch(&cross_ns_rec),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "consumed mutating request_id must not be reused as ReconcileTargetState"
    );

    // Authorize a distinct second turn (`turn_second`), then replay `first_accepted`:
    // `first_accepted` MUST be rejected AND `turn_second` MUST remain unsettled, blocking `turn_third`!
    let turn_second = make_turn_request(
        "fixture-bind-req-second",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-bind-claim-2",
        "fixture-bind-deliv-2",
        "fixture-bind-corr-2",
        "second turn",
        ObservedTargetState::Idle,
    );
    bind_ledger.authorize_dispatch(&turn_second).unwrap();
    assert_eq!(
        bind_ledger.record_dispatch_outcome(&first_accepted),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "replaying a prior settled outcome must never discharge a newer unsettled intent"
    );
    assert!(bind_ledger.has_unsettled_dispatch() && bind_ledger.is_ambiguous_dispatch_pending());
    let turn_third = make_turn_request(
        "fixture-bind-req-third",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-bind-claim-3",
        "fixture-bind-deliv-3",
        "fixture-bind-corr-3",
        "third turn",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        bind_ledger.authorize_dispatch(&turn_third),
        Err(OutcomeReasonCode::UnreconciledPriorUnknownPreIo)
    );

    // Conversely, a pending or consumed `ReconcileTargetState` request_id cannot be reused as a mutating `request_id`,
    // and consumed mutating `request_id`s remain fenced across save/restore, `advance_owner_generation()`, and recovery:
    let mut rec_then_mut = HostOperationLedger::new(&gen1_att.attachment_id, 1).unwrap();
    let mut ns_rec_req = delayed_rec_req.clone();
    ns_rec_req.request_id = "fixture-ns-rec-id".to_string();
    rec_then_mut.authorize_dispatch(&ns_rec_req).unwrap();
    let collide_pending_mut = make_turn_request(
        "fixture-ns-rec-id",
        &gen1_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-ns-claim-1",
        "fixture-ns-deliv-1",
        "fixture-ns-corr-1",
        "collide pending rec",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        rec_then_mut.authorize_dispatch(&collide_pending_mut),
        Err(OutcomeReasonCode::DigestMismatchPreIo)
    );
    let mut ns_rec_out = old_rec.clone();
    ns_rec_out.request_id = "fixture-ns-rec-id".to_string();
    rec_then_mut
        .record_reconciled_target_state(&ns_rec_out)
        .unwrap();
    assert_eq!(
        rec_then_mut.authorize_dispatch(&collide_pending_mut),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "consumed ReconcileTargetState request_id must never be reused as a mutating request_id"
    );

    // Verify `turn_first.request_id` stays consumed across save/restore + `advance_owner_generation()` + replacement recovery:
    let mut bind_b3 = HostOperationLedger::new(&b3_attachment(1).attachment_id, 1).unwrap();
    let b3_gen1 = b3_attachment(1);
    let b3_gen2 = b3_attachment(2);
    let b3_r1 = make_turn_request(
        "fixture-b3-single-use-req",
        &b3_gen1,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-b3-su-claim-1",
        "fixture-b3-su-deliv-1",
        "fixture-b3-su-corr-1",
        "b3 first",
        ObservedTargetState::Idle,
    );
    bind_b3.authorize_dispatch(&b3_r1).unwrap();
    bind_b3.advance_owner_generation().unwrap();
    let saved_b3 = serde_json::to_string(&bind_b3).unwrap();
    let mut restored_bind_b3 = HostOperationLedger::from_saved_json(&saved_b3).unwrap();
    restored_bind_b3
        .record_verified_replacement_recovery(&b3_cap, 2, true)
        .unwrap();
    let b3_reused_req = make_turn_request(
        "fixture-b3-single-use-req",
        &b3_gen2,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "fixture-b3-su-claim-2",
        "fixture-b3-su-deliv-2",
        "fixture-b3-su-corr-2",
        "b3 reused req id",
        ObservedTargetState::Idle,
    );
    assert_eq!(
        restored_bind_b3.authorize_dispatch(&b3_reused_req),
        Err(OutcomeReasonCode::DigestMismatchPreIo),
        "consumed mutating request_id must survive save/restore, advance_owner_generation, and replacement recovery"
    );

    // 4. Validated deserialization rejects corrupted or invariant-violating snapshots.
    let valid_val =
        serde_json::to_value(HostOperationLedger::new("fixture-att-valid", 2).unwrap()).unwrap();
    assert!(serde_json::from_value::<HostOperationLedger>(valid_val.clone()).is_ok());
    let mutations: &[fn(&mut Value)] = &[
        |v| v["schema_version"] = json!(0),
        |v| v["schema_version"] = json!(2),
        |v| v["attachment_id"] = json!(""),
        |v| v["current_owner_generation"] = json!(0),
        |v| v["explicit_unknown_latched"] = json!(true),
        |v| {
            v["explicit_unknown_latched"] = json!(true);
            v["explicit_unknown_since_generation"] = json!(0);
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["explicit_unknown_latched"] = json!(true);
            v["explicit_unknown_since_generation"] = json!(3);
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["explicit_unknown_latched"] = json!(true);
            v["explicit_unknown_since_generation"] = json!(2);
            v["uncertainty_epoch"] = json!(0);
        },
        |v| {
            v["unsettled_dispatch"] = json!({
                "request_id": "",
                "attachment_generation": 2,
                "operation": "start-turn"
            });
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["consumed_dispatch_requests"] = json!(["req-x"]);
            v["unsettled_dispatch"] = json!({
                "request_id": "req-x",
                "attachment_generation": 3,
                "operation": "start-turn"
            });
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["consumed_dispatch_requests"] = json!(["req-x"]);
            v["unsettled_dispatch"] = json!({
                "request_id": "req-x",
                "attachment_generation": 1,
                "operation": "start-turn"
            });
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["unsettled_dispatch"] = json!({
                "request_id": "req-missing-from-consumed",
                "attachment_generation": 2,
                "operation": "start-turn"
            });
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["consumed_dispatch_requests"] = json!(["req-x"]);
            v["unsettled_dispatch"] = json!({
                "request_id": "req-x",
                "attachment_generation": 2,
                "operation": "reconcile-target-state"
            });
            v["uncertainty_epoch"] = json!(1);
        },
        |v| {
            v["consumed_dispatch_requests"] = json!(["req-overlap"]);
            v["consumed_reconcile_requests"] = json!(["req-overlap"]);
        },
        |v| {
            v["consumed_dispatch_requests"] = json!(["req-overlap"]);
            v["pending_reconcile_epochs"] = json!({ "req-overlap": 0 });
        },
        |v| {
            let over: Vec<String> = (0..=MAX_HOST_LEDGER_ENTRIES)
                .map(|i| format!("req-disp-{i}"))
                .collect();
            v["consumed_dispatch_requests"] = json!(over);
        },
        |v| {
            let over: Vec<String> = (0..=MAX_HOST_LEDGER_ENTRIES)
                .map(|i| format!("claim-{i}"))
                .collect();
            v["consumed_claims"] = json!(over);
        },
    ];
    for mutate in mutations {
        let mut bad = valid_val.clone();
        mutate(&mut bad);
        assert!(
            serde_json::from_value::<HostOperationLedger>(bad).is_err(),
            "corrupted snapshot must fail closed on restore"
        );
    }
}

#[test]
fn saturated_stdio_reader_channels_unblock_and_join_cleanly_in_acp_and_claude() {
    // 80 unread frames (> 64 bounded sync_channel capacity) followed by EOF must never deadlock join_reader_thread()!
    let mut acp_wire = Vec::new();
    for i in 0..80 {
        let line = json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/heartbeat",
            "params": { "seq": i }
        })
        .to_string();
        acp_wire.extend_from_slice(line.as_bytes());
        acp_wire.push(b'\n');
    }
    let acp_client = AcpControllerClient::from_stdio_streams(
        b3_attachment(1),
        AcpControllerConfig::default(),
        BufReader::new(Cursor::new(acp_wire)),
        CaptureWriter::default(),
    )
    .expect("acp client");
    thread::sleep(Duration::from_millis(25));
    let acp_join_start = Instant::now();
    acp_client
        .join_reader_thread()
        .expect("acp join_reader_thread must not deadlock on full channel");
    assert!(acp_join_start.elapsed() < Duration::from_millis(500));
    assert!(acp_client.is_reader_thread_finished());

    let mut claude_wire = Vec::new();
    for i in 0..80 {
        let line = json!({
            "type": "system",
            "subtype": "thinking_tokens",
            "session_id": "11111111-2222-4333-8444-555555555555",
            "tokens": i
        })
        .to_string();
        claude_wire.extend_from_slice(line.as_bytes());
        claude_wire.push(b'\n');
    }
    let claude_client = ClaudeControllerClient::from_stdio_streams(
        b4_attachment(1),
        ClaudeClientConfig::default(),
        BufReader::new(Cursor::new(claude_wire)),
        CaptureWriter::default(),
    )
    .expect("claude client");
    thread::sleep(Duration::from_millis(25));
    let claude_join_start = Instant::now();
    claude_client
        .join_reader_thread()
        .expect("claude join_reader_thread must not deadlock on full channel");
    assert!(claude_join_start.elapsed() < Duration::from_millis(500));
    assert!(claude_client.is_reader_thread_finished());
}

#[test]
fn published_qualification_metadata_matches_packet_dialect_pins_and_constants() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pins_dir = root.join("schemas/crowprims/controllers/v0/packet-v1/dialect-pins");
    let qual_dir = root.join("docs/evidence/qualification");

    let b1a_cap = CodexControllerClient::build_capability_report(
        &b1a_attachment(1),
        &CodexControllerConfig {
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_STDIO_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .unwrap();
    let b1b_cap = CodexControllerClient::build_capability_report(
        &b1b_attachment(1),
        &CodexControllerConfig {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::Qualified,
            measured_runtime_executable_sha256: Some(CODEX_UDS_0166_BINARY_SHA256.to_string()),
            ..CodexControllerConfig::default()
        },
    )
    .unwrap();
    let b2_cap = build_opencode_capability_report(
        &b2_attachment(18082, 1),
        AgentAdapterConfidence::Qualified,
        None,
    )
    .unwrap();
    let b3_cap = AcpControllerClient::build_capability_report(
        &b3_attachment(1),
        &AcpControllerConfig::default(),
    )
    .unwrap();
    let b4_cap =
        build_claude_capability_report(&b4_attachment(1), AgentAdapterConfidence::Qualified, None)
            .unwrap();

    let pairs = [
        (
            "b1a-codex-stdio.json",
            "codex-app-server-stdio-0.166.0.json",
            CODEX_STDIO_0166_DIALECT_PIN,
            CODEX_STDIO_0166_BINARY_SHA256,
            &b1a_cap,
        ),
        (
            "b1b-codex-uds-live.json",
            "codex-app-server-uds-0.166.0.json",
            CODEX_UDS_0166_DIALECT_PIN,
            CODEX_UDS_0166_BINARY_SHA256,
            &b1b_cap,
        ),
        (
            "b2-opencode-http.json",
            "opencode-http-v2-2.2.5.json",
            OPENCODE_HTTP_V2_DIALECT_PIN,
            OPENCODE_HTTP_V2_BINARY_SHA256,
            &b2_cap,
        ),
        (
            "b3-grok-acp-stdio.json",
            "grok-acp-v1-schema-1.26.0.json",
            GROK_ACP_V1_DIALECT_PIN,
            GROK_ACP_V1_BINARY_SHA256,
            &b3_cap,
        ),
        (
            "b4-claude-stream-json-stdio.json",
            "claude-stream-json-2.1.318.json",
            CLAUDE_STREAM_JSON_DIALECT_PIN,
            CLAUDE_STREAM_JSON_BINARY_SHA256,
            &b4_cap,
        ),
    ];

    let matrix_md =
        fs::read_to_string(qual_dir.join("b1-b4-matrix.md")).expect("read b1-b4-matrix.md");

    for (qual_file, pin_file, expected_pin_const, expected_sha_const, cap) in pairs {
        let qual: Value =
            serde_json::from_slice(&fs::read(qual_dir.join(qual_file)).expect("read qual json"))
                .expect("parse qual json");
        let pin: Value =
            serde_json::from_slice(&fs::read(pins_dir.join(pin_file)).expect("read pin json"))
                .expect("parse pin json");
        let cap_json = serde_json::to_value(cap).expect("serialize capability report");

        assert_eq!(qual["dialect_pin"].as_str(), Some(expected_pin_const));
        assert_eq!(pin["dialect_id"].as_str(), Some(expected_pin_const));
        assert_eq!(cap_json["protocol_pin"].as_str(), Some(expected_pin_const));
        assert_eq!(qual["adapter_id"], cap_json["adapter_id"]);
        assert_eq!(qual["control_surface"], cap_json["control_surface"]);
        assert_eq!(qual["runtime_version_pin"], cap_json["runtime_version_pin"]);
        assert_eq!(
            qual["measured_runtime_executable_sha256"].as_str(),
            Some(expected_sha_const)
        );
        if let Some(pin_sha) = pin.get("runtime_executable_sha256").and_then(Value::as_str) {
            assert_eq!(pin_sha, expected_sha_const);
        }
        assert!(
            matrix_md.contains(expected_pin_const),
            "b1-b4-matrix.md missing dialect pin {expected_pin_const}"
        );
        assert!(
            matrix_md.contains(expected_sha_const),
            "b1-b4-matrix.md missing executable digest {expected_sha_const}"
        );
    }

    // Verify historical 0.163.0 digest, dialect pin, and streaming frame budget in b1-b4-matrix.md.
    let pin_0163: Value = serde_json::from_slice(
        &fs::read(pins_dir.join("codex-app-server-stdio-0.163.0.json")).expect("read 0.163.0 pin"),
    )
    .expect("parse 0.163.0 pin");
    assert_eq!(
        pin_0163["dialect_id"].as_str(),
        Some(CODEX_STDIO_0163_DIALECT_PIN)
    );
    assert_eq!(
        pin_0163["runtime_executable_sha256"].as_str(),
        Some(CODEX_STDIO_0163_BINARY_SHA256)
    );
    assert!(matrix_md.contains(CODEX_STDIO_0163_DIALECT_PIN));
    assert!(matrix_md.contains(CODEX_STDIO_0163_BINARY_SHA256));
    assert_eq!(MAX_STREAMING_WAIT_FRAMES, 16_384);
    assert!(matrix_md.contains("MAX_STREAMING_WAIT_FRAMES = 16,384"));
}
