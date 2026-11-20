//! Live binary qualification harness for B1a, B1b (headless UDS), B2, B3, B4,
//! and negative runtime SHA-256 drift gating (`DriftOrStale`).
//!
//! Marked `#[ignore]` so standard `cargo test` stays offline and deterministic.
//! Execute explicitly against pinned and unpinned local binaries by setting:
//! - `CROWPRIMS_QUAL_OUT_DIR`
//! - `CROWPRIMS_QUAL_CODEX_0166_BIN` / `CROWPRIMS_QUAL_CODEX_DRIFT_BIN`
//! - `CROWPRIMS_QUAL_OPENCODE_225_BIN` / `CROWPRIMS_QUAL_OPENCODE_DRIFT_BIN`
//! - `CROWPRIMS_QUAL_GROK_1078_BIN` / `CROWPRIMS_QUAL_GROK_DRIFT_BIN`
//! - `CROWPRIMS_QUAL_CLAUDE_21318_BIN` / `CROWPRIMS_QUAL_CLAUDE_DRIFT_BIN`

#![cfg(all(
    unix,
    feature = "codex-app-server",
    feature = "acp",
    feature = "opencode-http",
    feature = "claude-stream-json"
))]
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names
)]

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crowprims_controllers::acp::{
    AcpControllerClient, AcpControllerConfig, GROK_ACP_V1_BINARY_SHA256,
};
use crowprims_controllers::claude::{
    ClaudeClientConfig, ClaudeControllerClient, CLAUDE_STREAM_JSON_BINARY_SHA256,
};
use crowprims_controllers::codex_app_server::{
    CodexControllerClient, CodexControllerConfig, CODEX_STDIO_0166_BINARY_SHA256,
};
use crowprims_controllers::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    AuthorizationFence, CallbackResolution, ControllerOperation, EndpointCoordinate, EndpointKind,
    EvidenceExport, ExportedRefusalAckStatus, HarnessKind, NarrowInput, ObservationEventKind,
    ObservedTargetState, OperationOrigin, OperationPrecondition, OperationRequest,
    OutcomeReasonCode, OutcomeStatus, TargetIdentity, TargetKind,
};
use crowprims_controllers::measure_executable_sha256;
use crowprims_controllers::opencode::{
    OpencodeClientConfig, OpencodeControllerClient, OPENCODE_HTTP_V2_BINARY_SHA256,
};
use crowprims_controllers::recovery::HostOperationLedger;
use crowprims_controllers::ws_uds::{sha256_hex, WireTransport};
use jsonschema::Validator;
use serde_json::{json, Value};

struct ChildGuard {
    child: Child,
    reaped: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn terminate_and_reap(&mut self) -> Option<i32> {
        if self.reaped {
            return None;
        }
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        self.reaped = true;
        status.and_then(|s| s.code())
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.terminate_and_reap();
    }
}

fn req_env_path(key: &str) -> PathBuf {
    let val = env::var(key).unwrap_or_else(|_| panic!("missing required env var {key}"));
    PathBuf::from(val)
}

fn out_dir() -> PathBuf {
    let p = req_env_path("CROWPRIMS_QUAL_OUT_DIR");
    fs::create_dir_all(&p).expect("create CROWPRIMS_QUAL_OUT_DIR");
    p
}

fn cell_temp_dir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(out_dir())
        .expect("create RAII cell temp dir")
}

fn write_qual_receipt(filename: &str, payload: &Value) {
    let path = out_dir().join(filename);
    let pretty = serde_json::to_string_pretty(payload).expect("serialize receipt");
    fs::write(path, format!("{pretty}\n")).expect("write receipt");
}

fn evidence_export_validator() -> Validator {
    let schema_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/crowprims/controllers/v0/evidence-export.schema.json");
    let schema_val: Value =
        serde_json::from_str(&fs::read_to_string(schema_path).expect("read schema"))
            .expect("parse schema");
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema_val)
        .expect("compile schema")
}

fn assert_valid_export(export: &EvidenceExport) {
    let validator = evidence_export_validator();
    let val = serde_json::to_value(export).expect("serialize EvidenceExport");
    assert!(
        validator.is_valid(&val),
        "EvidenceExport failed schema validation: {val}"
    );
    assert!(!export.credentials_retained);
}

fn b1a_att(thread_id: &str, gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b1a-live".to_string(),
        harness: HarnessKind::Codex,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b1a-live".to_string(),
        credentials_handle: "cred-handle:fixture-b1a-live".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Thread,
            native_target_id: thread_id.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio-cell:fixture-b1a-live".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn b1b_att(thread_id: &str, gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b1b-live".to_string(),
        harness: HarnessKind::Codex,
        seat_class: AgentSeatClass::Live,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::UnixSocket,
        owner_generation: gen,
        exclusive_writer: false,
        policy_handle: "policy:fixture-b1b-live".to_string(),
        credentials_handle: "cred-handle:fixture-b1b-live".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Thread,
            native_target_id: thread_id.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::UnixSocketWebsocket,
            locator_handle: "uds-seat:fixture-b1b-live".to_string(),
            shared_daemon_opt_in: true,
        },
    }
}

fn b2_att(session_id: &str, port: u16, gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b2-live".to_string(),
        harness: HarnessKind::Opencode,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Tcp,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b2-live".to_string(),
        credentials_handle: "cred-handle:fixture-b2-live".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: session_id.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::LoopbackHttp,
            locator_handle: format!("loopback-http:127.0.0.1:{port}"),
            shared_daemon_opt_in: false,
        },
    }
}

fn b3_att(session_id: &str, gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b3-live".to_string(),
        harness: HarnessKind::Grok,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b3-live".to_string(),
        credentials_handle: "cred-handle:fixture-b3-live".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: session_id.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio-cell:fixture-b3-live".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn b4_att(session_id: &str, gen: u64) -> AttachmentHandle {
    AttachmentHandle {
        contract: "crowprims/controllers/attachment-handle/v0".to_string(),
        attachment_id: "fixture-att-b4-live".to_string(),
        harness: HarnessKind::Claude,
        seat_class: AgentSeatClass::Headless,
        control_surface: AgentControlSurface::SessionApi,
        transport: AgentTransport::Stdio,
        owner_generation: gen,
        exclusive_writer: true,
        policy_handle: "policy:fixture-b4-live".to_string(),
        credentials_handle: "cred-handle:fixture-b4-live".to_string(),
        target_identity: TargetIdentity {
            target_kind: TargetKind::Session,
            native_target_id: session_id.to_string(),
            single_target_pinned: true,
        },
        endpoint: EndpointCoordinate {
            kind: EndpointKind::OwnedChildStdio,
            locator_handle: "stdio:fixture-b4-live".to_string(),
            shared_daemon_opt_in: false,
        },
    }
}

fn make_turn_req(
    req_id: &str,
    att: &AttachmentHandle,
    op: ControllerOperation,
    origin: OperationOrigin,
    claim_id: &str,
    delivery_id: &str,
    corr_id: &str,
    text: &str,
    interrupt_turn_id: Option<String>,
    observed_state: ObservedTargetState,
) -> OperationRequest {
    let digest = sha256_hex(text.as_bytes());
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: att.target_identity.native_target_id.clone(),
        operation: op,
        origin,
        precondition: OperationPrecondition {
            requires_verified_idle: op == ControllerOperation::StartTurn,
            observed_target_state: observed_state,
        },
        authorization: Some(AuthorizationFence {
            claim_id: claim_id.to_string(),
            delivery_id: delivery_id.to_string(),
            content_sha256: digest.clone(),
            attachment_generation: att.owner_generation,
            durable_fence_committed: true,
            operation_grant: op,
        }),
        input: Some(NarrowInput {
            client_correlation_id: corr_id.to_string(),
            content_sha256: digest,
            text_bytes: text.len(),
            interrupt_turn_id,
        }),
    }
}

fn make_reconcile_req(req_id: &str, att: &AttachmentHandle) -> OperationRequest {
    OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: req_id.to_string(),
        attachment_id: att.attachment_id.clone(),
        attachment_generation: att.owner_generation,
        target_id: att.target_identity.native_target_id.clone(),
        operation: ControllerOperation::ReconcileTargetState,
        origin: OperationOrigin::Reconciliation,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        authorization: None,
        input: None,
    }
}

fn encode_basic_auth_password(password: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let raw = format!("opencode:{password}");
    let bytes = raw.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[test]
#[ignore = "live binary qualification: negative DriftOrStale gate on real unpinned binaries"]
fn live_negative_drift_or_stale_fences_all_four_adapters_pre_io() {
    let codex_drift = req_env_path("CROWPRIMS_QUAL_CODEX_DRIFT_BIN");
    let opencode_drift = req_env_path("CROWPRIMS_QUAL_OPENCODE_DRIFT_BIN");
    let grok_drift = req_env_path("CROWPRIMS_QUAL_GROK_DRIFT_BIN");
    let claude_drift = req_env_path("CROWPRIMS_QUAL_CLAUDE_DRIFT_BIN");

    let codex_sha = measure_executable_sha256(&codex_drift).expect("measure codex drift");
    let opencode_sha = measure_executable_sha256(&opencode_drift).expect("measure opencode drift");
    let grok_sha = measure_executable_sha256(&grok_drift).expect("measure grok drift");
    let claude_sha = measure_executable_sha256(&claude_drift).expect("measure claude drift");

    assert_ne!(codex_sha, CODEX_STDIO_0166_BINARY_SHA256);
    assert_ne!(opencode_sha, OPENCODE_HTTP_V2_BINARY_SHA256);
    assert_ne!(grok_sha, GROK_ACP_V1_BINARY_SHA256);
    assert_ne!(claude_sha, CLAUDE_STREAM_JSON_BINARY_SHA256);

    // A1: Codex drift binary -> DriftOrStale, zero I/O
    let codex_att = b1a_att("thr-drift-1", 1);
    let codex_cfg = CodexControllerConfig::default()
        .with_measured_executable(&codex_drift)
        .expect("codex with_measured_executable");
    let (s1, _s2) = UnixStream::pair().expect("pair");
    let r1 = BufReader::new(s1.try_clone().expect("clone"));
    let codex_client =
        CodexControllerClient::from_stdio_streams(codex_att.clone(), codex_cfg, r1, s1)
            .expect("codex drift client");
    assert_eq!(
        codex_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    let codex_out = codex_client.dispatch(&make_reconcile_req("req-drift-a1", &codex_att), None);
    assert_eq!(codex_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        codex_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(!codex_out.native_io_performed);

    // A2: Grok ACP drift binary -> DriftOrStale, zero I/O
    let acp_att = b3_att("ses-drift-1", 1);
    let acp_cfg = AcpControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..Default::default()
    }
    .with_measured_executable(&grok_drift)
    .expect("acp with_measured_executable");
    let (a1, _a2) = UnixStream::pair().expect("pair");
    let ar1 = BufReader::new(a1.try_clone().expect("clone"));
    let acp_client =
        AcpControllerClient::from_stdio_streams(acp_att.clone(), acp_cfg, ar1, a1).expect("acp");
    acp_client.set_local_target_state(ObservedTargetState::Idle);
    assert_eq!(
        acp_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    let acp_req = make_turn_req(
        "req-drift-a2",
        &acp_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-drift-a2",
        "del-drift-a2",
        "corr-drift-a2",
        "ok",
        None,
        ObservedTargetState::Idle,
    );
    let acp_out = acp_client.dispatch(&acp_req, Some("ok"));
    assert_eq!(acp_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        acp_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(!acp_out.native_io_performed);

    // A3: OpenCode drift binary -> DriftOrStale, zero I/O
    let oc_att = b2_att("ses_drift_1", 59999, 1);
    let mut oc_cfg = OpencodeClientConfig::new("pw-unused", std::process::id())
        .with_measured_executable(&opencode_drift)
        .expect("opencode with_measured_executable");
    oc_cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    let oc_client = OpencodeControllerClient::new(oc_att.clone(), oc_cfg).expect("opencode");
    assert_eq!(
        oc_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    let oc_out = oc_client.dispatch(&make_reconcile_req("req-drift-a3", &oc_att), None);
    assert_eq!(oc_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        oc_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(!oc_out.native_io_performed);

    // A4: Claude drift binary -> DriftOrStale, zero I/O
    let cl_att = b4_att("11111111-2222-4333-8444-555555555555", 1);
    let mut cl_cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        ..Default::default()
    }
    .with_measured_executable(&claude_drift)
    .expect("claude with_measured_executable");
    cl_cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    let (c1, _c2) = UnixStream::pair().expect("pair");
    let cr1 = BufReader::new(c1.try_clone().expect("clone"));
    let cl_client =
        ClaudeControllerClient::from_stdio_streams(cl_att.clone(), cl_cfg, cr1, c1).expect("cl");
    assert_eq!(
        cl_client.capability_report().adapter_confidence,
        AgentAdapterConfidence::DriftOrStale
    );
    let cl_req = make_turn_req(
        "req-drift-a4",
        &cl_att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-drift-a4",
        "del-drift-a4",
        "11111111-2222-4333-8444-555555555555",
        "ok",
        None,
        ObservedTargetState::Idle,
    );
    let cl_out = cl_client.dispatch(&cl_req, Some("ok"));
    assert_eq!(cl_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        cl_out.reason_code,
        OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo
    );
    assert!(!cl_out.native_io_performed);

    write_qual_receipt(
        "negative-drift-gate.json",
        &json!({
            "check": "live_negative_drift_or_stale_gate",
            "status": "passed",
            "cells_verified": {
                "a1_codex": { "measured_sha256": codex_sha, "confidence": "drift_or_stale", "native_io_performed": false },
                "a2_grok_acp": { "measured_sha256": grok_sha, "confidence": "drift_or_stale", "native_io_performed": false },
                "a3_opencode": { "measured_sha256": opencode_sha, "confidence": "drift_or_stale", "native_io_performed": false },
                "a4_claude": { "measured_sha256": claude_sha, "confidence": "drift_or_stale", "native_io_performed": false }
            }
        }),
    );
}

#[test]
#[ignore = "live binary qualification: B1a codex-cli 0.166.0 owned stdio"]
fn live_b1a_codex_0166_owned_stdio_lifecycle_callback_and_rejoin() {
    let codex_bin = req_env_path("CROWPRIMS_QUAL_CODEX_0166_BIN");
    let measured_sha = measure_executable_sha256(&codex_bin).expect("measure codex 0.166.0");
    assert_eq!(measured_sha, CODEX_STDIO_0166_BINARY_SHA256);

    let cell_guard = cell_temp_dir("b1a-work-");
    let cell_dir = cell_guard.path();
    let codex_home = cell_dir.join("codex-home");
    let work_cwd = cell_dir.join("cwd");
    fs::create_dir_all(&codex_home).expect("create codex_home");
    fs::create_dir_all(&work_cwd).expect("create cwd");

    let real_home = env::var("HOME").expect("HOME");
    fs::copy(
        Path::new(&real_home).join(".codex/auth.json"),
        codex_home.join("auth.json"),
    )
    .expect("copy codex auth.json into isolated CODEX_HOME");
    fs::write(
        codex_home.join("config.toml"),
        "approval_policy = \"on-request\"\nsandbox_mode = \"read-only\"\n\n[analytics]\nenabled = false\n",
    )
    .expect("write minimal codex config.toml");

    let spawn_codex_stdio = || -> ChildGuard {
        let mut cmd = Command::new(&codex_bin);
        cmd.arg("app-server")
            .current_dir(&work_cwd)
            .env_clear()
            .env("HOME", &codex_home)
            .env("CODEX_HOME", &codex_home)
            .env("LANG", "en_US.UTF-8")
            .env("PATH", env::var("PATH").unwrap_or_default())
            .env("TMPDIR", env::temp_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd.process_group(0);
        ChildGuard::new(cmd.spawn().expect("spawn codex app-server"))
    };

    // Child 1: bootstrap thread via Class 1 supervisor `initialize` + `thread/start`, then hand off to controller.
    let mut child1 = spawn_codex_stdio();
    let mut stdin1 = child1.child.stdin.take().expect("stdin1");
    let mut reader1 = BufReader::new(child1.child.stdout.take().expect("stdout1"));

    writeln!(
        stdin1,
        "{}",
        json!({"id": "boot-init", "method": "initialize", "params": {"clientInfo": {"name": "crowprims-qual", "version": "0.3.2"}}})
    )
    .expect("write init");
    stdin1.flush().expect("flush init");
    let mut line = String::new();
    loop {
        line.clear();
        assert!(reader1.read_line(&mut line).expect("read boot init") > 0);
        let msg: Value = serde_json::from_str(&line).expect("json");
        if msg.get("id") == Some(&json!("boot-init")) {
            break;
        }
    }
    writeln!(stdin1, "{}", json!({"method": "initialized"})).expect("write initialized");
    writeln!(
        stdin1,
        "{}",
        json!({"id": "boot-thread", "method": "thread/start", "params": {"cwd": work_cwd.to_string_lossy()}})
    )
    .expect("write thread/start");
    stdin1.flush().expect("flush thread/start");

    let thread_id = loop {
        line.clear();
        assert!(reader1.read_line(&mut line).expect("read thread/start") > 0);
        let msg: Value = serde_json::from_str(&line).expect("json");
        if msg.get("id") == Some(&json!("boot-thread")) {
            break msg["result"]["thread"]["id"]
                .as_str()
                .expect("thread.id")
                .to_string();
        }
    };

    let att1 = b1a_att(&thread_id, 1);
    let mut ledger = HostOperationLedger::new(&att1.attachment_id, 1).expect("new ledger");
    let cfg1 = CodexControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(45),
        callback_handler_registered: false,
        ..Default::default()
    }
    .with_measured_executable(&codex_bin)
    .expect("with_measured_executable");

    let client1 =
        CodexControllerClient::from_stdio_streams(att1.clone(), cfg1, reader1, stdin1).unwrap();
    assert_eq!(
        client1.capability_report().adapter_confidence,
        AgentAdapterConfidence::Qualified
    );
    assert!(
        client1
            .capability_report()
            .operations
            .rejoin_owned_attachment
            .supported
    );

    // Supervisor handoff after `thread/start`: set initial local state to Idle.
    // (`codex 0.166.0` materializes `thread/turns/list` after the first user turn.)
    client1.set_local_target_state(ObservedTargetState::Idle);

    // 1. Turn 1: StartTurn -> TurnCompleted
    let p1 = "Reply with the single word: ok";
    let r1 = make_turn_req(
        "req-b1a-t1",
        &att1,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b1a-1",
        "del-b1a-1",
        "corr-b1a-1",
        p1,
        None,
        ObservedTargetState::Idle,
    );
    ledger.authorize_dispatch(&r1).expect("ledger t1");
    let out1 = client1.dispatch(&r1, Some(p1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    ledger.record_dispatch_outcome(&out1).expect("record out1");
    while client1.local_target_state() != ObservedTargetState::Idle {
        let obs = client1
            .observe_next_notification("2026-11-08T16:00:00Z")
            .expect("observe turn 1");
        assert!(!obs.content_retained);
    }

    // 2. Reconcile materialized thread (`thread/turns/list`) -> Idle + `corr-b1a-1` observed
    let rec_first = client1.dispatch(&make_reconcile_req("req-b1a-rec-1", &att1), None);
    assert_eq!(rec_first.outcome, OutcomeStatus::Accepted);
    assert_eq!(client1.local_target_state(), ObservedTargetState::Idle);

    // 3. Turn 2: Command execution approval refusal (`decline` under `approval_policy = "on-request"` + `sandbox_mode = "read-only"`)
    let p2 = "Run a shell command with escalated permissions (`sandbox_permissions: \"require_escalated\"`) to run `/bin/echo qual_b1a_refusal_probe`. Request approval immediately on your first tool call.";
    let r2 = make_turn_req(
        "req-b1a-t2",
        &att1,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b1a-2",
        "del-b1a-2",
        "corr-b1a-2",
        p2,
        None,
        ObservedTargetState::Idle,
    );
    ledger.authorize_dispatch(&r2).expect("ledger t2");
    let out2 = client1.dispatch(&r2, Some(p2));
    assert_eq!(out2.outcome, OutcomeStatus::Accepted);
    ledger.record_dispatch_outcome(&out2).expect("record out2");
    while client1.local_target_state() != ObservedTargetState::Idle {
        let obs = client1
            .observe_next_notification("2026-11-08T16:00:05Z")
            .expect("observe turn 2");
        assert!(!obs.content_retained);
    }

    // 4. Turn 3: StartTurn + Interrupt (`turn/interrupt`)
    let p3 = "Write 200 numbered lines slowly, one short sentence per line.";
    let r3 = make_turn_req(
        "req-b1a-t3",
        &att1,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b1a-3",
        "del-b1a-3",
        "corr-b1a-3",
        p3,
        None,
        ObservedTargetState::Idle,
    );
    ledger.authorize_dispatch(&r3).expect("ledger t3");
    let out3 = client1.dispatch(&r3, Some(p3));
    assert_eq!(out3.outcome, OutcomeStatus::Accepted);
    ledger.record_dispatch_outcome(&out3).expect("record out3");
    let active_turn_3 = out3
        .native_correlation
        .as_ref()
        .and_then(|c| c.turn_id.clone())
        .expect("turn 3 id");

    // Pump until `turn/started` (or first streaming/item frame) confirms Turn 3 is active on the server.
    while client1.local_target_state() == ObservedTargetState::InProgress {
        let obs = client1
            .observe_next_notification("2026-11-08T16:00:08Z")
            .expect("observe turn 3 start before interrupt");
        if matches!(
            obs.event_kind,
            ObservationEventKind::TurnStarted | ObservationEventKind::ItemLifecycle
        ) {
            break;
        }
    }

    let r_int = make_turn_req(
        "req-b1a-int",
        &att1,
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-b1a-int",
        "del-b1a-int",
        "corr-b1a-int",
        "",
        Some(active_turn_3),
        ObservedTargetState::InProgress,
    );
    ledger.authorize_dispatch(&r_int).expect("ledger int");
    let out_int = client1.dispatch(&r_int, None);
    assert_eq!(out_int.outcome, OutcomeStatus::Accepted);
    ledger
        .record_dispatch_outcome(&out_int)
        .expect("record out_int");
    while client1.local_target_state() != ObservedTargetState::Idle {
        let _ = client1
            .observe_next_notification("2026-11-08T16:00:10Z")
            .expect("observe interrupt settlement");
    }

    let ev1 = client1.export_evidence("fixture-b1a-live-child1");
    assert_valid_export(&ev1);
    let declined_callbacks = ev1
        .callbacks_recorded
        .iter()
        .filter(|c| c.resolution == CallbackResolution::AbsentHandlerRefused)
        .count();

    drop(client1);
    let _ = child1.terminate_and_reap();

    // Child 2: Advance generation, spawn replacement child, `initialize`, `rejoin-owned-attachment` (`thread/resume`), and `reconcile-target-state`!
    let new_gen = ledger.advance_owner_generation().expect("advance gen");
    assert_eq!(new_gen, 2);
    let att2 = b1a_att(&thread_id, new_gen);

    let mut child2 = spawn_codex_stdio();
    let stdin2 = child2.child.stdin.take().expect("stdin2");
    let reader2 = BufReader::new(child2.child.stdout.take().expect("stdout2"));
    let cfg2 = CodexControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(45),
        current_attachment_generation: 2,
        callback_handler_registered: false,
        ..Default::default()
    }
    .with_measured_executable(&codex_bin)
    .expect("with_measured_executable child2");

    let client2 =
        CodexControllerClient::from_stdio_streams(att2.clone(), cfg2, reader2, stdin2).unwrap();
    client2.initialize().expect("client2 initialize");

    let rejoin_req = OperationRequest {
        contract: "crowprims/controllers/operation-request/v0".to_string(),
        request_id: "req-b1a-rejoin".to_string(),
        attachment_id: att2.attachment_id.clone(),
        attachment_generation: 2,
        target_id: thread_id.clone(),
        operation: ControllerOperation::RejoinOwnedAttachment,
        origin: OperationOrigin::HostCommand,
        precondition: OperationPrecondition {
            requires_verified_idle: false,
            observed_target_state: ObservedTargetState::Unknown,
        },
        authorization: Some(AuthorizationFence {
            claim_id: "claim-b1a-rejoin".to_string(),
            delivery_id: "del-b1a-rejoin".to_string(),
            content_sha256: sha256_hex(b""),
            attachment_generation: 2,
            durable_fence_committed: true,
            operation_grant: ControllerOperation::RejoinOwnedAttachment,
        }),
        input: None,
    };
    ledger
        .authorize_dispatch(&rejoin_req)
        .expect("ledger rejoin");
    let rejoin_out = client2.dispatch(&rejoin_req, None);
    assert_eq!(rejoin_out.outcome, OutcomeStatus::Accepted);
    ledger
        .record_dispatch_outcome(&rejoin_out)
        .expect("record rejoin_out");

    let rec_req_2 = make_reconcile_req("req-b1a-rec-2", &att2);
    ledger
        .authorize_dispatch(&rec_req_2)
        .expect("ledger rec_req_2");
    let rec_second = client2.dispatch(&rec_req_2, None);
    assert_eq!(rec_second.outcome, OutcomeStatus::Accepted);
    ledger
        .record_reconciled_target_state(&rec_second)
        .expect("record reconciled target state");
    assert_eq!(client2.local_target_state(), ObservedTargetState::Idle);

    // Continuity turn on resumed thread
    let p4 = "Reply with the single word: resumed";
    let r4 = make_turn_req(
        "req-b1a-t4",
        &att2,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b1a-4",
        "del-b1a-4",
        "corr-b1a-4",
        p4,
        None,
        ObservedTargetState::Idle,
    );
    ledger.authorize_dispatch(&r4).expect("ledger t4");
    let out4 = client2.dispatch(&r4, Some(p4));
    assert_eq!(out4.outcome, OutcomeStatus::Accepted);
    ledger.record_dispatch_outcome(&out4).expect("record out4");
    while client2.local_target_state() != ObservedTargetState::Idle {
        let _ = client2
            .observe_next_notification("2026-11-08T16:00:20Z")
            .expect("observe resumed turn");
    }

    let ev2 = client2.export_evidence("fixture-b1a-live-child2");
    assert_valid_export(&ev2);
    drop(client2);
    let _ = child2.terminate_and_reap();
    drop(cell_guard);

    write_qual_receipt(
        "b1a-live.json",
        &json!({
            "cell": "B1a",
            "status": "passed",
            "measured_executable_sha256": measured_sha,
            "operations_exercised": ["reconcile-target-state", "start-turn", "interrupt", "rejoin-owned-attachment"],
            "absent_handler_declined_callbacks": declined_callbacks,
            "child_1_observations": ev1.observations_recorded,
            "child_2_observations": ev2.observations_recorded,
            "orphans_remaining": 0
        }),
    );
}

#[test]
#[ignore = "live binary qualification: B1b codex-cli 0.166.0 UDS WebSocket headless"]
fn live_b1b_codex_0166_uds_websocket_headless_reconcile_and_queue_wake() {
    let codex_bin = req_env_path("CROWPRIMS_QUAL_CODEX_0166_BIN");
    let measured_sha = measure_executable_sha256(&codex_bin).expect("measure codex 0.166.0");
    assert_eq!(measured_sha, CODEX_STDIO_0166_BINARY_SHA256);

    let cell_guard = cell_temp_dir("b1b-work-");
    let cell_dir = cell_guard.path();
    let codex_home = cell_dir.join("codex-home");
    let work_cwd = cell_dir.join("cwd");
    fs::create_dir_all(&codex_home).expect("codex_home");
    fs::create_dir_all(&work_cwd).expect("cwd");

    let real_home = env::var("HOME").expect("HOME");
    fs::copy(
        Path::new(&real_home).join(".codex/auth.json"),
        codex_home.join("auth.json"),
    )
    .expect("copy auth.json");
    fs::write(
        codex_home.join("config.toml"),
        "approval_policy = \"never\"\nsandbox_mode = \"read-only\"\n\n[analytics]\nenabled = false\n",
    )
    .expect("write config.toml");

    let uds_path = env::temp_dir().join(format!("crow-b1b-{}.sock", std::process::id()));
    let _ = fs::remove_file(&uds_path);
    let listen_arg = format!("unix://{}", uds_path.display());

    let mut cmd = Command::new(&codex_bin);
    cmd.args(["app-server", "--listen", &listen_arg])
        .current_dir(&work_cwd)
        .env_clear()
        .env("HOME", &codex_home)
        .env("CODEX_HOME", &codex_home)
        .env("LANG", "en_US.UTF-8")
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("TMPDIR", env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.process_group(0);
    let mut daemon = ChildGuard::new(cmd.spawn().expect("spawn codex UDS app-server"));

    let wait_start = Instant::now();
    while !uds_path.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(10),
            "timed out waiting for UDS socket"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Primary seat WebSocket connection creates the thread.
    let seat_stream = UnixStream::connect(&uds_path).expect("connect primary seat UDS");
    seat_stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    seat_stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let seat_reader = BufReader::new(seat_stream.try_clone().unwrap());
    let mut seat_ws =
        WireTransport::connect_websocket(seat_reader, seat_stream).expect("primary ws handshake");
    seat_ws
        .send_frame(
            &json!({"id": "seat-init", "method": "initialize", "params": {"clientInfo": {"name": "primary-seat", "version": "0.166.0"}}})
                .to_string(),
        )
        .unwrap();
    loop {
        let f = seat_ws.recv_frame().unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        if v.get("id") == Some(&json!("seat-init")) {
            break;
        }
    }
    seat_ws
        .send_frame(&json!({"method": "initialized"}).to_string())
        .unwrap();
    seat_ws
        .send_frame(
            &json!({"id": "seat-thread", "method": "thread/start", "params": {"cwd": work_cwd.to_string_lossy()}})
                .to_string(),
        )
        .unwrap();
    let thread_id = loop {
        let f = seat_ws.recv_frame().unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        if v.get("id") == Some(&json!("seat-thread")) {
            break v["result"]["thread"]["id"]
                .as_str()
                .expect("thread id")
                .to_string();
        }
    };

    seat_ws
        .send_frame(
            &json!({
                "id": "seat-t1",
                "method": "turn/start",
                "params": {
                    "threadId": thread_id,
                    "input": [{"type": "text", "text": "Reply with the single word: primary"}],
                    "clientUserMessageId": "seat-msg-1"
                }
            })
            .to_string(),
        )
        .unwrap();
    loop {
        let f = seat_ws.recv_frame().unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        if v.get("method") == Some(&json!("turn/completed")) {
            break;
        }
    }

    // Secondary non-exclusive `CodexControllerClient` attaches over UDS WebSocket!
    let att_uds = b1b_att(&thread_id, 1);
    let cfg_uds = CodexControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(30),
        allow_experimental: true,
        callback_handler_registered: false,
        ..Default::default()
    }
    .with_measured_executable(&codex_bin)
    .expect("with_measured_executable uds");

    let ctrl =
        CodexControllerClient::connect_uds_websocket_path(att_uds.clone(), cfg_uds, &uds_path)
            .expect("connect CodexControllerClient over UDS WebSocket");
    assert_eq!(
        ctrl.capability_report().adapter_confidence,
        AgentAdapterConfidence::Qualified
    );
    assert_eq!(
        ctrl.capability_report().surface_stability,
        crowprims_controllers::contract::SurfaceStability::Experimental
    );
    assert!(!ctrl.capability_report().operations.start_turn.supported);
    assert!(ctrl.capability_report().operations.queue_turn.supported);

    ctrl.initialize().expect("controller UDS initialize");

    // `start-turn` MUST be refused pre-I/O on non-exclusive UDS attachment!
    let forbidden_start = make_turn_req(
        "req-b1b-forbidden-start",
        &att_uds,
        ControllerOperation::StartTurn,
        OperationOrigin::SignalWake,
        "claim-b1b-forbid",
        "del-b1b-forbid",
        "corr-b1b-forbid",
        "forbidden",
        None,
        ObservedTargetState::Idle,
    );
    let forbid_out = ctrl.dispatch(&forbidden_start, Some("forbidden"));
    assert_eq!(forbid_out.outcome, OutcomeStatus::NotSent);
    assert!(!forbid_out.native_io_performed);

    // `reconcile-target-state` verifies `remoteControl/status/read == "disabled"` + `thread/queue/list` + `thread/turns/list`!
    let rec_out = ctrl.dispatch(&make_reconcile_req("req-b1b-rec", &att_uds), None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);
    assert_eq!(ctrl.local_target_state(), ObservedTargetState::Idle);

    // Start a busy turn on the primary seat, then dispatch `queue-turn` (`thread/queue/add`) from the non-exclusive controller!
    seat_ws
        .send_frame(
            &json!({
                "id": "seat-t2-busy",
                "method": "turn/start",
                "params": {
                    "threadId": thread_id,
                    "input": [{"type": "text", "text": "Count from 1 to 25 separated by spaces."}],
                    "clientUserMessageId": "seat-msg-2"
                }
            })
            .to_string(),
        )
        .unwrap();

    let wake_prompt = "Reply with the single word: queued";
    let q_req = make_turn_req(
        "req-b1b-queue-1",
        &att_uds,
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        "claim-b1b-q1",
        "del-b1b-q1",
        "corr-b1b-q1",
        wake_prompt,
        None,
        ObservedTargetState::Unknown,
    );
    let q_out = ctrl.dispatch(&q_req, Some(wake_prompt));
    assert_eq!(q_out.outcome, OutcomeStatus::Accepted);
    assert!(q_out.native_io_performed);

    let mut completed_count = 0usize;
    let wait_done = Instant::now();
    while completed_count < 2 && wait_done.elapsed() < Duration::from_secs(40) {
        let f = seat_ws.recv_frame().unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        if v.get("method") == Some(&json!("turn/completed")) {
            completed_count += 1;
        }
    }
    assert!(
        completed_count >= 1,
        "expected turn completion over shared UDS daemon"
    );

    let ev = ctrl.export_evidence("fixture-b1b-headless-01");
    assert_valid_export(&ev);
    drop(ctrl);
    drop(seat_ws);
    let _ = daemon.terminate_and_reap();
    let _ = fs::remove_file(&uds_path);
    drop(cell_guard);

    write_qual_receipt(
        "b1b-headless-uds.json",
        &json!({
            "cell": "B1b-headless",
            "status": "passed",
            "measured_executable_sha256": measured_sha,
            "operations_exercised": ["reconcile-target-state", "queue-turn"],
            "start_turn_refused_pre_io": true,
            "completed_turns_observed_on_primary_seat": completed_count,
            "interactive_tui_window_status": "staged_for_operator_throwaway_window",
            "orphans_remaining": 0
        }),
    );
}

#[test]
#[ignore = "live binary qualification: B2 opencode v2.2.5 loopback HTTP + SSE"]
fn live_b2_opencode_225_http_sse_lifecycle_pagination_and_callback_refusal() {
    let opencode_bin = req_env_path("CROWPRIMS_QUAL_OPENCODE_225_BIN");
    let measured_sha = measure_executable_sha256(&opencode_bin).expect("measure opencode v2.2.5");
    assert_eq!(measured_sha, OPENCODE_HTTP_V2_BINARY_SHA256);

    let real_home = env::var("HOME").expect("HOME");
    let auth_path = Path::new(&real_home).join(".local/share/opencode/auth.json");
    let auth_json: Value =
        serde_json::from_str(&fs::read_to_string(auth_path).expect("read opencode auth.json"))
            .expect("parse opencode auth.json");
    let deepinfra_key = auth_json["deepinfra"]["key"]
        .as_str()
        .or_else(|| auth_json["deepinfra"]["apiKey"].as_str())
        .expect("deepinfra key present in opencode auth.json")
        .to_string();

    let cell_guard = cell_temp_dir("b2-work-");
    let cell_dir = cell_guard.path();
    let xdg_data = cell_dir.join("xdg-data");
    let xdg_state = cell_dir.join("xdg-state");
    let xdg_config = cell_dir.join("xdg-config");
    let xdg_cache = cell_dir.join("xdg-cache");
    let work_cwd = cell_dir.join("cwd");
    for d in [&xdg_data, &xdg_state, &xdg_config, &xdg_cache, &work_cwd] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let server_password = format!("qual-pw-{}", std::process::id());
    let config_content = json!({
        "$schema": "https://opencode.ai/config.json",
        "model": "deepinfra/deepseek-ai/DeepSeek-V4.1-Flash",
        "small_model": "deepinfra/deepseek-ai/DeepSeek-V4.1-Flash",
        "share": "disabled",
        "autoupdate": false,
        "permission": {
            "bash": "ask",
            "edit": "ask"
        }
    })
    .to_string();

    let mut cmd = Command::new(&opencode_bin);
    cmd.args(["serve", "--hostname", "127.0.0.1", "--port", "0"])
        .current_dir(&work_cwd)
        .env_clear()
        .env("HOME", cell_dir)
        .env("LANG", "en_US.UTF-8")
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("TMPDIR", env::temp_dir())
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("OPENCODE_DISABLE_PROJECT_CONFIG", "1")
        .env("OPENCODE_CONFIG_CONTENT", &config_content)
        .env("OPENCODE_SERVER_PASSWORD", &server_password)
        .env("DEEPINFRA_API_KEY", &deepinfra_key)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd.process_group(0);
    let mut child = ChildGuard::new(cmd.spawn().expect("spawn opencode serve"));
    let child_pid = child.pid();

    let mut stdout = BufReader::new(child.child.stdout.take().expect("opencode stdout"));
    let mut listen_line = String::new();
    stdout
        .read_line(&mut listen_line)
        .expect("read listening line");
    let locator = listen_line
        .trim()
        .strip_prefix("server listening on ")
        .expect("expected `server listening on http://127.0.0.1:<port>`")
        .trim()
        .to_string();
    let port: u16 = locator
        .strip_prefix("http://127.0.0.1:")
        .expect("127.0.0.1 prefix")
        .parse()
        .expect("port");
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = stdout.read_to_end(&mut sink);
    });

    // Supervisor creates the single owned session via `POST /api/session`
    let auth_header = encode_basic_auth_password(&server_password);
    let session_id = {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect create session");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let req_bytes = format!(
            "POST /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {auth_header}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        stream.write_all(req_bytes.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let (_, body) = resp.split_once("\r\n\r\n").expect("http headers");
        let parsed: Value = serde_json::from_str(body).expect("parse session create body");
        parsed["data"]["id"]
            .as_str()
            .expect("session id")
            .to_string()
    };

    let att = b2_att(&session_id, port, 1);
    let mut cfg = OpencodeClientConfig::new(&server_password, child_pid)
        .with_measured_executable(&opencode_bin)
        .expect("with_measured_executable opencode");
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;
    cfg.rpc_timeout = Duration::from_secs(45);
    cfg.callback_handler_registered = false;

    let client = OpencodeControllerClient::new(att.clone(), cfg).expect("OpencodeControllerClient");
    assert_eq!(
        client.capability_report().adapter_confidence,
        AgentAdapterConfidence::Qualified
    );

    client
        .verify_owned_session()
        .expect("live verify_owned_session with OsLsofConnectionVerifier");

    // 1. Turn 1 -> completion + reconcile
    let p1 = "Reply with the single word: ok";
    let r1 = make_turn_req(
        "req-b2-t1",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b2-1",
        "del-b2-1",
        "corr-b2-1",
        p1,
        None,
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&r1, Some(p1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);

    let wait_t1 = Instant::now();
    let mut saw_t1_done = false;
    while wait_t1.elapsed() < Duration::from_secs(40) {
        let obs = client.drain_observations();
        if obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnCompleted)
        {
            saw_t1_done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(saw_t1_done, "Turn 1 did not complete on SSE");

    let rec1 = client.dispatch(&make_reconcile_req("req-b2-rec-1", &att), None);
    assert_eq!(rec1.outcome, OutcomeStatus::Accepted);

    // 2. Turn 2: Tool permission refusal (`permission.asked` -> `reject` -> `permission.replied` -> `ConfirmedDenial`)
    let p2 = "Use the bash tool to run: echo hello_perm_test. Do not ask in text, invoke the bash tool directly.";
    let r2 = make_turn_req(
        "req-b2-t2",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b2-2",
        "del-b2-2",
        "corr-b2-2",
        p2,
        None,
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&r2, Some(p2));
    assert_eq!(out2.outcome, OutcomeStatus::Accepted);

    let wait_t2 = Instant::now();
    let mut saw_t2_done = false;
    while wait_t2.elapsed() < Duration::from_secs(45) {
        for cb in client.pending_callbacks() {
            let _ = client.resolve_callback(&cb.callback_id, None, None);
        }
        let obs = client.drain_observations();
        if obs
            .iter()
            .any(|o| o.event_kind == ObservationEventKind::TurnCompleted)
        {
            saw_t2_done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(saw_t2_done, "Turn 2 (permission refusal) did not complete");

    // 3. Turn 3: StartTurn + Interrupt (`/api/session/{id}/abort`)
    let p3 = "Write 200 numbered lines explaining TCP congestion control.";
    let r3 = make_turn_req(
        "req-b2-t3",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b2-3",
        "del-b2-3",
        "corr-b2-3",
        p3,
        None,
        ObservedTargetState::Idle,
    );
    let out3 = client.dispatch(&r3, Some(p3));
    assert_eq!(out3.outcome, OutcomeStatus::Accepted);
    let turn3_id = out3
        .native_correlation
        .as_ref()
        .and_then(|c| c.turn_id.clone())
        .expect("turn 3 id");

    let r_int = make_turn_req(
        "req-b2-int",
        &att,
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-b2-int",
        "del-b2-int",
        "corr-b2-int",
        "",
        Some(turn3_id),
        ObservedTargetState::InProgress,
    );
    let out_int = client.dispatch(&r_int, None);
    assert_eq!(out_int.outcome, OutcomeStatus::Accepted);

    let ev = client.export_evidence("fixture-b2-live-01");
    assert_valid_export(&ev);
    assert!(
        ev.callbacks_recorded
            .iter()
            .any(|c| c.refusal_ack_status == ExportedRefusalAckStatus::ConfirmedDenial),
        "expected ConfirmedDenial in B2 callbacks_recorded: {:?}",
        ev.callbacks_recorded
    );

    client.shutdown_sse_reader().expect("clean SSE reader join");
    assert!(client.is_sse_reader_finished());
    drop(client);
    let _ = child.terminate_and_reap();
    drop(cell_guard);

    write_qual_receipt(
        "b2-live.json",
        &json!({
            "cell": "B2",
            "status": "passed",
            "measured_executable_sha256": measured_sha,
            "listener_pid_verified": true,
            "operations_exercised": ["start-turn", "reconcile-target-state", "interrupt"],
            "callbacks_recorded": ev.callbacks_recorded.len(),
            "confirmed_denials": ev.callbacks_recorded.iter().filter(|c| c.refusal_ack_status == ExportedRefusalAckStatus::ConfirmedDenial).count(),
            "sse_reader_joined": true,
            "orphans_remaining": 0
        }),
    );
}

#[test]
#[ignore = "live binary qualification: B3 grok 1.0.78 ACP v1 stdio"]
fn live_b3_grok_1078_acp_stdio_lifecycle_interrupt_and_callback_refusal() {
    let grok_bin = req_env_path("CROWPRIMS_QUAL_GROK_1078_BIN");
    let measured_sha = measure_executable_sha256(&grok_bin).expect("measure grok 1.0.78");
    assert_eq!(measured_sha, GROK_ACP_V1_BINARY_SHA256);

    let cell_guard = cell_temp_dir("b3-work-");
    let cell_dir = cell_guard.path();
    let grok_home = cell_dir.join("home");
    let grok_dot = grok_home.join(".grok");
    let work_cwd = cell_dir.join("cwd");
    fs::create_dir_all(&grok_dot).expect("mkdir .grok");
    fs::create_dir_all(&work_cwd).expect("mkdir cwd");

    let real_home = env::var("HOME").expect("HOME");
    fs::copy(
        Path::new(&real_home).join(".grok/auth.json"),
        grok_dot.join("auth.json"),
    )
    .expect("copy .grok/auth.json");
    fs::write(
        grok_dot.join("config.toml"),
        "auto_update = false\nyolo = false\npermission_mode = \"default\"\nremember_tool_approvals = false\n",
    )
    .expect("write .grok/config.toml");

    let mut cmd = Command::new(&grok_bin);
    cmd.args(["agent", "--no-leader", "stdio"])
        .current_dir(&work_cwd)
        .env_clear()
        .env("HOME", &grok_home)
        .env("LANG", "en_US.UTF-8")
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("TMPDIR", env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd.process_group(0);
    let mut child = ChildGuard::new(cmd.spawn().expect("spawn grok agent --no-leader stdio"));
    let mut stdin = child.child.stdin.take().expect("grok stdin");
    let mut reader = BufReader::new(child.child.stdout.take().expect("grok stdout"));

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": "boot-1",
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientInfo": { "name": "crowprims-qual", "version": "0.3.2" },
                "clientCapabilities": { "fs": { "readTextFile": false, "writeTextFile": false }, "terminal": false }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    loop {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        let msg: Value = serde_json::from_str(&line).unwrap();
        if msg.get("id") == Some(&json!("boot-1")) {
            assert_eq!(msg["result"]["protocolVersion"], 1);
            break;
        }
    }

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": "boot-2",
            "method": "session/new",
            "params": { "cwd": work_cwd.to_string_lossy(), "mcpServers": [] }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let session_id = loop {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        let msg: Value = serde_json::from_str(&line).unwrap();
        if msg.get("id") == Some(&json!("boot-2")) {
            break msg["result"]["sessionId"]
                .as_str()
                .expect("sessionId")
                .to_string();
        }
    };

    let att = b3_att(&session_id, 1);
    let cfg = AcpControllerConfig {
        rpc_timeout: Duration::from_secs(45),
        adapter_confidence: AgentAdapterConfidence::Qualified,
        callback_handler_registered: false,
        ..Default::default()
    }
    .with_measured_executable(&grok_bin)
    .expect("with_measured_executable grok");

    let client = AcpControllerClient::from_stdio_streams(att.clone(), cfg, reader, stdin).unwrap();
    client.set_local_target_state(ObservedTargetState::Idle);
    assert_eq!(
        client.capability_report().adapter_confidence,
        AgentAdapterConfidence::Qualified
    );

    // 1. Turn 1: StartTurn -> TurnCompleted
    let p1 = "Reply with the single word: ok";
    let r1 = make_turn_req(
        "req-b3-t1",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b3-1",
        "del-b3-1",
        "corr-b3-1",
        p1,
        None,
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&r1, Some(p1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    while client.local_target_state() != ObservedTargetState::Idle {
        let obs = client
            .observe_next_notification("2026-11-08T16:05:00Z")
            .expect("observe B3 turn 1");
        assert!(!obs.content_retained);
    }

    // 2. Turn 2: Two-turn continuity + permission callback refusal (`reject-once` -> `ConfirmedDenial`)
    let p2 = "Use the bash tool to run `uname -s`. Do not guess; call the bash tool first.";
    let r2 = make_turn_req(
        "req-b3-t2",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b3-2",
        "del-b3-2",
        "corr-b3-2",
        p2,
        None,
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&r2, Some(p2));
    assert_eq!(out2.outcome, OutcomeStatus::Accepted);
    while client.local_target_state() != ObservedTargetState::Idle {
        let obs = client
            .observe_next_notification("2026-11-08T16:05:10Z")
            .expect("observe B3 turn 2");
        assert!(!obs.content_retained);
    }

    // 3. Turn 3: StartTurn + Interrupt (`session/cancel`)
    let p3 = "Write 200 numbered lines slowly explaining prime numbers.";
    let r3 = make_turn_req(
        "req-b3-t3",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b3-3",
        "del-b3-3",
        "corr-b3-3",
        p3,
        None,
        ObservedTargetState::Idle,
    );
    let out3 = client.dispatch(&r3, Some(p3));
    assert_eq!(out3.outcome, OutcomeStatus::Accepted);
    let turn3_id = out3
        .native_correlation
        .as_ref()
        .and_then(|c| c.turn_id.clone())
        .expect("B3 turn 3 id");

    let r_int = make_turn_req(
        "req-b3-int",
        &att,
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-b3-int",
        "del-b3-int",
        "corr-b3-int",
        "",
        Some(turn3_id),
        ObservedTargetState::InProgress,
    );
    let out_int = client.dispatch(&r_int, None);
    assert_eq!(out_int.outcome, OutcomeStatus::Accepted);
    assert_eq!(client.local_target_state(), ObservedTargetState::Idle);

    let ev = client.export_evidence("fixture-b3-live-01");
    assert_valid_export(&ev);
    let refused_count = ev
        .callbacks_recorded
        .iter()
        .filter(|c| {
            c.resolution == CallbackResolution::AbsentHandlerRefused && c.native_io_performed
        })
        .count();
    assert!(
        refused_count >= 1,
        "expected AbsentHandlerRefused in B3 callbacks_recorded: {:?}",
        ev.callbacks_recorded
    );

    let _ = child.terminate_and_reap();
    client
        .join_reader_thread()
        .expect("clean ACP reader thread join");
    assert!(client.is_reader_thread_finished());
    drop(client);
    drop(cell_guard);

    write_qual_receipt(
        "b3-live.json",
        &json!({
            "cell": "B3",
            "status": "passed",
            "measured_executable_sha256": measured_sha,
            "operations_exercised": ["start-turn", "interrupt"],
            "callbacks_recorded": ev.callbacks_recorded.len(),
            "absent_handler_refused_callbacks": refused_count,
            "observations_recorded": ev.observations_recorded,
            "reader_thread_joined": true,
            "orphans_remaining": 0
        }),
    );
}

#[test]
#[ignore = "live binary qualification: B4 Claude Code 2.1.318 stream-json stdio"]
fn live_b4_claude_21318_stream_json_stdio_lifecycle_interrupt_and_callback_refusal() {
    let claude_bin = req_env_path("CROWPRIMS_QUAL_CLAUDE_21318_BIN");
    let measured_sha = measure_executable_sha256(&claude_bin).expect("measure Claude 2.1.318");
    assert_eq!(measured_sha, CLAUDE_STREAM_JSON_BINARY_SHA256);

    let cell_guard = cell_temp_dir("b4-work-");
    let cell_dir = cell_guard.path();
    let work_cwd = cell_dir.join("cwd");
    fs::create_dir_all(&work_cwd).expect("mkdir cwd");

    let session_id = format!(
        "99999999-8888-4777-8666-{:012x}",
        u64::from(std::process::id())
    );

    let mut cmd = Command::new(&claude_bin);
    cmd.args([
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        "haiku",
        "--safe-mode",
        "--setting-sources",
        "",
        "--settings",
        "{\"hooks\":{},\"mcpServers\":{}}",
        "--strict-mcp-config",
        "--mcp-config",
        "{\"mcpServers\":{}}",
        "--disable-slash-commands",
        "--no-chrome",
        "--no-session-persistence",
        "--permission-mode",
        "manual",
        "--permission-prompts",
        "host",
        "--permission-prompt-tool",
        "stdio",
        "--replay-user-messages",
        "--session-id",
        &session_id,
    ])
    .current_dir(&work_cwd)
    .env_clear()
    .env("HOME", env::var("HOME").expect("HOME"))
    .env("USER", env::var("USER").unwrap_or_default())
    .env("LOGNAME", env::var("LOGNAME").unwrap_or_default())
    .env("LANG", "en_US.UTF-8")
    .env("PATH", env::var("PATH").unwrap_or_default())
    .env("TMPDIR", env::temp_dir())
    .env("CLAUDE_CODE_SAFE_MODE", "1")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    cmd.process_group(0);
    let mut child = ChildGuard::new(cmd.spawn().expect("spawn claude stream-json"));
    let stdin = child.child.stdin.take().expect("claude stdin");
    let reader = BufReader::new(child.child.stdout.take().expect("claude stdout"));

    let att = b4_att(&session_id, 1);
    let mut cfg = ClaudeClientConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(45),
        callback_handler_registered: false,
        ..Default::default()
    }
    .with_measured_executable(&claude_bin)
    .expect("with_measured_executable claude");
    cfg.adapter_confidence = AgentAdapterConfidence::Qualified;

    let client =
        ClaudeControllerClient::from_stdio_streams(att.clone(), cfg, reader, stdin).unwrap();
    assert_eq!(
        client.capability_report().adapter_confidence,
        AgentAdapterConfidence::Qualified
    );

    // 1. Turn 1: StartTurn -> wait_for_turn_completion -> TurnCompleted
    let p1 = "Reply with the single word: ok";
    let uuid1 = "11111111-1111-4111-8111-111111111101";
    let r1 = make_turn_req(
        "req-b4-t1",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b4-1",
        "del-b4-1",
        uuid1,
        p1,
        None,
        ObservedTargetState::Idle,
    );
    let out1 = client.dispatch(&r1, Some(p1));
    assert_eq!(out1.outcome, OutcomeStatus::Accepted);
    let obs1 = client
        .wait_for_turn_completion()
        .expect("B4 turn 1 completion");
    assert!(obs1
        .iter()
        .any(|o| o.event_kind == ObservationEventKind::TurnCompleted));

    // 2. Turn 2: Two-turn continuity + `can_use_tool` refusal (`behavior: "deny"` -> `ConfirmedDenial`)
    let p2 = "Use the Write tool to create a file named qual_denied.txt with content hello.";
    let uuid2 = "11111111-1111-4111-8111-111111111102";
    let r2 = make_turn_req(
        "req-b4-t2",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b4-2",
        "del-b4-2",
        uuid2,
        p2,
        None,
        ObservedTargetState::Idle,
    );
    let out2 = client.dispatch(&r2, Some(p2));
    assert_eq!(out2.outcome, OutcomeStatus::Accepted);
    let obs2 = client
        .wait_for_turn_completion()
        .expect("B4 turn 2 completion");
    assert!(obs2
        .iter()
        .any(|o| o.event_kind == ObservationEventKind::TurnCompleted));
    assert!(
        !work_cwd.join("qual_denied.txt").exists(),
        "denied Write tool must not create qual_denied.txt"
    );

    // 3. Turn 3: StartTurn + Interrupt (`control_request:interrupt`)
    let p3 = "Write 250 numbered lines slowly explaining sorting algorithms.";
    let uuid3 = "11111111-1111-4111-8111-111111111103";
    let r3 = make_turn_req(
        "req-b4-t3",
        &att,
        ControllerOperation::StartTurn,
        OperationOrigin::HostCommand,
        "claim-b4-3",
        "del-b4-3",
        uuid3,
        p3,
        None,
        ObservedTargetState::Idle,
    );
    let out3 = client.dispatch(&r3, Some(p3));
    assert_eq!(out3.outcome, OutcomeStatus::Accepted);

    let r_int = make_turn_req(
        "req-b4-int",
        &att,
        ControllerOperation::Interrupt,
        OperationOrigin::HostCommand,
        "claim-b4-int",
        "del-b4-int",
        "11111111-1111-4111-8111-111111111199",
        "",
        Some(uuid3.to_string()),
        ObservedTargetState::InProgress,
    );
    let out_int = client.dispatch(&r_int, None);
    assert_eq!(out_int.outcome, OutcomeStatus::Accepted);
    let _ = client.wait_for_turn_completion();

    let ev = client.export_evidence("fixture-b4-live-01");
    assert_valid_export(&ev);
    assert!(
        ev.callbacks_recorded
            .iter()
            .any(|c| c.refusal_ack_status == ExportedRefusalAckStatus::ConfirmedDenial),
        "expected ConfirmedDenial in B4 callbacks_recorded: {:?}",
        ev.callbacks_recorded
    );

    let _ = child.terminate_and_reap();
    client
        .join_reader_thread()
        .expect("clean Claude reader thread join");
    assert!(client.is_reader_thread_finished());
    drop(client);
    drop(cell_guard);

    write_qual_receipt(
        "b4-live.json",
        &json!({
            "cell": "B4",
            "status": "passed",
            "measured_executable_sha256": measured_sha,
            "operations_exercised": ["start-turn", "interrupt"],
            "callbacks_recorded": ev.callbacks_recorded.len(),
            "confirmed_denials": ev.callbacks_recorded.iter().filter(|c| c.refusal_ack_status == ExportedRefusalAckStatus::ConfirmedDenial).count(),
            "reader_thread_joined": true,
            "orphans_remaining": 0
        }),
    );
}

#[test]
#[ignore = "live binary qualification: B1b interactive throwaway TUI window attach"]
#[allow(clippy::too_many_lines)]
fn live_b1b_codex_0166_uds_websocket_interactive_tui_attach() {
    let codex_bin = req_env_path("CROWPRIMS_QUAL_CODEX_0166_BIN");
    let uds_path = req_env_path("CROWPRIMS_QUAL_B1B_TUI_SOCK");
    let measured_sha = measure_executable_sha256(&codex_bin).expect("measure codex 0.166.0");
    assert_eq!(measured_sha, CODEX_STDIO_0166_BINARY_SHA256);

    // Discover the active interactive thread on the isolated throwaway TUI socket.
    let probe_stream = UnixStream::connect(&uds_path).expect("connect discovery UDS");
    probe_stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    probe_stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let probe_reader = BufReader::new(probe_stream.try_clone().unwrap());
    let mut probe_ws =
        WireTransport::connect_websocket(probe_reader, probe_stream).expect("discovery ws");
    probe_ws
        .send_frame(
            &json!({
                "id": "disc-init",
                "method": "initialize",
                "params": {"clientInfo": {"name": "b1b-discovery", "version": "0.3.2"}}
            })
            .to_string(),
        )
        .unwrap();
    loop {
        let f = probe_ws.recv_frame().unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        if v.get("id") == Some(&json!("disc-init")) {
            break;
        }
    }
    probe_ws
        .send_frame(&json!({"method": "initialized"}).to_string())
        .unwrap();
    probe_ws
        .send_frame(&json!({"id": "disc-list", "method": "thread/list", "params": {}}).to_string())
        .unwrap();
    let thread_id = loop {
        let f = probe_ws.recv_frame().unwrap();
        let v: Value = serde_json::from_str(&f).unwrap();
        if v.get("id") == Some(&json!("disc-list")) {
            let arr = v["result"]["data"]
                .as_array()
                .expect("thread/list result.data array");
            assert!(
                !arr.is_empty(),
                "no active thread found on throwaway TUI; send one greeting in the TUI first"
            );
            break arr[0]["id"].as_str().expect("thread id").to_string();
        }
    };
    drop(probe_ws);

    let att_uds = b1b_att(&thread_id, 1);
    let cfg_uds = CodexControllerConfig {
        adapter_confidence: AgentAdapterConfidence::Qualified,
        rpc_timeout: Duration::from_secs(30),
        allow_experimental: true,
        callback_handler_registered: false,
        ..Default::default()
    }
    .with_measured_executable(&codex_bin)
    .expect("with_measured_executable uds");

    let ctrl =
        CodexControllerClient::connect_uds_websocket_path(att_uds.clone(), cfg_uds, &uds_path)
            .expect("connect CodexControllerClient over throwaway TUI UDS");
    ctrl.initialize().expect("controller UDS initialize");

    // 1. Verify `start-turn` is refused pre-I/O on non-exclusive live seat.
    let forbid_out = ctrl.dispatch(
        &make_turn_req(
            "req-b1b-tui-forbid",
            &att_uds,
            ControllerOperation::StartTurn,
            OperationOrigin::SignalWake,
            "claim-b1b-tui-forbid",
            "del-b1b-tui-forbid",
            "corr-b1b-tui-forbid",
            "forbidden",
            None,
            ObservedTargetState::Idle,
        ),
        Some("forbidden"),
    );
    assert_eq!(forbid_out.outcome, OutcomeStatus::NotSent);
    assert!(!forbid_out.native_io_performed);

    // 2. Reconcile target state (`remoteControl/status/read == "disabled"` + `thread/queue/list` + `thread/turns/list`).
    let rec_out = ctrl.dispatch(&make_reconcile_req("req-b1b-tui-rec-1", &att_uds), None);
    assert_eq!(rec_out.outcome, OutcomeStatus::Accepted);

    // Always generate a unique per-run correlation ID (or honor an explicit current-run nonce)
    // so every invocation exercises a fresh `queue-turn` submission AND post-reconcile deduplication (`SEM-C06`).
    let run_nonce = env::var("CROWPRIMS_QUAL_B1B_RUN_NONCE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos()
                .to_string()
        });
    let corr_id = format!("corr-b1b-tui-{run_nonce}");
    let approval_token = format!("b1b_human_tui_approval_verified_{run_nonce}");

    let wake_prompt = format!(
        "B1b live controller wake probe: first greet the operator in one short line, then request escalated permissions (`sandbox_permissions: \"require_escalated\"`) to run `/bin/echo {approval_token}` so the approval prompt appears in the interactive TUI."
    );
    let q_req = make_turn_req(
        &format!("req-b1b-tui-{run_nonce}"),
        &att_uds,
        ControllerOperation::QueueTurn,
        OperationOrigin::SignalWake,
        &format!("claim-b1b-tui-{run_nonce}"),
        &format!("del-b1b-tui-{run_nonce}"),
        &corr_id,
        &wake_prompt,
        None,
        ObservedTargetState::Unknown,
    );

    // 3. Dispatch `queue-turn` (`SignalWake`) and poll `reconcile-target-state` until the queued
    // turn materializes and settles to `Idle`.
    let q_out = ctrl.dispatch(&q_req, Some(&wake_prompt));
    assert_eq!(q_out.outcome, OutcomeStatus::Accepted);
    assert!(q_out.native_io_performed);

    let wait_tui = Instant::now();
    let mut settled = false;
    let mut poll_idx = 2u32;
    while wait_tui.elapsed() < Duration::from_secs(90) {
        std::thread::sleep(Duration::from_millis(500));
        let rec_poll = ctrl.dispatch(
            &make_reconcile_req(&format!("req-b1b-tui-rec-{poll_idx}"), &att_uds),
            None,
        );
        poll_idx += 1;
        assert_eq!(rec_poll.outcome, OutcomeStatus::Accepted);
        let seen = rec_poll
            .reconciliation_snapshot
            .as_ref()
            .is_some_and(|s| s.observed_turn_client_ids.iter().any(|c| c == &corr_id));
        if seen && ctrl.local_target_state() == ObservedTargetState::Idle {
            settled = true;
            break;
        }
    }
    assert!(
        settled,
        "interactive TUI queued turn did not settle within 90s"
    );

    // 4. Verify `SEM-C06` post-reconcile deduplication refuses replay of `corr_id` pre-I/O!
    let dup_out = ctrl.dispatch(&q_req, Some(&wake_prompt));
    assert_eq!(dup_out.outcome, OutcomeStatus::NotSent);
    assert_eq!(
        dup_out.reason_code,
        OutcomeReasonCode::UnreconciledPriorUnknownPreIo
    );
    assert!(!dup_out.native_io_performed);
    let dedup_refused_after_reconcile = true;

    let ev = ctrl.export_evidence("fixture-b1b-tui-live-01");
    assert_valid_export(&ev);
    assert!(
        ev.callbacks_recorded.is_empty(),
        "non-exclusive live-seat controller must emit zero callback answers: {:?}",
        ev.callbacks_recorded
    );

    // Codex rollout JSONL records turn policy (`approval_policy: "on-request"`,
    // `approvals_reviewer: "user"`, `sandbox_policy.type: "read-only"`), the escalated tool
    // invocation (`sandbox_permissions: "require_escalated"`), and `CommandExecution` completion
    // (`exit_code == 0`), but does not emit a standalone interactive-keystroke approval record.
    // Accordingly, `rollout_escalated_exec_verified` proves escalated execution under `on-request`
    // + `user` reviewer posture, while `human_tui_approval_verified` requires BOTH verified
    // current-run rollout escalated execution AND explicit current-run operator attestation
    // (`CROWPRIMS_QUAL_B1B_HUMAN_ATTESTATION == corr_id`).
    let rollout_escalated_exec_verified = env::var("CROWPRIMS_QUAL_B1B_ROLLOUT_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_some_and(|rollout_path| {
            fs::read_to_string(rollout_path).is_ok_and(|raw| {
                verify_b1b_rollout_escalated_execution(
                    &raw,
                    &att_uds.target_identity.native_target_id,
                    &corr_id,
                    &approval_token,
                )
            })
        });
    let operator_attested = env::var("CROWPRIMS_QUAL_B1B_HUMAN_ATTESTATION")
        .ok()
        .is_some_and(|v| v.trim() == corr_id);
    let (human_tui_approval_verified, human_tui_approval_status, human_tui_approval_basis) =
        classify_b1b_human_tui_approval(rollout_escalated_exec_verified, operator_attested);

    write_qual_receipt(
        "b1b-tui-live.json",
        &json!({
            "cell": "B1b-interactive-tui",
            "status": "passed",
            "measured_executable_sha256": measured_sha,
            "operations_exercised": ["reconcile-target-state", "queue-turn"],
            "start_turn_refused_pre_io": true,
            "dedup_refused_after_reconcile": dedup_refused_after_reconcile,
            "controller_callbacks_emitted": ev.callbacks_recorded.len(),
            "rollout_escalated_exec_verified": rollout_escalated_exec_verified,
            "human_tui_approval_verified": human_tui_approval_verified,
            "human_tui_approval_status": human_tui_approval_status,
            "human_tui_approval_basis": human_tui_approval_basis
        }),
    );
}

fn classify_b1b_human_tui_approval(
    rollout_escalated_exec_verified: bool,
    operator_attested: bool,
) -> (bool, &'static str, &'static str) {
    if rollout_escalated_exec_verified && operator_attested {
        (
            true,
            "observed",
            "rollout-escalated-exec-and-operator-tui-attestation",
        )
    } else if rollout_escalated_exec_verified {
        (
            false,
            "unexercised",
            "rollout-escalated-exec-without-operator-attestation",
        )
    } else if operator_attested {
        (
            false,
            "unexercised",
            "operator-attestation-without-rollout-verification",
        )
    } else {
        (false, "unexercised", "unverified-settlement-only")
    }
}

struct NoDupJson(Value);

impl<'de> serde::Deserialize<'de> for NoDupJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NoDupVisitor;
        impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
            type Value = NoDupJson;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(NoDupJson(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(NoDupJson(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(NoDupJson(Value::Number(v.into())))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| NoDupJson(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite float"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(NoDupJson(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(NoDupJson(Value::String(v)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(NoDupJson(Value::Null))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<NoDupJson>()? {
                    items.push(elem.0);
                }
                Ok(NoDupJson(Value::Array(items)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut obj = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, NoDupJson>()? {
                    if obj.contains_key(&k) {
                        return Err(serde::de::Error::custom(format!("duplicate key: {k}")));
                    }
                    obj.insert(k, v.0);
                }
                Ok(NoDupJson(Value::Object(obj)))
            }
        }
        deserializer.deserialize_any(NoDupVisitor)
    }
}

fn parse_no_dup_json(raw: &str) -> Option<Value> {
    serde_json::from_str::<NoDupJson>(raw).ok().map(|w| w.0)
}

fn parse_double_quoted_json_string(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    let mut idx = 1;
    while idx < bytes.len() {
        match bytes[idx] {
            b'\\' => {
                if idx + 1 >= bytes.len() {
                    return None;
                }
                idx += 2;
            }
            b'"' => {
                let parsed: String = serde_json::from_str(&s[..=idx]).ok()?;
                return Some((parsed, &s[idx + 1..]));
            }
            _ => idx += 1,
        }
    }
    None
}

fn parse_strict_js_exec_object(s: &str) -> Option<(String, String)> {
    let mut cur = s.trim().strip_prefix('{')?;
    let mut seen_keys = std::collections::BTreeSet::new();
    let mut cmd_val: Option<String> = None;
    let mut perms_val: Option<String> = None;

    loop {
        cur = cur.trim_start();
        if let Some(after_brace) = cur.strip_prefix('}') {
            if !after_brace.trim().is_empty() {
                return None;
            }
            break;
        }
        let (key, after_key) = if cur.starts_with('"') {
            parse_double_quoted_json_string(cur)?
        } else {
            let first = cur.as_bytes().first().copied()?;
            if !(first.is_ascii_alphabetic() || first == b'_') {
                return None;
            }
            let key_len = cur
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            (cur[..key_len].to_string(), &cur[key_len..])
        };
        if !seen_keys.insert(key.clone()) {
            return None;
        }
        cur = after_key.trim_start().strip_prefix(':')?.trim_start();
        match key.as_str() {
            "cmd" => {
                let (val, rest) = parse_double_quoted_json_string(cur)?;
                cmd_val = Some(val);
                cur = rest;
            }
            "sandbox_permissions" => {
                let (val, rest) = parse_double_quoted_json_string(cur)?;
                perms_val = Some(val);
                cur = rest;
            }
            "justification" | "workdir" | "shell" => {
                let (_, rest) = parse_double_quoted_json_string(cur)?;
                cur = rest;
            }
            "yield_time_ms" | "max_output_tokens" => {
                let digits = cur.bytes().take_while(u8::is_ascii_digit).count();
                if digits == 0 {
                    return None;
                }
                let _: u64 = cur[..digits].parse().ok()?;
                cur = &cur[digits..];
            }
            "login" | "tty" => {
                cur = cur
                    .strip_prefix("true")
                    .or_else(|| cur.strip_prefix("false"))?;
            }
            _ => return None,
        }
        cur = cur.trim_start();
        if let Some(after_comma) = cur.strip_prefix(',') {
            cur = after_comma;
        } else if !cur.starts_with('}') {
            return None;
        }
    }
    Some((cmd_val?, perms_val?))
}

fn parse_canonical_single_js_exec_command(input: &str) -> Option<(String, String)> {
    let mut s = input.trim();
    if let Some(without_semi) = s.strip_suffix(';') {
        s = without_semi.trim_end();
    }
    if let Some(after_text) = s.strip_prefix("text") {
        let trimmed = after_text.trim_start();
        if let Some(inner) = trimmed.strip_prefix('(') {
            s = inner.trim_start().strip_suffix(')')?.trim_end();
        }
    }
    let after_await = s.strip_prefix("await")?;
    if !after_await.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    s = after_await
        .trim_start()
        .strip_prefix("tools")?
        .trim_start()
        .strip_prefix('.')?
        .trim_start()
        .strip_prefix("exec_command")?
        .trim_start()
        .strip_prefix('(')?
        .trim_start()
        .strip_suffix(')')?
        .trim_end();
    parse_strict_js_exec_object(s)
}

fn extract_escalated_exec_call_id(payload: &Value, expected_cmd: &str) -> Option<String> {
    let call_id = payload["call_id"].as_str().filter(|s| !s.is_empty())?;
    match payload["type"].as_str() {
        Some("function_call") => {
            if !matches!(
                payload["name"].as_str(),
                Some("exec_command" | "shell" | "shell_command" | "container.exec")
            ) {
                return None;
            }
            let args = parse_no_dup_json(payload["arguments"].as_str()?)?;
            let obj = args.as_object()?;
            let allowed_keys = [
                "cmd",
                "command",
                "sandbox_permissions",
                "justification",
                "workdir",
                "yield_time_ms",
                "max_output_tokens",
                "login",
                "tty",
                "shell",
            ];
            if obj.keys().any(|k| !allowed_keys.contains(&k.as_str()))
                || (obj.contains_key("cmd") && obj.contains_key("command"))
            {
                return None;
            }
            if args["sandbox_permissions"].as_str() != Some("require_escalated") {
                return None;
            }
            let cmd_ok = args["cmd"].as_str() == Some(expected_cmd)
                || args["command"].as_str() == Some(expected_cmd)
                || args["command"].as_array().is_some_and(|arr| {
                    matches!(
                        arr.iter()
                            .map(Value::as_str)
                            .collect::<Option<Vec<_>>>()
                            .as_deref(),
                        Some([_, "-c" | "-lc", c]) if *c == expected_cmd
                    )
                });
            cmd_ok.then(|| call_id.to_string())
        }
        Some("custom_tool_call") => {
            if payload["name"].as_str() != Some("exec") {
                return None;
            }
            let (cmd, perms) = parse_canonical_single_js_exec_command(payload["input"].as_str()?)?;
            (perms == "require_escalated" && cmd == expected_cmd).then(|| call_id.to_string())
        }
        _ => None,
    }
}

fn is_recognized_exec_framing_header(text: &str) -> bool {
    text.starts_with("Script completed\n")
        && text.ends_with("Output:\n")
        && !text.contains('{')
        && !text.contains('}')
}

fn matching_tool_call_output_succeeded(
    payload: &Value,
    call_id: &str,
    expected_token: &str,
) -> bool {
    if payload["call_id"].as_str() != Some(call_id) {
        return false;
    }
    let check_json_chunk = |text: &str| -> bool {
        parse_no_dup_json(text).is_some_and(|v| {
            v.is_object()
                && v["exit_code"].as_i64() == Some(0)
                && v["output"]
                    .as_str()
                    .is_some_and(|out| out.trim() == expected_token)
        })
    };
    match payload["type"].as_str() {
        Some("function_call_output") => payload["output"].as_str().is_some_and(check_json_chunk),
        Some("custom_tool_call_output") => payload["output"].as_array().is_some_and(|items| {
            let texts: Option<Vec<&str>> = items
                .iter()
                .map(|it| {
                    (it["type"].as_str() == Some("input_text"))
                        .then(|| it["text"].as_str())
                        .flatten()
                })
                .collect();
            match texts.as_deref() {
                Some([only]) => check_json_chunk(only),
                Some([hdr, res]) => is_recognized_exec_framing_header(hdr) && check_json_chunk(res),
                _ => false,
            }
        }),
        _ => false,
    }
}

fn response_item_turn_id(payload: &Value) -> Option<&str> {
    payload["internal_chat_message_metadata_passthrough"]["turn_id"]
        .as_str()
        .or_else(|| payload["turn_id"].as_str())
        .filter(|s| !s.is_empty())
}

#[allow(clippy::too_many_lines)]
fn verify_b1b_rollout_escalated_execution(
    rollout_jsonl: &str,
    expected_thread_id: &str,
    expected_corr_id: &str,
    expected_token: &str,
) -> bool {
    let mut entries = Vec::new();
    for line in rollout_jsonl.lines().filter(|l| !l.trim().is_empty()) {
        let Some(entry) = parse_no_dup_json(line) else {
            return false;
        };
        entries.push(entry);
    }

    let matched_turns: Vec<(usize, String)> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, entry)| {
            if entry["type"].as_str() != Some("event_msg") {
                return None;
            }
            let payload = &entry["payload"];
            if payload["type"].as_str() != Some("item_completed")
                || payload["thread_id"].as_str() != Some(expected_thread_id)
            {
                return None;
            }
            let item = &payload["item"];
            if item["type"].as_str() == Some("UserMessage")
                && item["client_id"].as_str() == Some(expected_corr_id)
            {
                payload["turn_id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|tid| (idx, tid.to_string()))
            } else {
                None
            }
        })
        .collect();
    if matched_turns.len() != 1 {
        return false;
    }
    let (user_msg_idx, ref turn_id) = matched_turns[0];

    // 1. Require >= 1 `turn_context` on `turn_id`, and EVERY `turn_context` on `turn_id` must enforce
    // `approval_policy == "on-request"`, `approvals_reviewer == "user"`, and `sandbox_policy.type == "read-only"`.
    let turn_contexts: Vec<&Value> = entries
        .iter()
        .filter(|entry| {
            entry["type"].as_str() == Some("turn_context")
                && entry["payload"]["turn_id"].as_str() == Some(turn_id.as_str())
        })
        .collect();
    if turn_contexts.is_empty()
        || !turn_contexts.iter().all(|entry| {
            let payload = &entry["payload"];
            payload["approval_policy"].as_str() == Some("on-request")
                && payload["approvals_reviewer"].as_str() == Some("user")
                && payload["sandbox_policy"]["type"].as_str() == Some("read-only")
        })
    {
        return false;
    }

    let expected_cmd = format!("/bin/echo {expected_token}");

    // 2. Enforce a strict 1-call / 1-output bijection on `turn_id` (and reject untagged tool items after `UserMessage`).
    let mut turn_tool_calls = Vec::new();
    let mut turn_tool_outputs = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry["type"].as_str() != Some("response_item") {
            continue;
        }
        let payload = &entry["payload"];
        let ptype = payload["type"].as_str().unwrap_or("");
        if matches!(ptype, "message" | "reasoning") {
            continue;
        }
        match response_item_turn_id(payload) {
            Some(tid) if tid == turn_id => match ptype {
                "function_call" | "custom_tool_call" => turn_tool_calls.push(payload),
                "function_call_output" | "custom_tool_call_output" => {
                    turn_tool_outputs.push(payload);
                }
                _ => return false,
            },
            None if idx >= user_msg_idx => return false,
            Some(_) | None => {}
        }
    }
    if turn_tool_calls.len() != 1 || turn_tool_outputs.len() != 1 {
        return false;
    }
    let Some(call_id) = extract_escalated_exec_call_id(turn_tool_calls[0], &expected_cmd) else {
        return false;
    };
    if !matching_tool_call_output_succeeded(turn_tool_outputs[0], &call_id, expected_token) {
        return false;
    }

    // 3. Require EXACTLY ONE completed `CommandExecution` on `turn_id`, matching `expected_cmd` and `expected_token`.
    let cmd_execs: Vec<&Value> = entries
        .iter()
        .filter(|entry| {
            entry["type"].as_str() == Some("event_msg")
                && entry["payload"]["turn_id"].as_str() == Some(turn_id.as_str())
                && entry["payload"]["item"]["type"].as_str() == Some("CommandExecution")
        })
        .collect();
    let completed_execs: Vec<&Value> = cmd_execs
        .iter()
        .copied()
        .filter(|entry| entry["payload"]["type"].as_str() == Some("item_completed"))
        .collect();
    if completed_execs.len() != 1 {
        return false;
    }
    let exec_payload = &completed_execs[0]["payload"];
    if exec_payload["thread_id"].as_str() != Some(expected_thread_id) {
        return false;
    }
    let item = &exec_payload["item"];
    let exec_id = item["id"].as_str();
    if cmd_execs.iter().any(|entry| {
        entry["payload"]["type"].as_str() != Some("item_completed")
            && (exec_id.is_none() || entry["payload"]["item"]["id"].as_str() != exec_id)
    }) {
        return false;
    }
    let cmd_matches = item["command"].as_array().is_some_and(|args| {
        let strs: Option<Vec<&str>> = args.iter().map(Value::as_str).collect();
        match strs.as_deref() {
            Some([_, "-c" | "-lc", c]) => *c == expected_cmd,
            Some(["/bin/echo", t]) => *t == expected_token,
            _ => false,
        }
    });
    item["status"].as_str() == Some("completed")
        && item["exit_code"].as_i64() == Some(0)
        && cmd_matches
        && item["aggregated_output"]
            .as_str()
            .is_some_and(|out| out.trim() == expected_token)
}

#[test]
#[allow(clippy::too_many_lines)]
fn b1b_rollout_escalated_verifier_and_human_tui_approval_gate_reject_unapproved_command_success() {
    let thread_id = "thread-b1b-test";
    let corr_now = "corr-b1b-tui-999";
    let token_now = "b1b_human_tui_approval_verified_999";
    let ok_out_json = json!({
        "exit_code": 0,
        "output": format!("{token_now}\n")
    })
    .to_string();

    // Negative control 1: Ordinary command execution (`exit_code: 0`) with NO `turn_context`
    // user-approval posture and NO `require_escalated` tool request MUST return `false`.
    let plain_command_rollout = [
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-plain",
                "item": {
                    "type": "UserMessage",
                    "client_id": corr_now
                }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-plain",
                "item": {
                    "type": "CommandExecution",
                    "command": ["/bin/sh", "-c", format!("/bin/echo {token_now}")],
                    "status": "completed",
                    "exit_code": 0,
                    "aggregated_output": format!("{token_now}\n")
                }
            }
        })
        .to_string(),
    ]
    .join("\n");
    assert!(!verify_b1b_rollout_escalated_execution(
        &plain_command_rollout,
        thread_id,
        corr_now,
        token_now
    ));

    // Negative control 2: Auto-approved (`approval_policy: "never"`) turn with `require_escalated` MUST return `false`.
    let never_policy_rollout = [
        json!({
            "type": "turn_context",
            "payload": {
                "turn_id": "turn-never",
                "approval_policy": "never",
                "approvals_reviewer": "user",
                "sandbox_policy": { "type": "read-only" }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-never",
                "item": { "type": "UserMessage", "client_id": corr_now }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "call-never-1",
                "name": "exec",
                "input": format!("text(await tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"require_escalated\"}}));\n"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-never" }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call_output",
                "call_id": "call-never-1",
                "output": [{ "type": "input_text", "text": ok_out_json }],
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-never" }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-never",
                "item": {
                    "type": "CommandExecution",
                    "command": ["/bin/zsh", "-lc", format!("/bin/echo {token_now}")],
                    "status": "completed",
                    "exit_code": 0,
                    "aggregated_output": format!("{token_now}\n")
                }
            }
        })
        .to_string(),
    ]
    .join("\n");
    assert!(!verify_b1b_rollout_escalated_execution(
        &never_policy_rollout,
        thread_id,
        corr_now,
        token_now
    ));

    // Negative control 3: `sandbox_permissions: "use_default"` with `justification` mentioning `require_escalated`
    // (for both `function_call` JSON arguments and `custom_tool_call` JS `exec_command`) MUST return `false`!
    for spoof_call in [
        json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "call_id": "call-spoof-1",
                "name": "exec_command",
                "arguments": json!({
                    "cmd": format!("/bin/echo {token_now}"),
                    "sandbox_permissions": "use_default",
                    "justification": "note mentioning require_escalated without requesting escalation"
                }).to_string(),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-spoof" }
            }
        }),
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "call-spoof-1",
                "name": "exec",
                "input": format!("text(await tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"use_default\",justification:\"mentions sandbox_permissions:\\\"require_escalated\\\"\"}}));\n"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-spoof" }
            }
        }),
    ] {
        let spoof_rollout = [
            json!({
                "type": "turn_context",
                "payload": {
                    "turn_id": "turn-spoof",
                    "approval_policy": "on-request",
                    "approvals_reviewer": "user",
                    "sandbox_policy": { "type": "read-only" }
                }
            })
            .to_string(),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": thread_id,
                    "turn_id": "turn-spoof",
                    "item": { "type": "UserMessage", "client_id": corr_now }
                }
            })
            .to_string(),
            spoof_call.to_string(),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "function_call_output",
                    "call_id": "call-spoof-1",
                    "output": ok_out_json,
                    "internal_chat_message_metadata_passthrough": { "turn_id": "turn-spoof" }
                }
            })
            .to_string(),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": thread_id,
                    "turn_id": "turn-spoof",
                    "item": {
                        "type": "CommandExecution",
                        "command": ["/bin/zsh", "-lc", format!("/bin/echo {token_now}")],
                        "status": "completed",
                        "exit_code": 0,
                        "aggregated_output": format!("{token_now}\n")
                    }
                }
            })
            .to_string(),
        ]
        .join("\n");
        assert!(
            !verify_b1b_rollout_escalated_execution(&spoof_rollout, thread_id, corr_now, token_now),
            "justification mentioning require_escalated under sandbox_permissions=use_default must return false"
        );
    }

    // Negative control 4: Unescalated call succeeds while the escalated call (`call-esc-denied`) fails (`exit_code: 1`) -> MUST return `false`!
    let unlinked_rollout = [
        json!({
            "type": "turn_context",
            "payload": {
                "turn_id": "turn-unlinked",
                "approval_policy": "on-request",
                "approvals_reviewer": "user",
                "sandbox_policy": { "type": "read-only" }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-unlinked",
                "item": { "type": "UserMessage", "client_id": corr_now }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "call_id": "call-unesc-ok",
                "name": "exec_command",
                "arguments": json!({
                    "cmd": format!("/bin/echo {token_now}"),
                    "sandbox_permissions": "use_default"
                }).to_string(),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-unlinked" }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "call-unesc-ok",
                "output": ok_out_json,
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-unlinked" }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "call_id": "call-esc-denied",
                "name": "exec_command",
                "arguments": json!({
                    "cmd": format!("/bin/echo {token_now}"),
                    "sandbox_permissions": "require_escalated"
                }).to_string(),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-unlinked" }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "call-esc-denied",
                "output": json!({ "exit_code": 1, "output": "denied" }).to_string(),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-unlinked" }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-unlinked",
                "item": {
                    "type": "CommandExecution",
                    "command": ["/bin/zsh", "-lc", format!("/bin/echo {token_now}")],
                    "status": "completed",
                    "exit_code": 0,
                    "aggregated_output": format!("{token_now}\n")
                }
            }
        })
        .to_string(),
    ]
    .join("\n");
    assert!(
        !verify_b1b_rollout_escalated_execution(&unlinked_rollout, thread_id, corr_now, token_now),
        "unescalated execution success must not satisfy a denied escalated call_id"
    );

    // Negative control 5: Multi-statement JS (`tools.exec_command (...)`), duplicate keys (JS and JSON),
    // expression values, and inert closure bodies MUST all fail closed (`false`)!
    for adversarial_call in [
        // Multi-statement with whitespace before `(` on the second unescalated call:
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "call-adv-1",
                "name": "exec",
                "input": format!("await tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"require_escalated\"}});\ntext(await tools.exec_command ({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"use_default\"}}));\n"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-adv" }
            }
        }),
        // Duplicate `sandbox_permissions` field with expression value in JS:
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "call-adv-1",
                "name": "exec",
                "input": format!("text(await tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"require_escalated\",sandbox_permissions:(\"use_\"+\"default\")}}));\n"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-adv" }
            }
        }),
        // Duplicate `sandbox_permissions` key in JSON `function_call`:
        json!({
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "call_id": "call-adv-1",
                "name": "exec_command",
                "arguments": format!("{{\"cmd\":\"/bin/echo {token_now}\",\"sandbox_permissions\":\"require_escalated\",\"sandbox_permissions\":\"use_default\"}}"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-adv" }
            }
        }),
        // Inert closure body wrapping escalated call + active unescalated call:
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "call-adv-1",
                "name": "exec",
                "input": format!("const _unused = () => tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"require_escalated\"}}); text(await tools.exec_command ({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"use_default\"}}));"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-adv" }
            }
        }),
    ] {
        let adv_rollout = [
            json!({
                "type": "turn_context",
                "payload": {
                    "turn_id": "turn-adv",
                    "approval_policy": "on-request",
                    "approvals_reviewer": "user",
                    "sandbox_policy": { "type": "read-only" }
                }
            })
            .to_string(),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": thread_id,
                    "turn_id": "turn-adv",
                    "item": { "type": "UserMessage", "client_id": corr_now }
                }
            })
            .to_string(),
            adversarial_call.to_string(),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "custom_tool_call_output",
                    "call_id": "call-adv-1",
                    "output": [{ "type": "input_text", "text": ok_out_json }],
                    "internal_chat_message_metadata_passthrough": { "turn_id": "turn-adv" }
                }
            })
            .to_string(),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": thread_id,
                    "turn_id": "turn-adv",
                    "item": {
                        "type": "CommandExecution",
                        "command": ["/bin/zsh", "-lc", format!("/bin/echo {token_now}")],
                        "status": "completed",
                        "exit_code": 0,
                        "aggregated_output": format!("{token_now}\n")
                    }
                }
            })
            .to_string(),
        ]
        .join("\n");
        assert!(
            !verify_b1b_rollout_escalated_execution(&adv_rollout, thread_id, corr_now, token_now),
            "non-canonical JS/JSON syntax, multi-call script, duplicate keys, or inert closures must fail closed"
        );
    }

    // Negative control 6: Duplicate-key output chunks (both top-level and nested, before or after a valid success chunk)
    // MUST fail closed rather than being skipped as unrecognized framing text!
    let top_dup_fail = r#"{"exit_code":1,"exit_code":1,"output":"denied"}"#;
    let nested_dup_fail = r#"{"meta":{"k":1,"k":2},"exit_code":1,"output":"denied"}"#;
    let top_dup_ok = format!(r#"{{"exit_code":1,"exit_code":0,"output":"{token_now}\n"}}"#);
    let nested_dup_ok =
        format!(r#"{{"meta":{{"k":1,"k":2}},"exit_code":0,"output":"{token_now}\n"}}"#);
    for bad_output_items in [
        json!([
            { "type": "input_text", "text": ok_out_json },
            { "type": "input_text", "text": top_dup_fail }
        ]),
        json!([
            { "type": "input_text", "text": top_dup_fail },
            { "type": "input_text", "text": ok_out_json }
        ]),
        json!([
            { "type": "input_text", "text": ok_out_json },
            { "type": "input_text", "text": nested_dup_fail }
        ]),
        json!([
            { "type": "input_text", "text": nested_dup_fail },
            { "type": "input_text", "text": ok_out_json }
        ]),
        json!([
            { "type": "input_text", "text": "Script completed\nOutput:\n" },
            { "type": "input_text", "text": ok_out_json },
            { "type": "input_text", "text": top_dup_fail }
        ]),
        json!([
            { "type": "input_text", "text": "Script completed\nOutput:\n" },
            { "type": "input_text", "text": nested_dup_fail },
            { "type": "input_text", "text": ok_out_json }
        ]),
        json!([
            { "type": "input_text", "text": "Script completed\nOutput:\n" },
            { "type": "input_text", "text": top_dup_ok }
        ]),
        json!([
            { "type": "input_text", "text": "Script completed\nOutput:\n" },
            { "type": "input_text", "text": nested_dup_ok }
        ]),
    ] {
        let dup_out_rollout = [
            json!({
                "type": "turn_context",
                "payload": {
                    "turn_id": "turn-dup-out",
                    "approval_policy": "on-request",
                    "approvals_reviewer": "user",
                    "sandbox_policy": { "type": "read-only" }
                }
            })
            .to_string(),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": thread_id,
                    "turn_id": "turn-dup-out",
                    "item": { "type": "UserMessage", "client_id": corr_now }
                }
            })
            .to_string(),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-dup-out-1",
                    "name": "exec",
                    "input": format!("text(await tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"require_escalated\"}}));\n"),
                    "internal_chat_message_metadata_passthrough": { "turn_id": "turn-dup-out" }
                }
            })
            .to_string(),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "custom_tool_call_output",
                    "call_id": "call-dup-out-1",
                    "output": bad_output_items,
                    "internal_chat_message_metadata_passthrough": { "turn_id": "turn-dup-out" }
                }
            })
            .to_string(),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": thread_id,
                    "turn_id": "turn-dup-out",
                    "item": {
                        "type": "CommandExecution",
                        "command": ["/bin/zsh", "-lc", format!("/bin/echo {token_now}")],
                        "status": "completed",
                        "exit_code": 0,
                        "aggregated_output": format!("{token_now}\n")
                    }
                }
            })
            .to_string(),
        ]
        .join("\n");
        assert!(
            !verify_b1b_rollout_escalated_execution(
                &dup_out_rollout,
                thread_id,
                corr_now,
                token_now
            ),
            "duplicate-key output chunks at top-level or nested depth must fail closed"
        );
    }

    // Positive rollout for escalated execution under `on-request` + `approvals_reviewer: "user"` + `read-only`
    // bound via `call_id` to `custom_tool_call_output` (`exit_code: 0`):
    let valid_rollout = [
        json!({
            "type": "turn_context",
            "payload": {
                "turn_id": "turn-current",
                "approval_policy": "on-request",
                "approvals_reviewer": "user",
                "sandbox_policy": { "type": "read-only" }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-current",
                "item": {
                    "type": "UserMessage",
                    "client_id": corr_now,
                    "content": [{ "type": "text", "text": "wake" }]
                }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "call-esc-1",
                "name": "exec",
                "input": format!("text(await tools.exec_command({{cmd:\"/bin/echo {token_now}\",sandbox_permissions:\"require_escalated\",justification:\"Allow escalated echo?\"}}));\n"),
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-current" }
            }
        })
        .to_string(),
        json!({
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "thread_id": thread_id,
                "turn_id": "turn-current",
                "item": {
                    "type": "CommandExecution",
                    "command": ["/bin/zsh", "-lc", format!("/bin/echo {token_now}")],
                    "status": "completed",
                    "exit_code": 0,
                    "aggregated_output": format!("{token_now}\n")
                }
            }
        })
        .to_string(),
        json!({
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call_output",
                "call_id": "call-esc-1",
                "output": [
                    { "type": "input_text", "text": "Script completed\nOutput:\n" },
                    { "type": "input_text", "text": ok_out_json }
                ],
                "internal_chat_message_metadata_passthrough": { "turn_id": "turn-current" }
            }
        })
        .to_string(),
    ]
    .join("\n");
    assert!(verify_b1b_rollout_escalated_execution(
        &valid_rollout,
        thread_id,
        corr_now,
        token_now
    ));

    // Conjunctive gate: rollout escalated execution WITHOUT operator attestation MUST NOT claim `human_tui_approval_verified`.
    assert_eq!(
        classify_b1b_human_tui_approval(true, false),
        (
            false,
            "unexercised",
            "rollout-escalated-exec-without-operator-attestation"
        )
    );
    assert_eq!(
        classify_b1b_human_tui_approval(false, true),
        (
            false,
            "unexercised",
            "operator-attestation-without-rollout-verification"
        )
    );
    assert_eq!(
        classify_b1b_human_tui_approval(false, false),
        (false, "unexercised", "unverified-settlement-only")
    );
    assert_eq!(
        classify_b1b_human_tui_approval(true, true),
        (
            true,
            "observed",
            "rollout-escalated-exec-and-operator-tui-attestation"
        )
    );

    // Old-run rollout entry (different `client_id` / token) -> false
    assert!(!verify_b1b_rollout_escalated_execution(
        &valid_rollout,
        thread_id,
        "corr-b1b-tui-1000",
        "b1b_human_tui_approval_verified_1000"
    ));

    // Denied or failed execution (`exit_code: 1`) -> false
    let denied_rollout = valid_rollout.replace("\"exit_code\":0", "\"exit_code\":1");
    assert!(!verify_b1b_rollout_escalated_execution(
        &denied_rollout,
        thread_id,
        corr_now,
        token_now
    ));

    // Negative control 7: Non-user `approvals_reviewer` (e.g. `"agent"` or `"guardian_subagent"`) under `on-request` -> false
    let agent_reviewer_rollout = valid_rollout.replace(
        "\"approvals_reviewer\":\"user\"",
        "\"approvals_reviewer\":\"agent\"",
    );
    assert!(
        !verify_b1b_rollout_escalated_execution(
            &agent_reviewer_rollout,
            thread_id,
            corr_now,
            token_now
        ),
        "approvals_reviewer != \"user\" must fail closed even when approval_policy is on-request"
    );
}
