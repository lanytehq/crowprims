//! Feature-gated Agent Client Protocol (ACP v1) controller adapter (`feature = "acp"`).
//!
//! Implements the `controllers/v0` contract for owned `stdio://` ACP v1 attachments
//! (`grok-acp-v1-schema-v1.26.0`, JSON-RPC 2.0 over line-delimited UTF-8 JSON),
//! verified against `grok 1.0.78 (c40aa475b3fe) [alpha]` (`grok agent --no-leader stdio`).
//!
//! This adapter strictly refuses any shared daemon (`shared_daemon_opt_in == true`),
//! non-stdio transport (`unix://`, `http://`, `ws://`), or non-exclusive live seat
//! (`exclusive_writer == false` or `seat_class != Headless`).
//!
//! ## Turn Attribution Notes
//!
//! Because ACP v1 `session/prompt` carries no caller-supplied correlation token on the wire,
//! turn attribution (`verified_prompt_ids`) is bound by comparing the SHA-256 digest of the
//! prompt text echoed in `_x.ai/queue/changed` (`entries[].text` or `runningText`) or
//! `session/update` (`_meta.promptText`) against the dispatched request's `content_sha256`:
//! - Only a matching prompt-text digest may insert a `promptId` into `verified_prompt_ids`
//!   (callbacks such as `session/request_permission` never pre-verify a `promptId`).
//! - Content-digest attribution is sound because the attachment is an owned, single-writer
//!   `stdio://` child session (`exclusive_writer == true`, `shared_daemon_opt_in == false`).
//! - In `grok 1.0.78`, `_x.ai/queue/changed` precedes `session/update`; if a future build
//!   emits a `session/update` tagged with `_meta.promptId` and no `promptText` before
//!   `_x.ai/queue/changed`, the adapter fails closed into `ObservedTargetState::Unknown`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::contract::{
    AgentAdapterConfidence, AgentControlSurface, AgentSeatClass, AgentTransport, AttachmentHandle,
    CallbackAnswer, CallbackAuthorizationGrant, CallbackKind, CallbackRequest, CallbackResolution,
    CapabilityOperations, CapabilityReport, ControllerOperation, CorrelationSemantics,
    CoverageGapReason, EndpointKind, EnvelopeKind, EventAttribution, EvidenceExport,
    ExportedAttachmentSummary, ExportedCallbackRecord, ExportedObservationEvent,
    ExportedOutcomeRecord, ExportedRefusalAckStatus, GrantDecision, HarnessKind, LateReason,
    NativeAckStatus, NativeCorrelation, ObservationCorrelation, ObservationEventKind,
    ObservationRecord, ObservedTargetState, ObservedTurnStatus, OperationDescriptor,
    OperationOrigin, OperationOutcome, OperationRequest, OutcomeReasonCode, OutcomeStatus,
    RefusalFailureReason, RefusalReceipt, SurfaceStability, TargetKind,
};
use crate::ws_uds::{sha256_hex, WireTransport, WireWriter};

/// Pinned adapter ID for Grok Build ACP v1 over owned `stdio://`.
pub const GROK_ACP_V1_ADAPTER_ID: &str = "grok-acp-stdio";
/// Pinned dialect ID for Grok Build ACP v1 (`acp-schema-v1.26.0`).
pub const GROK_ACP_V1_DIALECT_PIN: &str = "grok-acp-v1-schema-v1.26.0";
/// Pinned runtime version for Grok Build ACP v1.
pub const GROK_ACP_V1_RUNTIME_VERSION: &str = "grok 1.0.78 (c40aa475b3fe) [alpha]";
/// Pinned binary SHA-256 for `grok 1.0.78 (c40aa475b3fe) [alpha]` (`darwin-arm64`).
pub const GROK_ACP_V1_BINARY_SHA256: &str =
    "b9c30952eb0be0e1fbd73fb98591305df938f44d92896cc0bcadd44dfd3e950c";
/// Pinned refusal method token for ACP v1 `session/request_permission`.
pub const GROK_ACP_V1_PINNED_REFUSAL_METHOD: &str = "session/request_permission:reject";

/// Maximum content-free observations buffered in memory waiting for caller drainage.
pub const MAX_BUFFERED_OBSERVATIONS: usize = 256;
/// Maximum pending callbacks buffered in memory waiting for host resolution.
pub const MAX_PENDING_CALLBACKS: usize = 64;
/// Maximum non-matching control frames pumped while waiting for a single RPC response or confirmation.
pub const MAX_RPC_WAIT_FRAMES: usize = 256;
/// Maximum streaming chunk notifications (`session/update` chunks) pumped during a single RPC wait.
pub const MAX_STREAMING_WAIT_FRAMES: usize = 16_384;
/// Maximum entries retained in replay-tracking sets (`claims`, `deliveries`, `callbacks`, `turns`).
pub const MAX_TRACKED_HISTORY: usize = 1024;
/// Maximum outcomes retained in `EvidenceExport` (`evidence-export.schema.json`).
pub const MAX_EXPORTED_OUTCOMES: usize = 64;
/// Maximum callbacks retained in `EvidenceExport` (`evidence-export.schema.json`).
pub const MAX_EXPORTED_CALLBACKS: usize = 64;
/// Maximum observation events retained in `EvidenceExport` (`evidence-export.schema.json`).
pub const MAX_EXPORTED_OBSERVATIONS: usize = 256;
/// Maximum coverage gaps retained in `EvidenceExport` (`evidence-export.schema.json`).
pub const MAX_EXPORTED_COVERAGE_GAPS: usize = 16;
/// Maximum UTF-8 bytes allowed in `NarrowInput.text_bytes` (`operation-request.schema.json`).
pub const MAX_NARROW_INPUT_TEXT_BYTES: usize = 262_144;

/// Errors returned when constructing or initializing an [`AcpControllerClient`].
#[derive(Debug, Error)]
pub enum AcpAdapterError {
    /// Attachment violates structural `attachment-handle/v0` or ACP v1 stdio constraints.
    #[error("invalid attachment handle: {0}")]
    InvalidAttachment(String),
    /// Transport I/O failed during setup.
    #[error("transport setup failed: {0}")]
    TransportSetup(#[from] io::Error),
    /// `initialize` handshake failed or was rejected by the peer.
    #[error("initialize handshake failed: {0}")]
    HandshakeFailed(String),
}

/// Typed transport failure when emitting a callback answer over the wire,
/// preserving the attempted authorization decision and whether any wire bytes
/// were written before the error occurred (`SEM-C07..SEM-C09`).
#[derive(Debug, Error)]
#[error(
    "callback resolution transport failure (native_io_performed={native_io_performed}): {source}"
)]
pub struct CallbackResolutionError {
    /// Identifier of the callback request that failed to transmit.
    pub callback_id: String,
    /// Native JSON-RPC request ID of the callback.
    pub native_request_id: String,
    /// Attempted host grant decision (`Some(Approve | Deny)` for registered handler, `None` for absent handler).
    pub attempted_decision: Option<GrantDecision>,
    /// Validated host authorization grant (if `handler_registered == true`).
    pub grant: Option<CallbackAuthorizationGrant>,
    /// `true` if one or more bytes reached the writer before the write/flush failed
    /// (leaving peer state uncertain); `false` if zero bytes were written.
    pub native_io_performed: bool,
    /// Underlying transport I/O error.
    #[source]
    pub source: io::Error,
}

/// Host-supplied configuration for [`AcpControllerClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpControllerConfig {
    /// Explicit host opt-in to experimental protocol surfaces.
    pub allow_experimental: bool,
    /// Categorical adapter confidence assessed by the host (`NeverQualified` by default).
    pub adapter_confidence: AgentAdapterConfidence,
    /// Current attachment owner generation known to the host (validated against `attachment.owner_generation`).
    pub current_attachment_generation: u64,
    /// Read/write and overall RPC wait timeout (`5s` by default).
    pub rpc_timeout: Duration,
    /// Host-policy lifetime window for incoming wire callback requests (`30s` by default).
    pub callback_ttl: Duration,
    /// Whether the host has registered a callback handler to resolve queued callbacks
    /// via [`AcpControllerClient::next_pending_callback`] and [`AcpControllerClient::resolve_callback`].
    /// When `false` (default), incoming `session/request_permission` requests are automatically
    /// refused with `reject-once` (`SEM-C09`).
    pub callback_handler_registered: bool,
    /// Optional runtime-measured SHA-256 digest of the `grok` executable (runtime drift check).
    pub measured_runtime_executable_sha256: Option<String>,
}

impl Default for AcpControllerConfig {
    fn default() -> Self {
        Self {
            allow_experimental: false,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 1,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            callback_handler_registered: false,
            measured_runtime_executable_sha256: None,
        }
    }
}

impl AcpControllerConfig {
    /// Streams and records the SHA-256 digest of the canonical `grok` executable at
    /// `executable_path` into [`Self::measured_runtime_executable_sha256`].
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if `executable_path` cannot be canonicalized, is not a
    /// regular file, or cannot be read.
    pub fn with_measured_executable(mut self, executable_path: &Path) -> io::Result<Self> {
        self.measured_runtime_executable_sha256 =
            Some(crate::ws_uds::measure_executable_sha256(executable_path)?);
        Ok(self)
    }
}

/// Host-issued callback authorization grant plus target-binding metadata (`SEM-C07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedCallbackGrant {
    /// Serialized grant record (`grant_id`, `policy_handle`, `decision`).
    pub grant: CallbackAuthorizationGrant,
    /// Bound attachment generation for which the grant was issued.
    pub attachment_generation: u64,
    /// Bound native turn ID for which the grant was issued.
    pub turn_id: String,
    /// Bound native request ID for which the grant was issued.
    pub native_request_id: String,
}

/// Callback runtime context supplied when resolving a [`CallbackRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackEvalContext {
    /// RFC 3339 timestamp when the answer is presented.
    pub presented_at: String,
    /// Whether the native request was cancelled before presentation.
    pub request_cancelled: bool,
    /// Whether the enclosing turn already completed before presentation.
    pub request_completed: bool,
    /// Current attachment owner generation on the host.
    pub current_attachment_generation: u64,
    /// Optional host authorization grant (`Some` when `handler_registered == true`).
    pub grant: Option<PresentedCallbackGrant>,
    /// When `true` on an absent-handler refusal (`handler_registered == false`), the client
    /// waits through the receive demultiplexer after writing the `reject-once` response and
    /// upgrades the receipt to [`NativeAckStatus::ConfirmedDenial`] only if the peer emits
    /// a pinned `session/update` (`tool_call_update` with `status == "failed"` or
    /// `_meta.toolNotRun == "rejected"`) bound to `(session_id, tool_call_id)` or a
    /// `PermissionRejected` prompt termination for the active turn.
    pub await_peer_confirmation: bool,
}

/// Closed outbound JSON-RPC 2.0 wire structs. None of these structs contain `model`,
/// `cwd`, `sandboxPolicy`, `approvalPolicy`, `effort`, or instruction override fields.
#[derive(Serialize)]
struct OutboundJsonRpc<'a, P: Serialize> {
    jsonrpc: &'static str,
    id: &'a str,
    method: &'a str,
    params: P,
}

#[derive(Serialize)]
struct OutboundJsonRpcNotification<'a, P: Serialize> {
    jsonrpc: &'static str,
    method: &'a str,
    params: P,
}

#[derive(Serialize)]
struct ClientInfo<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct FsClientCapabilities {
    #[serde(rename = "readTextFile")]
    read_text_file: bool,
    #[serde(rename = "writeTextFile")]
    write_text_file: bool,
}

#[derive(Serialize)]
struct AcpClientCapabilities {
    fs: FsClientCapabilities,
    terminal: bool,
}

#[derive(Serialize)]
struct AcpInitializeParams<'a> {
    #[serde(rename = "protocolVersion")]
    protocol_version: u32,
    #[serde(rename = "clientInfo")]
    client_info: ClientInfo<'a>,
    #[serde(rename = "clientCapabilities")]
    client_capabilities: AcpClientCapabilities,
}

#[derive(Serialize)]
struct PromptContentBlock<'a> {
    #[serde(rename = "type")]
    content_type: &'a str,
    text: &'a str,
}

#[derive(Serialize)]
struct SessionPromptParams<'a> {
    #[serde(rename = "sessionId")]
    session_id: &'a str,
    prompt: [PromptContentBlock<'a>; 1],
}

#[derive(Serialize)]
struct SessionCancelParams<'a> {
    #[serde(rename = "sessionId")]
    session_id: &'a str,
}

#[derive(Serialize)]
struct SelectedPermissionOutcome<'a> {
    outcome: &'static str,
    #[serde(rename = "optionId")]
    option_id: &'a str,
}

#[derive(Serialize)]
struct PermissionOutcomeResult<'a> {
    outcome: SelectedPermissionOutcome<'a>,
}

#[derive(Serialize)]
struct PermissionDecisionResponse<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: PermissionOutcomeResult<'a>,
}

#[derive(Serialize)]
struct JsonRpcErrorObject<'a> {
    code: i32,
    message: &'a str,
}

#[derive(Serialize)]
struct JsonRpcErrorResponse<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    error: JsonRpcErrorObject<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcpFrameClass {
    ControlOrLifecycle,
    StreamingChunk,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NativeCallbackKey {
    attachment_generation: u64,
    turn_id: String,
    native_request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CallbackLifecycleState {
    Pending,
    Resolving,
    Resolved,
}

#[derive(Debug, Clone)]
struct NativeCallbackEntry {
    callback_id: String,
    cancellation_token: String,
    wire_id: Value,
    tool_call_id: Option<String>,
    allow_option_id: String,
    reject_option_id: String,
    cancelled: bool,
    turn_completed: bool,
    state: CallbackLifecycleState,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DeclinedToolCallKey {
    session_id: String,
    tool_call_id: String,
}

#[derive(Debug, Clone)]
struct BufferedObservation {
    attribution: EventAttribution,
    event_kind: ObservationEventKind,
    native_method: String,
    correlation: ObservationCorrelation,
    turn_status: ObservedTurnStatus,
    proves_new_turn: bool,
    coverage_gaps: Vec<CoverageGapReason>,
}

enum PromptStartWaitOutcome {
    TurnStarted(String),
    ImmediateResponse(Value),
    UnreconciledForeignTurn,
}

#[allow(clippy::struct_excessive_bools)]
struct ClientState {
    next_rpc_id: u64,
    next_observation_seq: u64,
    next_callback_seq: u64,
    local_target_state: ObservedTargetState,
    active_turn_id: Option<String>,
    active_prompt_rpc_id: Option<String>,
    active_prompt_client_corr_id: Option<String>,
    active_prompt_content_sha256: Option<String>,
    active_prompt_started_turn_id: Option<String>,
    active_prompt_verified_turn_id: Option<String>,
    active_prompt_turn_started_emitted: bool,
    cancel_wait_rpc_id: Option<String>,
    cancel_wait_turn_id: Option<String>,
    reader_busy: bool,
    pending_rpc_ids: BTreeSet<String>,
    rpc_responses: BTreeMap<String, Value>,
    verified_prompt_ids: BTreeSet<String>,
    foreign_prompt_ids: BTreeSet<String>,
    tool_call_turn_ids: BTreeMap<String, String>,
    declined_tool_calls: BTreeSet<DeclinedToolCallKey>,
    permission_rejected_turns: BTreeSet<String>,
    cancelled_turns: BTreeSet<String>,
    completed_turns: BTreeSet<String>,
    completed_verified_turns: BTreeSet<String>,
    emitted_terminal_turns: BTreeSet<String>,
    cancelled_callback_tokens: BTreeSet<String>,
    consumed_claims: BTreeSet<String>,
    consumed_deliveries: BTreeSet<String>,
    consumed_grants: BTreeSet<String>,
    unreconciled_unknown_present: bool,
    safety_capacity_exhausted: bool,
    known_server_correlation_ids: BTreeSet<String>,
    buffered_observations: VecDeque<BufferedObservation>,
    pending_callbacks: VecDeque<CallbackRequest>,
    native_callbacks: BTreeMap<NativeCallbackKey, NativeCallbackEntry>,
    requests_issued: usize,
    outcomes_recorded: Vec<ExportedOutcomeRecord>,
    callbacks_recorded: Vec<ExportedCallbackRecord>,
    observations_recorded: usize,
    observation_events: Vec<ExportedObservationEvent>,
    coverage_gaps: Vec<CoverageGapReason>,
}

impl ClientState {
    fn latch_unreconciled_unknown(&mut self) {
        self.unreconciled_unknown_present = true;
        self.local_target_state = ObservedTargetState::Unknown;
        self.active_turn_id = None;
        self.active_prompt_rpc_id = None;
        self.active_prompt_client_corr_id = None;
        self.active_prompt_content_sha256 = None;
        self.active_prompt_started_turn_id = None;
        self.active_prompt_verified_turn_id = None;
        self.active_prompt_turn_started_emitted = false;
        self.cancel_wait_turn_id = None;
    }

    fn latch_safety_capacity_exhausted(&mut self) {
        self.safety_capacity_exhausted = true;
        self.latch_unreconciled_unknown();
        self.push_coverage_gap(CoverageGapReason::DroppedFrames);
    }

    fn record_cancelled_token(&mut self, token: &str) -> bool {
        for entry in self.native_callbacks.values_mut() {
            if entry.cancellation_token == token {
                entry.cancelled = true;
            }
        }
        if token.is_empty() || self.cancelled_callback_tokens.contains(token) {
            return true;
        }
        if self.cancelled_callback_tokens.len() < MAX_TRACKED_HISTORY {
            self.cancelled_callback_tokens.insert(token.to_string());
            true
        } else {
            self.latch_safety_capacity_exhausted();
            false
        }
    }

    fn record_completed_turn(&mut self, turn_id: &str) -> bool {
        for (key, entry) in &mut self.native_callbacks {
            if key.turn_id == turn_id {
                entry.turn_completed = true;
            }
        }
        if turn_id.is_empty() || self.completed_turns.contains(turn_id) {
            return true;
        }
        if self.completed_turns.len() < MAX_TRACKED_HISTORY {
            self.completed_turns.insert(turn_id.to_string());
            true
        } else {
            self.latch_safety_capacity_exhausted();
            false
        }
    }

    fn record_completed_verified_turn(&mut self, turn_id: &str) -> bool {
        let ok_completed = self.record_completed_turn(turn_id);
        if turn_id.is_empty() || self.completed_verified_turns.contains(turn_id) {
            return ok_completed;
        }
        if self.completed_verified_turns.len() < MAX_TRACKED_HISTORY {
            self.completed_verified_turns.insert(turn_id.to_string());
            ok_completed
        } else {
            self.latch_safety_capacity_exhausted();
            false
        }
    }

    fn record_cancelled_turn(&mut self, turn_id: &str) {
        let _ = self.record_completed_turn(turn_id);
        if !turn_id.is_empty() && self.cancelled_turns.len() < MAX_TRACKED_HISTORY {
            self.cancelled_turns.insert(turn_id.to_string());
        }
    }

    fn record_server_correlation(&mut self, cid: &str) -> bool {
        if cid.is_empty() || self.known_server_correlation_ids.contains(cid) {
            return true;
        }
        if self.known_server_correlation_ids.len() < MAX_TRACKED_HISTORY {
            self.known_server_correlation_ids.insert(cid.to_string());
            true
        } else {
            self.latch_safety_capacity_exhausted();
            false
        }
    }

    fn push_coverage_gap(&mut self, gap: CoverageGapReason) {
        if self.coverage_gaps.len() < MAX_EXPORTED_COVERAGE_GAPS {
            self.coverage_gaps.push(gap);
        }
    }

    fn push_outcome(&mut self, record: ExportedOutcomeRecord) {
        if self.outcomes_recorded.len() < MAX_EXPORTED_OUTCOMES {
            self.outcomes_recorded.push(record);
        } else {
            self.push_coverage_gap(CoverageGapReason::DroppedFrames);
        }
    }

    fn push_callback(&mut self, record: ExportedCallbackRecord) {
        if self.callbacks_recorded.len() < MAX_EXPORTED_CALLBACKS {
            self.callbacks_recorded.push(record);
        } else {
            self.push_coverage_gap(CoverageGapReason::DroppedFrames);
        }
    }

    fn push_observation_event(&mut self, record: ExportedObservationEvent) {
        if self.observation_events.len() < MAX_EXPORTED_OBSERVATIONS {
            self.observation_events.push(record);
        } else {
            self.push_coverage_gap(CoverageGapReason::DroppedFrames);
        }
    }
}

fn is_valid_id_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_valid_prefixed_handle(s: &str, prefix: &str, max_len: usize) -> bool {
    s.len() <= max_len
        && s.strip_prefix(prefix)
            .is_some_and(|rest| is_valid_id_token(rest, max_len))
}

fn is_valid_locator_handle(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    let mut chars = scheme.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && is_valid_id_token(rest, 256)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Grok Build ACP v1 controller client (`controllers/v0`, `feature = "acp"`).
///
/// Coordinates a single logical receive demultiplexer across `reader`, `writer`,
/// `state`, and `demux_cv` so JSON-RPC 2.0 responses are never stolen by concurrent
/// `observe_next_notification` callers and `state` is never held across blocking
/// transport reads.
pub struct AcpControllerClient {
    attachment: AttachmentHandle,
    capability: CapabilityReport,
    config: AcpControllerConfig,
    reader_stop: Arc<AtomicBool>,
    reader_handle: Mutex<Option<JoinHandle<()>>>,
    clock: Arc<dyn Fn() -> OffsetDateTime + Send + Sync>,
    dispatch_lock: Mutex<()>,
    reader: Mutex<Option<mpsc::Receiver<io::Result<String>>>>,
    writer: Mutex<WireWriter>,
    state: Mutex<ClientState>,
    demux_cv: Condvar,
}

impl Drop for AcpControllerClient {
    fn drop(&mut self) {
        self.reader_stop.store(true, Ordering::SeqCst);
        if let Ok(mut rx_guard) = self.reader.lock() {
            let _ = rx_guard.take();
        }
    }
}

impl AcpControllerClient {
    /// Builds a capability report for `attachment` and `config` after validating
    /// structural `attachment-handle/v0` and ACP v1 owned-stdio invariants.
    ///
    /// # Errors
    ///
    /// Returns [`AcpAdapterError::InvalidAttachment`] if `attachment` violates
    /// `attachment-handle/v0` or ACP v1 owned-stdio constraints.
    #[allow(clippy::too_many_lines)]
    pub fn build_capability_report(
        attachment: &AttachmentHandle,
        config: &AcpControllerConfig,
    ) -> Result<CapabilityReport, AcpAdapterError> {
        if attachment.contract != "crowprims/controllers/attachment-handle/v0" {
            return Err(AcpAdapterError::InvalidAttachment(
                "unexpected attachment contract version".to_string(),
            ));
        }
        if !is_valid_id_token(&attachment.attachment_id, 128) {
            return Err(AcpAdapterError::InvalidAttachment(
                "invalid attachment_id format".to_string(),
            ));
        }
        if attachment.harness != HarnessKind::Grok {
            return Err(AcpAdapterError::InvalidAttachment(
                "AcpControllerClient requires harness == grok".to_string(),
            ));
        }
        if attachment.owner_generation == 0 {
            return Err(AcpAdapterError::InvalidAttachment(
                "owner_generation must be >= 1".to_string(),
            ));
        }
        if config.current_attachment_generation != attachment.owner_generation {
            return Err(AcpAdapterError::InvalidAttachment(
                "config.current_attachment_generation must match attachment.owner_generation"
                    .to_string(),
            ));
        }
        if !is_valid_prefixed_handle(&attachment.policy_handle, "policy:", 256) {
            return Err(AcpAdapterError::InvalidAttachment(
                "invalid policy_handle format".to_string(),
            ));
        }
        if !is_valid_prefixed_handle(&attachment.credentials_handle, "cred-handle:", 256) {
            return Err(AcpAdapterError::InvalidAttachment(
                "invalid credentials_handle format".to_string(),
            ));
        }
        if !is_valid_locator_handle(&attachment.endpoint.locator_handle) {
            return Err(AcpAdapterError::InvalidAttachment(
                "invalid endpoint.locator_handle format".to_string(),
            ));
        }
        if !attachment.target_identity.single_target_pinned
            || attachment.target_identity.target_kind != TargetKind::Session
            || attachment
                .target_identity
                .native_target_id
                .trim()
                .is_empty()
            || attachment.target_identity.native_target_id.len() > 256
        {
            return Err(AcpAdapterError::InvalidAttachment(
                "ACP v1 requires target_kind=session, single_target_pinned=true, and 1..=256 byte native_target_id"
                    .to_string(),
            ));
        }
        if attachment.endpoint.kind != EndpointKind::OwnedChildStdio
            || attachment.transport != AgentTransport::Stdio
            || attachment.seat_class != AgentSeatClass::Headless
            || attachment.control_surface != AgentControlSurface::SessionApi
            || !attachment.exclusive_writer
            || attachment.endpoint.shared_daemon_opt_in
        {
            return Err(AcpAdapterError::InvalidAttachment(
                "ACP v1 requires endpoint.kind=owned-child-stdio, transport=stdio, seat_class=headless, control_surface=session-api, exclusive_writer=true, and shared_daemon_opt_in=false"
                    .to_string(),
            ));
        }

        if let Some(sha) = config.measured_runtime_executable_sha256.as_deref() {
            if !is_valid_sha256_hex(sha) {
                return Err(AcpAdapterError::InvalidAttachment(
                    "measured_runtime_executable_sha256 must be 64 lowercase hex characters"
                        .to_string(),
                ));
            }
        }
        let runtime_sha = config
            .measured_runtime_executable_sha256
            .as_deref()
            .unwrap_or(GROK_ACP_V1_BINARY_SHA256);
        let conf = if runtime_sha == GROK_ACP_V1_BINARY_SHA256 {
            config.adapter_confidence
        } else {
            AgentAdapterConfidence::DriftOrStale
        };
        Ok(CapabilityReport {
            contract: "crowprims/controllers/capability-report/v0".to_string(),
            adapter_id: GROK_ACP_V1_ADAPTER_ID.to_string(),
            adapter_revision: env!("CARGO_PKG_VERSION").to_string(),
            harness: HarnessKind::Grok,
            protocol_pin: GROK_ACP_V1_DIALECT_PIN.to_string(),
            runtime_version_pin: GROK_ACP_V1_RUNTIME_VERSION.to_string(),
            runtime_executable_sha256: runtime_sha.to_string(),
            seat_class: AgentSeatClass::Headless,
            control_surface: AgentControlSurface::SessionApi,
            transport: AgentTransport::Stdio,
            adapter_confidence: conf,
            surface_stability: SurfaceStability::Stable,
            exposed_action_classes: vec![3, 4],
            correlation_semantics: CorrelationSemantics {
                envelope_kind: EnvelopeKind::AcpJsonrpc2_0,
                server_side_deduplication: false,
                requires_list_reconciliation: false,
                turn_completion_signal: "session/prompt:response".to_string(),
            },
            operations: CapabilityOperations {
                start_turn: OperationDescriptor {
                    supported: true,
                    native_method: Some("session/prompt".to_string()),
                    surface_stability: SurfaceStability::Stable,
                    confidence: conf,
                },
                queue_turn: OperationDescriptor {
                    supported: false,
                    native_method: None,
                    surface_stability: SurfaceStability::NotSupported,
                    confidence: conf,
                },
                modify_in_progress_turn: OperationDescriptor {
                    supported: false,
                    native_method: None,
                    surface_stability: SurfaceStability::NotSupported,
                    confidence: conf,
                },
                interrupt: OperationDescriptor {
                    supported: true,
                    native_method: Some("session/cancel".to_string()),
                    surface_stability: SurfaceStability::Stable,
                    confidence: conf,
                },
                reconcile_target_state: OperationDescriptor {
                    supported: false,
                    native_method: None,
                    surface_stability: SurfaceStability::NotSupported,
                    confidence: conf,
                },
                rejoin_owned_attachment: OperationDescriptor {
                    supported: false,
                    native_method: None,
                    surface_stability: SurfaceStability::NotSupported,
                    confidence: conf,
                },
            },
        })
    }

    /// Creates a client for an owned `stdio://` ACP v1 attachment over host-supplied
    /// `reader` and `writer` streams.
    ///
    /// # Errors
    ///
    /// Returns [`AcpAdapterError::InvalidAttachment`] if `attachment` is not a valid
    /// `owned-child-stdio` Grok ACP v1 attachment.
    pub fn from_stdio_streams<R, W>(
        attachment: AttachmentHandle,
        config: AcpControllerConfig,
        reader: R,
        writer: W,
    ) -> Result<Self, AcpAdapterError>
    where
        R: BufRead + Send + 'static,
        W: Write + Send + 'static,
    {
        let capability = Self::build_capability_report(&attachment, &config)?;
        let (mut wire_reader, wire_writer) = WireTransport::new_ndjson(reader, writer).into_split();
        let reader_stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&reader_stop);
        let (tx, rx) = mpsc::sync_channel::<io::Result<String>>(64);
        let handle = std::thread::Builder::new()
            .name("crowprims-acp-stdio-reader".to_string())
            .spawn(move || {
                let dummy_writer = Mutex::new(WireWriter::Ndjson {
                    writer: Box::new(io::sink()),
                    corrupted: false,
                });
                loop {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let res = wire_reader.recv_frame(&dummy_writer);
                    let is_err = res.is_err();
                    if tx.send(res).is_err() || is_err {
                        break;
                    }
                }
            })?;
        Ok(Self {
            attachment,
            capability,
            config,
            reader_stop,
            reader_handle: Mutex::new(Some(handle)),
            clock: Arc::new(OffsetDateTime::now_utc),
            dispatch_lock: Mutex::new(()),
            reader: Mutex::new(Some(rx)),
            writer: Mutex::new(wire_writer),
            state: Mutex::new(ClientState {
                next_rpc_id: 1,
                next_observation_seq: 1,
                next_callback_seq: 1,
                local_target_state: ObservedTargetState::Unknown,
                active_turn_id: None,
                active_prompt_rpc_id: None,
                active_prompt_client_corr_id: None,
                active_prompt_content_sha256: None,
                active_prompt_started_turn_id: None,
                active_prompt_verified_turn_id: None,
                active_prompt_turn_started_emitted: false,
                cancel_wait_rpc_id: None,
                cancel_wait_turn_id: None,
                reader_busy: false,
                pending_rpc_ids: BTreeSet::new(),
                rpc_responses: BTreeMap::new(),
                verified_prompt_ids: BTreeSet::new(),
                foreign_prompt_ids: BTreeSet::new(),
                tool_call_turn_ids: BTreeMap::new(),
                declined_tool_calls: BTreeSet::new(),
                permission_rejected_turns: BTreeSet::new(),
                cancelled_turns: BTreeSet::new(),
                completed_turns: BTreeSet::new(),
                completed_verified_turns: BTreeSet::new(),
                emitted_terminal_turns: BTreeSet::new(),
                cancelled_callback_tokens: BTreeSet::new(),
                consumed_claims: BTreeSet::new(),
                consumed_deliveries: BTreeSet::new(),
                consumed_grants: BTreeSet::new(),
                unreconciled_unknown_present: false,
                safety_capacity_exhausted: false,
                known_server_correlation_ids: BTreeSet::new(),
                buffered_observations: VecDeque::new(),
                pending_callbacks: VecDeque::new(),
                native_callbacks: BTreeMap::new(),
                requests_issued: 0,
                outcomes_recorded: Vec::new(),
                callbacks_recorded: Vec::new(),
                observations_recorded: 0,
                observation_events: Vec::new(),
                coverage_gaps: Vec::new(),
            }),
            demux_cv: Condvar::new(),
        })
    }

    /// Replaces the client's UTC clock source (used to stamp `received_at` and
    /// `deadline_at` on wire callbacks when no explicit observation timestamp is provided).
    #[must_use]
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> OffsetDateTime + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Returns `true` if the background stdio reader thread has exited cleanly.
    ///
    /// # Panics
    ///
    /// Panics only if the internal reader-handle mutex was poisoned.
    #[must_use]
    pub fn is_reader_thread_finished(&self) -> bool {
        self.reader_handle
            .lock()
            .expect("reader_handle mutex")
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    /// Signals stop and joins the background stdio reader thread once its input stream reaches EOF.
    ///
    /// # Errors
    ///
    /// Returns the thread panic payload if the background reader thread panicked.
    ///
    /// # Panics
    ///
    /// Panics only if the internal reader-handle mutex was poisoned.
    pub fn join_reader_thread(&self) -> std::thread::Result<()> {
        self.reader_stop.store(true, Ordering::SeqCst);
        drop(self.reader.lock().expect("controller reader mutex").take());
        let handle = self
            .reader_handle
            .lock()
            .expect("reader_handle mutex")
            .take();
        if let Some(h) = handle {
            h.join()?;
        }
        Ok(())
    }

    /// Marks `cancellation_token` as cancelled so any subsequent [`Self::resolve_callback`]
    /// for that token is rejected pre-I/O with [`LateReason::RequestCancelled`].
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    pub fn cancel_callback(&self, cancellation_token: &str) {
        let mut guard = self.state.lock().expect("controller state mutex");
        guard.record_cancelled_token(cancellation_token);
    }

    /// Returns whether safety-state tracking capacity ([`MAX_TRACKED_HISTORY`]) has been
    /// exhausted on this client instance.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    #[must_use]
    pub fn is_safety_capacity_exhausted(&self) -> bool {
        self.state
            .lock()
            .expect("controller state mutex")
            .safety_capacity_exhausted
    }

    /// Returns a reference to the client's [`AttachmentHandle`].
    #[must_use]
    pub const fn attachment(&self) -> &AttachmentHandle {
        &self.attachment
    }

    /// Returns a reference to the client's [`CapabilityReport`].
    #[must_use]
    pub const fn capability_report(&self) -> &CapabilityReport {
        &self.capability
    }

    /// Returns the client's currently tracked local target state.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    #[must_use]
    pub fn local_target_state(&self) -> ObservedTargetState {
        self.state
            .lock()
            .expect("controller state mutex")
            .local_target_state
    }

    /// Updates the client's tracked local target state.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    pub fn set_local_target_state(&self, target_state: ObservedTargetState) {
        let mut guard = self.state.lock().expect("controller state mutex");
        guard.local_target_state = target_state;
        if target_state == ObservedTargetState::Idle {
            guard.active_turn_id = None;
            guard.active_prompt_rpc_id = None;
            guard.active_prompt_client_corr_id = None;
            guard.active_prompt_started_turn_id = None;
            guard.active_prompt_turn_started_emitted = false;
        }
    }

    /// Pops the next pending [`CallbackRequest`] demultiplexed from the wire when
    /// [`AcpControllerConfig::callback_handler_registered`] is `true`.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    #[must_use]
    pub fn next_pending_callback(&self) -> Option<CallbackRequest> {
        self.state
            .lock()
            .expect("controller state mutex")
            .pending_callbacks
            .pop_front()
    }

    /// Sends the ACP v1 JSON-RPC 2.0 `initialize` request (`protocolVersion: 1`)
    /// and validates the peer's `InitializeResponse`.
    ///
    /// # Errors
    ///
    /// Returns [`AcpAdapterError::HandshakeFailed`] if the peer rejects or fails
    /// to respond to `initialize` with `"jsonrpc": "2.0"` and `result.protocolVersion == 1`.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex was poisoned.
    pub fn initialize(&self) -> Result<(), AcpAdapterError> {
        let _dispatch_guard = self.dispatch_lock.lock().expect("dispatch mutex");
        let req_id = self.alloc_and_register_rpc_id();
        let init_msg = OutboundJsonRpc {
            jsonrpc: "2.0",
            id: &req_id,
            method: "initialize",
            params: AcpInitializeParams {
                protocol_version: 1,
                client_info: ClientInfo {
                    name: "crowprims-controllers",
                    version: env!("CARGO_PKG_VERSION"),
                },
                client_capabilities: AcpClientCapabilities {
                    fs: FsClientCapabilities {
                        read_text_file: false,
                        write_text_file: false,
                    },
                    terminal: false,
                },
            },
        };
        let serialized = serde_json::to_string(&init_msg)
            .map_err(|e| AcpAdapterError::HandshakeFailed(e.to_string()))?;
        if let Err(e) = self.send_raw_frame(&serialized) {
            self.unregister_rpc_id(&req_id);
            return Err(AcpAdapterError::HandshakeFailed(e.to_string()));
        }

        let resp = self
            .wait_for_rpc_response(&req_id)
            .map_err(|e| AcpAdapterError::HandshakeFailed(e.to_string()))?;
        if resp["jsonrpc"].as_str() != Some("2.0")
            || resp.get("error").is_some()
            || resp["result"]["protocolVersion"].as_u64() != Some(1)
        {
            return Err(AcpAdapterError::HandshakeFailed(
                "peer returned error or unexpected protocolVersion to ACP v1 initialize"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Dispatches a Class 3 [`OperationRequest`], holding the per-attachment
    /// `dispatch_lock` across pre-I/O checks, idle verification, wire I/O, and
    /// target-state transition.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex was poisoned.
    #[allow(clippy::too_many_lines)]
    pub fn dispatch(&self, req: &OperationRequest, payload_text: Option<&str>) -> OperationOutcome {
        let _dispatch_guard = self.dispatch_lock.lock().expect("dispatch mutex");
        {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.requests_issued += 1;
        }

        let op = req.operation;
        let op_desc = self.operation_descriptor(op);
        let client_corr_id = req
            .input
            .as_ref()
            .map(|inp| inp.client_correlation_id.clone());

        // 0. Scalar & contract admission before any native I/O
        if req.contract != "crowprims/controllers/operation-request/v0"
            || !is_valid_id_token(&req.request_id, 128)
        {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::DigestMismatchPreIo,
                None,
                None,
            );
        }

        // 1. SEM-C01: target_id & attachment_id binding pre-I/O
        if req.attachment_id != self.attachment.attachment_id
            || req.target_id != self.attachment.target_identity.native_target_id
        {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::TargetMismatchPreIo,
                None,
                None,
            );
        }

        // 2. SEM-C02: owner_generation binding for all operations
        if req.attachment_generation != self.attachment.owner_generation
            || self.config.current_attachment_generation != self.attachment.owner_generation
        {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::GenerationMismatchPreIo,
                None,
                None,
            );
        }

        // 3. SEM-C04 & operation-specific origin admission
        let origin_valid = match op {
            ControllerOperation::StartTurn | ControllerOperation::QueueTurn => matches!(
                req.origin,
                OperationOrigin::HostCommand | OperationOrigin::SignalWake
            ),
            ControllerOperation::ModifyInProgressTurn
            | ControllerOperation::Interrupt
            | ControllerOperation::RejoinOwnedAttachment => {
                req.origin == OperationOrigin::HostCommand
            }
            ControllerOperation::ReconcileTargetState => {
                req.origin == OperationOrigin::Reconciliation
            }
        };
        if !origin_valid {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                None,
                None,
            );
        }

        // 4. SEM-C02: authorization fence & payload digest verification for state-changing ops
        if op == ControllerOperation::ReconcileTargetState {
            if req.input.is_some() || payload_text.is_some() {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    None,
                    None,
                );
            }
        } else {
            let Some(auth) = &req.authorization else {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    None,
                    None,
                );
            };
            if auth.attachment_generation != self.attachment.owner_generation {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    None,
                    None,
                );
            }
            let fence_invalid = {
                let mut guard = self.state.lock().expect("controller state mutex");
                let cap_hit = guard.consumed_claims.len() >= MAX_TRACKED_HISTORY
                    || guard.consumed_deliveries.len() >= MAX_TRACKED_HISTORY;
                if cap_hit {
                    guard.latch_safety_capacity_exhausted();
                }
                !auth.durable_fence_committed
                    || auth.operation_grant != op
                    || auth.claim_id.is_empty()
                    || auth.claim_id.len() > 128
                    || auth.delivery_id.is_empty()
                    || auth.delivery_id.len() > 128
                    || !is_valid_sha256_hex(&auth.content_sha256)
                    || cap_hit
                    || guard.consumed_claims.contains(&auth.claim_id)
                    || guard.consumed_deliveries.contains(&auth.delivery_id)
            };
            if fence_invalid {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    None,
                    None,
                );
            }
            if op == ControllerOperation::RejoinOwnedAttachment {
                if req.input.is_some() || payload_text.is_some() {
                    return self.record_and_return(
                        req,
                        OutcomeStatus::NotSent,
                        false,
                        OutcomeReasonCode::DigestMismatchPreIo,
                        None,
                        None,
                    );
                }
            } else {
                let Some(inp) = &req.input else {
                    return self.record_and_return(
                        req,
                        OutcomeStatus::NotSent,
                        false,
                        OutcomeReasonCode::DigestMismatchPreIo,
                        None,
                        None,
                    );
                };
                if inp.client_correlation_id.is_empty()
                    || inp.client_correlation_id.len() > 128
                    || inp.text_bytes > MAX_NARROW_INPUT_TEXT_BYTES
                    || !is_valid_sha256_hex(&inp.content_sha256)
                    || auth.content_sha256 != inp.content_sha256
                {
                    return self.record_and_return(
                        req,
                        OutcomeStatus::NotSent,
                        false,
                        OutcomeReasonCode::DigestMismatchPreIo,
                        None,
                        None,
                    );
                }
                if op == ControllerOperation::Interrupt {
                    let valid_turn_id = inp
                        .interrupt_turn_id
                        .as_deref()
                        .is_some_and(|tid| !tid.trim().is_empty() && tid.len() <= 256);
                    if !valid_turn_id {
                        return self.record_and_return(
                            req,
                            OutcomeStatus::NotSent,
                            false,
                            OutcomeReasonCode::DigestMismatchPreIo,
                            None,
                            None,
                        );
                    }
                }
                if matches!(
                    op,
                    ControllerOperation::StartTurn | ControllerOperation::QueueTurn
                ) {
                    let Some(text) = payload_text else {
                        return self.record_and_return(
                            req,
                            OutcomeStatus::NotSent,
                            false,
                            OutcomeReasonCode::DigestMismatchPreIo,
                            None,
                            None,
                        );
                    };
                    if text.len() != inp.text_bytes
                        || sha256_hex(text.as_bytes()) != auth.content_sha256
                    {
                        return self.record_and_return(
                            req,
                            OutcomeStatus::NotSent,
                            false,
                            OutcomeReasonCode::DigestMismatchPreIo,
                            None,
                            None,
                        );
                    }
                }
            }
        }

        // 5. SEM-C10: capability support, confidence, and experimental opt-in gate
        let requires_exp = self.capability.surface_stability == SurfaceStability::Experimental
            || op_desc.surface_stability == SurfaceStability::Experimental;
        if !op_desc.supported
            || self.capability.adapter_confidence.blocks_dispatch()
            || op_desc.confidence.blocks_dispatch()
            || (requires_exp && !self.config.allow_experimental)
        {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                None,
                None,
            );
        }

        // 6. SEM-C06: no blind retry without reconciliation on non-deduplicating protocol
        let should_refuse_retry = {
            let guard = self.state.lock().expect("controller state mutex");
            let duplicate_corr = client_corr_id
                .as_ref()
                .is_some_and(|cid| guard.known_server_correlation_ids.contains(cid));
            guard.safety_capacity_exhausted || guard.unreconciled_unknown_present || duplicate_corr
        };
        if should_refuse_retry {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                None,
                None,
            );
        }

        // 7. SEM-C03: start-turn requires exclusive_writer == true and verified idle target
        if op == ControllerOperation::StartTurn {
            let local_state = self.local_target_state();
            if !self.attachment.exclusive_writer
                || !req.precondition.requires_verified_idle
                || matches!(
                    req.precondition.observed_target_state,
                    ObservedTargetState::InProgress | ObservedTargetState::NotApplicable
                )
                || local_state == ObservedTargetState::InProgress
            {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::TargetNotIdlePreIo,
                    None,
                    None,
                );
            }
            if req.precondition.observed_target_state == ObservedTargetState::Unknown
                || local_state != ObservedTargetState::Idle
            {
                return self.record_and_return(
                    req,
                    OutcomeStatus::Unknown,
                    false,
                    OutcomeReasonCode::UnreconciledInProgressState,
                    None,
                    None,
                );
            }
        }

        // 7b. Interrupt requires an in-progress turn whose ID matches `interrupt_turn_id` pre-I/O
        if op == ControllerOperation::Interrupt {
            let requested_turn_id = req
                .input
                .as_ref()
                .and_then(|i| i.interrupt_turn_id.as_deref())
                .unwrap_or("");
            let (local_state, active_turn) = {
                let guard = self.state.lock().expect("controller state mutex");
                (guard.local_target_state, guard.active_turn_id.clone())
            };
            if req.precondition.observed_target_state == ObservedTargetState::Unknown
                || local_state == ObservedTargetState::Unknown
            {
                return self.record_and_return(
                    req,
                    OutcomeStatus::Unknown,
                    false,
                    OutcomeReasonCode::UnreconciledInProgressState,
                    None,
                    None,
                );
            }
            if req.precondition.observed_target_state != ObservedTargetState::InProgress
                || local_state != ObservedTargetState::InProgress
                || active_turn.is_none()
            {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::TargetNotIdlePreIo,
                    None,
                    None,
                );
            }
            if active_turn.as_deref() != Some(requested_turn_id) {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::TargetMismatchPreIo,
                    None,
                    None,
                );
            }
        }

        // Consume single-use fence before wire I/O
        if let Some(auth) = &req.authorization {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.consumed_claims.insert(auth.claim_id.clone());
            guard.consumed_deliveries.insert(auth.delivery_id.clone());
        }

        let session_id = self.attachment.target_identity.native_target_id.clone();
        match op {
            ControllerOperation::StartTurn => {
                let text = payload_text.unwrap_or("");
                self.execute_start_turn(req, &session_id, client_corr_id, text)
            }
            ControllerOperation::Interrupt => {
                let turn_id = req
                    .input
                    .as_ref()
                    .and_then(|i| i.interrupt_turn_id.clone())
                    .expect("validated non-empty interrupt_turn_id");
                self.execute_interrupt(req, &session_id, turn_id, client_corr_id)
            }
            ControllerOperation::QueueTurn
            | ControllerOperation::ModifyInProgressTurn
            | ControllerOperation::ReconcileTargetState
            | ControllerOperation::RejoinOwnedAttachment => self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                None,
                None,
            ),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_start_turn(
        &self,
        req: &OperationRequest,
        session_id: &str,
        client_corr_id: Option<String>,
        payload_text: &str,
    ) -> OperationOutcome {
        let expected_sha256 = req.authorization.as_ref().map_or_else(
            || sha256_hex(payload_text.as_bytes()),
            |a| a.content_sha256.clone(),
        );
        let rpc_id = {
            let mut guard = self.state.lock().expect("controller state mutex");
            let id = guard.next_rpc_id;
            guard.next_rpc_id += 1;
            let s = id.to_string();
            guard.pending_rpc_ids.insert(s.clone());
            guard.active_prompt_rpc_id = Some(s.clone());
            guard
                .active_prompt_client_corr_id
                .clone_from(&client_corr_id);
            guard.active_prompt_content_sha256 = Some(expected_sha256.clone());
            guard.active_prompt_started_turn_id = None;
            guard.active_prompt_verified_turn_id = None;
            guard.active_prompt_turn_started_emitted = false;
            guard.verified_prompt_ids.clear();
            s
        };
        let msg = OutboundJsonRpc {
            jsonrpc: "2.0",
            id: &rpc_id,
            method: "session/prompt",
            params: SessionPromptParams {
                session_id,
                prompt: [PromptContentBlock {
                    content_type: "text",
                    text: payload_text,
                }],
            },
        };
        let raw = serde_json::to_string(&msg).expect("serialize session/prompt");
        if let Err(err) = self.send_raw_frame(&raw) {
            self.unregister_rpc_id(&rpc_id);
            return self.handle_post_send_io_error(
                req,
                "session/prompt",
                &rpc_id,
                session_id,
                None,
                client_corr_id,
                &err,
            );
        }

        match self.wait_for_turn_start_or_response(&rpc_id) {
            Ok(PromptStartWaitOutcome::TurnStarted(turn_id)) => {
                {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    if let Some(cid) = &client_corr_id {
                        guard.record_server_correlation(cid);
                    }
                }
                let corr = NativeCorrelation {
                    native_method: "session/prompt".to_string(),
                    native_request_id: rpc_id,
                    thread_id: session_id.to_string(),
                    turn_id: Some(turn_id),
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                };
                self.record_and_return(
                    req,
                    OutcomeStatus::Accepted,
                    true,
                    OutcomeReasonCode::None,
                    Some(corr),
                    None,
                )
            }
            Ok(PromptStartWaitOutcome::UnreconciledForeignTurn) => {
                self.unregister_rpc_id(&rpc_id);
                let corr = NativeCorrelation {
                    native_method: "session/prompt".to_string(),
                    native_request_id: rpc_id,
                    thread_id: session_id.to_string(),
                    turn_id: None,
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                };
                self.record_and_return(
                    req,
                    OutcomeStatus::Unknown,
                    true,
                    OutcomeReasonCode::LostAcknowledgement,
                    Some(corr),
                    None,
                )
            }
            Ok(PromptStartWaitOutcome::ImmediateResponse(resp)) => {
                if resp["jsonrpc"].as_str() != Some("2.0") {
                    self.latch_unknown_on_protocol_anomaly();
                    let corr = NativeCorrelation {
                        native_method: "session/prompt".to_string(),
                        native_request_id: rpc_id,
                        thread_id: session_id.to_string(),
                        turn_id: None,
                        queue_item_id: None,
                        client_correlation_id: client_corr_id,
                    };
                    return self.record_and_return(
                        req,
                        OutcomeStatus::Unknown,
                        true,
                        OutcomeReasonCode::LostAcknowledgement,
                        Some(corr),
                        None,
                    );
                }
                if resp.get("error").is_some() {
                    let corr = NativeCorrelation {
                        native_method: "session/prompt".to_string(),
                        native_request_id: rpc_id,
                        thread_id: session_id.to_string(),
                        turn_id: None,
                        queue_item_id: None,
                        client_correlation_id: client_corr_id,
                    };
                    return self.record_and_return(
                        req,
                        OutcomeStatus::NativeRejected,
                        true,
                        OutcomeReasonCode::NativeProtocolError,
                        Some(corr),
                        None,
                    );
                }
                let stop_reason = resp["result"]["stopReason"]
                    .as_str()
                    .filter(|s| !s.is_empty());
                let explicit_turn_id = resp["result"]["_meta"]["promptId"]
                    .as_str()
                    .or_else(|| resp["result"]["promptId"].as_str())
                    .or_else(|| resp["result"]["turnId"].as_str())
                    .or_else(|| resp["result"]["turn"]["id"].as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let Some(resolved_turn_id) = explicit_turn_id else {
                    self.latch_unknown_on_protocol_anomaly();
                    let corr = NativeCorrelation {
                        native_method: "session/prompt".to_string(),
                        native_request_id: rpc_id,
                        thread_id: session_id.to_string(),
                        turn_id: None,
                        queue_item_id: None,
                        client_correlation_id: client_corr_id,
                    };
                    return self.record_and_return(
                        req,
                        OutcomeStatus::Unknown,
                        true,
                        OutcomeReasonCode::LostAcknowledgement,
                        Some(corr),
                        None,
                    );
                };

                let verified = {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    if let Some(resp_text) = resp["result"]["_meta"]["promptText"]
                        .as_str()
                        .or_else(|| resp["result"]["promptText"].as_str())
                    {
                        if sha256_hex(resp_text.as_bytes()) == expected_sha256
                            && !guard.foreign_prompt_ids.contains(&resolved_turn_id)
                            && guard.verified_prompt_ids.len() < MAX_TRACKED_HISTORY
                        {
                            guard.verified_prompt_ids.insert(resolved_turn_id.clone());
                        }
                    }
                    guard.verified_prompt_ids.contains(&resolved_turn_id)
                        && !guard.foreign_prompt_ids.contains(&resolved_turn_id)
                        && !guard.unreconciled_unknown_present
                };
                if !verified {
                    self.latch_unknown_on_protocol_anomaly();
                    let corr = NativeCorrelation {
                        native_method: "session/prompt".to_string(),
                        native_request_id: rpc_id,
                        thread_id: session_id.to_string(),
                        turn_id: None,
                        queue_item_id: None,
                        client_correlation_id: client_corr_id,
                    };
                    return self.record_and_return(
                        req,
                        OutcomeStatus::Unknown,
                        true,
                        OutcomeReasonCode::LostAcknowledgement,
                        Some(corr),
                        None,
                    );
                }

                {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    if let Some(sr) = stop_reason {
                        guard.record_completed_verified_turn(&resolved_turn_id);
                        if sr == "cancelled" {
                            guard.record_cancelled_turn(&resolved_turn_id);
                        }
                        if !guard.unreconciled_unknown_present && !guard.safety_capacity_exhausted {
                            guard.local_target_state = ObservedTargetState::Idle;
                            guard.active_turn_id = None;
                        }
                    } else if !guard.unreconciled_unknown_present
                        && !guard.safety_capacity_exhausted
                    {
                        guard.local_target_state = ObservedTargetState::InProgress;
                        guard.active_turn_id = Some(resolved_turn_id.clone());
                        guard.active_prompt_verified_turn_id = Some(resolved_turn_id.clone());
                    }
                    if let Some(cid) = &client_corr_id {
                        guard.record_server_correlation(cid);
                    }
                }
                let corr = NativeCorrelation {
                    native_method: "session/prompt".to_string(),
                    native_request_id: rpc_id,
                    thread_id: session_id.to_string(),
                    turn_id: Some(resolved_turn_id),
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                };
                self.record_and_return(
                    req,
                    OutcomeStatus::Accepted,
                    true,
                    OutcomeReasonCode::None,
                    Some(corr),
                    None,
                )
            }
            Err(err) => {
                self.unregister_rpc_id(&rpc_id);
                self.handle_post_send_io_error(
                    req,
                    "session/prompt",
                    &rpc_id,
                    session_id,
                    None,
                    client_corr_id,
                    &err,
                )
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_interrupt(
        &self,
        req: &OperationRequest,
        session_id: &str,
        turn_id: String,
        client_corr_id: Option<String>,
    ) -> OperationOutcome {
        let cancel_req_id = {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.cancel_wait_turn_id = Some(turn_id.clone());
            if let Some(active_rpc) = guard.active_prompt_rpc_id.clone() {
                guard.cancel_wait_rpc_id = Some(active_rpc.clone());
                active_rpc
            } else {
                let id = guard.next_rpc_id;
                guard.next_rpc_id += 1;
                let s = format!("cancel-{id}");
                guard.cancel_wait_rpc_id = None;
                s
            }
        };

        let note = OutboundJsonRpcNotification {
            jsonrpc: "2.0",
            method: "session/cancel",
            params: SessionCancelParams { session_id },
        };
        let raw = serde_json::to_string(&note).expect("serialize session/cancel");
        if let Err(err) = self.send_raw_frame(&raw) {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.cancel_wait_rpc_id = None;
                guard.cancel_wait_turn_id = None;
            }
            return self.handle_post_send_io_error(
                req,
                "session/cancel",
                &cancel_req_id,
                session_id,
                Some(turn_id),
                client_corr_id,
                &err,
            );
        }

        match self.wait_for_cancel_confirmation(&turn_id) {
            Ok(true) => {
                {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    guard.cancel_wait_rpc_id = None;
                    guard.cancel_wait_turn_id = None;
                    guard.record_completed_verified_turn(&turn_id);
                    guard.record_cancelled_turn(&turn_id);
                    if !guard.unreconciled_unknown_present && !guard.safety_capacity_exhausted {
                        guard.local_target_state = ObservedTargetState::Idle;
                        guard.active_turn_id = None;
                        guard.active_prompt_rpc_id = None;
                        guard.active_prompt_content_sha256 = None;
                        guard.active_prompt_verified_turn_id = None;
                    }
                }
                let corr = NativeCorrelation {
                    native_method: "session/cancel".to_string(),
                    native_request_id: cancel_req_id,
                    thread_id: session_id.to_string(),
                    turn_id: Some(turn_id),
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                };
                self.record_and_return(
                    req,
                    OutcomeStatus::Accepted,
                    true,
                    OutcomeReasonCode::None,
                    Some(corr),
                    None,
                )
            }
            Ok(false) => {
                {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    guard.cancel_wait_rpc_id = None;
                    guard.cancel_wait_turn_id = None;
                }
                let corr = NativeCorrelation {
                    native_method: "session/cancel".to_string(),
                    native_request_id: cancel_req_id,
                    thread_id: session_id.to_string(),
                    turn_id: Some(turn_id),
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                };
                self.record_and_return(
                    req,
                    OutcomeStatus::NativeRejected,
                    true,
                    OutcomeReasonCode::NativeProtocolError,
                    Some(corr),
                    None,
                )
            }
            Err(err) => {
                {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    guard.cancel_wait_rpc_id = None;
                    guard.cancel_wait_turn_id = None;
                }
                self.handle_post_send_io_error(
                    req,
                    "session/cancel",
                    &cancel_req_id,
                    session_id,
                    Some(turn_id),
                    client_corr_id,
                    &err,
                )
            }
        }
    }

    fn latch_unknown_on_protocol_anomaly(&self) {
        let mut guard = self.state.lock().expect("controller state mutex");
        guard.latch_unreconciled_unknown();
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_post_send_io_error(
        &self,
        req: &OperationRequest,
        native_method: &str,
        rpc_id: &str,
        session_id: &str,
        turn_id: Option<String>,
        client_corr_id: Option<String>,
        err: &io::Error,
    ) -> OperationOutcome {
        let reason = match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                OutcomeReasonCode::TransportTimeout
            }
            io::ErrorKind::UnexpectedEof => OutcomeReasonCode::LostAcknowledgement,
            _ => OutcomeReasonCode::DisconnectAfterSend,
        };
        {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.latch_unreconciled_unknown();
        }
        let corr = NativeCorrelation {
            native_method: native_method.to_string(),
            native_request_id: rpc_id.to_string(),
            thread_id: session_id.to_string(),
            turn_id,
            queue_item_id: None,
            client_correlation_id: client_corr_id,
        };
        self.record_and_return(req, OutcomeStatus::Unknown, true, reason, Some(corr), None)
    }

    fn record_and_return(
        &self,
        req: &OperationRequest,
        outcome: OutcomeStatus,
        native_io_performed: bool,
        reason_code: OutcomeReasonCode,
        native_correlation: Option<NativeCorrelation>,
        reconciliation_snapshot: Option<crate::contract::ReconciliationSnapshot>,
    ) -> OperationOutcome {
        let client_corr_id = req.input.as_ref().map(|i| i.client_correlation_id.clone());
        let native_method = native_correlation.as_ref().map(|c| c.native_method.clone());
        {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.push_outcome(ExportedOutcomeRecord {
                request_id: req.request_id.clone(),
                operation: req.operation,
                outcome,
                native_io_performed,
                reason_code,
                native_method,
                target_id: req.target_id.clone(),
                client_correlation_id: client_corr_id,
            });
        }
        OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: req.request_id.clone(),
            attachment_id: req.attachment_id.clone(),
            attachment_generation: req.attachment_generation,
            operation: req.operation,
            outcome,
            native_io_performed,
            retry_permitted_without_reconcile: false,
            reason_code,
            native_correlation,
            reconciliation_snapshot,
        }
    }

    fn alloc_and_register_rpc_id(&self) -> String {
        let mut guard = self.state.lock().expect("controller state mutex");
        let id = guard.next_rpc_id;
        guard.next_rpc_id += 1;
        let s = id.to_string();
        guard.pending_rpc_ids.insert(s.clone());
        s
    }

    fn unregister_rpc_id(&self, rpc_id: &str) {
        let mut guard = self.state.lock().expect("controller state mutex");
        guard.pending_rpc_ids.remove(rpc_id);
        guard.rpc_responses.remove(rpc_id);
        if guard.active_prompt_rpc_id.as_deref() == Some(rpc_id) {
            guard.active_prompt_rpc_id = None;
            guard.active_prompt_client_corr_id = None;
            guard.active_prompt_content_sha256 = None;
            guard.active_prompt_started_turn_id = None;
            guard.active_prompt_verified_turn_id = None;
            guard.active_prompt_turn_started_emitted = false;
        }
    }

    fn send_raw_frame(&self, raw: &str) -> io::Result<()> {
        let mut writer = self.writer.lock().expect("controller writer mutex");
        writer.send_frame(raw)
    }

    fn send_raw_frame_tracked(&self, raw: &str) -> Result<(), (io::Error, bool)> {
        let mut writer = self.writer.lock().expect("controller writer mutex");
        writer.send_frame_tracked(raw)
    }

    fn read_next_wire_frame(&self, deadline: Instant) -> io::Result<String> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ACP wire read deadline exceeded",
                ));
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(10));
            let recv_res = {
                let rx_guard = self.reader.lock().expect("controller reader mutex");
                let Some(rx) = rx_guard.as_ref() else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ACP stdio reader closed at EOF",
                    ));
                };
                rx.recv_timeout(slice)
            };
            match recv_res {
                Ok(res) => return res,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "ACP wire read timed out waiting for peer frame",
                        ));
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ACP stdio reader closed at EOF",
                    ));
                }
            }
        }
    }

    /// Processes a single wire read outcome through the central receive demultiplexer,
    /// releasing `reader_busy` and notifying all waiting threads on `demux_cv`.
    fn finish_wire_read(
        &self,
        read_res: io::Result<String>,
        observed_at_hint: Option<&str>,
    ) -> io::Result<AcpFrameClass> {
        let frame_str = match read_res {
            Ok(s) => s,
            Err(e) => {
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.latch_unreconciled_unknown();
                guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                guard.reader_busy = false;
                self.demux_cv.notify_all();
                return Err(e);
            }
        };

        let mut frame_class = AcpFrameClass::ControlOrLifecycle;
        if let Ok(val) = serde_json::from_str::<Value>(&frame_str) {
            if val["jsonrpc"].as_str() != Some("2.0") {
                self.record_unparsed_frame_observation();
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.reader_busy = false;
                self.demux_cv.notify_all();
                return Ok(AcpFrameClass::ControlOrLifecycle);
            }

            if val.get("method").is_none() {
                let frame_id = val["id"]
                    .as_str()
                    .map(ToString::to_string)
                    .or_else(|| val["id"].as_i64().map(|n| n.to_string()))
                    .or_else(|| val["id"].as_u64().map(|n| n.to_string()));
                if let Some(fid) = frame_id {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    if guard.pending_rpc_ids.contains(&fid) {
                        if guard.active_prompt_rpc_id.as_deref() == Some(fid.as_str()) {
                            self.ingest_prompt_terminal_response_locked(&mut guard, &fid, &val);
                        }
                        guard.rpc_responses.insert(fid, val);
                    } else {
                        // Unsolicited server response (e.g. `id: "skills-reload"` observed in
                        // Grok 1.0.78 live capture): record as unattributed session-unsolicited
                        // observation without corrupting pending RPC state.
                        guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                        if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
                            guard.buffered_observations.push_back(BufferedObservation {
                                attribution: EventAttribution::SessionScopedUnattributed,
                                event_kind: ObservationEventKind::SessionUnsolicited,
                                native_method: "rpc/unsolicited-response".to_string(),
                                correlation: ObservationCorrelation {
                                    request_id: Some(fid),
                                    thread_id: None,
                                    turn_id: None,
                                    item_id: None,
                                    client_correlation_id: None,
                                },
                                turn_status: ObservedTurnStatus::NotApplicable,
                                proves_new_turn: false,
                                coverage_gaps: vec![CoverageGapReason::UnattributedNotification],
                            });
                        } else {
                            guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                        }
                    }
                    guard.reader_busy = false;
                    self.demux_cv.notify_all();
                    return Ok(AcpFrameClass::ControlOrLifecycle);
                }
                self.record_unparsed_frame_observation();
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.reader_busy = false;
                self.demux_cv.notify_all();
                return Ok(AcpFrameClass::ControlOrLifecycle);
            }
            if val["method"].as_str() == Some("session/update")
                && matches!(
                    val["params"]["update"]["sessionUpdate"].as_str(),
                    Some(
                        "agent_message_chunk"
                            | "agent_thought_chunk"
                            | "user_message_chunk"
                            | "tool_call_chunk"
                    )
                )
            {
                frame_class = AcpFrameClass::StreamingChunk;
            }
            self.ingest_non_response_frame(&val, observed_at_hint);
        } else {
            self.record_unparsed_frame_observation();
        }

        let mut guard = self.state.lock().expect("controller state mutex");
        guard.reader_busy = false;
        self.demux_cv.notify_all();
        Ok(frame_class)
    }

    #[allow(clippy::too_many_lines)]
    fn ingest_prompt_terminal_response_locked(
        &self,
        guard: &mut ClientState,
        fid: &str,
        val: &Value,
    ) {
        let session_id = self.attachment.target_identity.native_target_id.clone();
        if let Some(stop_reason) = val["result"]["stopReason"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            let explicit_turn_id = val["result"]["_meta"]["promptId"]
                .as_str()
                .or_else(|| val["result"]["promptId"].as_str())
                .or_else(|| val["result"]["turnId"].as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let expected_turn_id = guard
                .active_prompt_verified_turn_id
                .clone()
                .or_else(|| guard.active_turn_id.clone())
                .or_else(|| guard.cancel_wait_turn_id.clone());
            let resp_text_opt = val["result"]["_meta"]["promptText"]
                .as_str()
                .or_else(|| val["result"]["promptText"].as_str());
            let resp_text_conflicts = resp_text_opt.is_some_and(|rtext| {
                guard
                    .active_prompt_content_sha256
                    .as_deref()
                    .is_none_or(|exp| exp != sha256_hex(rtext.as_bytes()))
            });
            if resp_text_conflicts {
                if let Some(actual) = &explicit_turn_id {
                    guard.verified_prompt_ids.remove(actual);
                    if guard.foreign_prompt_ids.len() < MAX_TRACKED_HISTORY {
                        guard.foreign_prompt_ids.insert(actual.clone());
                    }
                }
            }
            let turn_id_matches = match (&explicit_turn_id, &expected_turn_id) {
                (Some(actual), Some(expected)) => {
                    actual == expected
                        && !resp_text_conflicts
                        && !guard.foreign_prompt_ids.contains(actual)
                }
                (Some(actual), None) => {
                    if let Some(resp_text) = resp_text_opt {
                        if guard
                            .active_prompt_content_sha256
                            .as_deref()
                            .is_some_and(|exp| exp == sha256_hex(resp_text.as_bytes()))
                            && !guard.foreign_prompt_ids.contains(actual)
                            && !guard.completed_turns.contains(actual)
                            && guard.verified_prompt_ids.len() < MAX_TRACKED_HISTORY
                        {
                            guard.verified_prompt_ids.insert(actual.clone());
                        }
                    }
                    guard.verified_prompt_ids.contains(actual)
                        && !guard.foreign_prompt_ids.contains(actual)
                        && !guard.completed_turns.contains(actual)
                        && !resp_text_conflicts
                }
                (None, _) => false,
            };
            if !turn_id_matches {
                guard.latch_unreconciled_unknown();
                guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
                    guard.buffered_observations.push_back(BufferedObservation {
                        attribution: EventAttribution::Attributed,
                        event_kind: ObservationEventKind::CoverageGap,
                        native_method: "session/prompt".to_string(),
                        correlation: ObservationCorrelation {
                            request_id: Some(fid.to_string()),
                            thread_id: Some(session_id),
                            turn_id: explicit_turn_id,
                            item_id: None,
                            client_correlation_id: None,
                        },
                        turn_status: ObservedTurnStatus::NotApplicable,
                        proves_new_turn: false,
                        coverage_gaps: vec![CoverageGapReason::UnattributedNotification],
                    });
                } else {
                    guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                }
                return;
            }
            let turn_id = explicit_turn_id.expect("verified non-empty turn_id");

            guard.record_completed_verified_turn(&turn_id);
            if stop_reason == "cancelled" {
                guard.record_cancelled_turn(&turn_id);
            }
            if val["result"]["_meta"]["cancellationCategory"].as_str() == Some("PermissionRejected")
                && guard.permission_rejected_turns.len() < MAX_TRACKED_HISTORY
            {
                guard.permission_rejected_turns.insert(turn_id.clone());
            }

            if !guard.emitted_terminal_turns.contains(&turn_id) {
                if guard.emitted_terminal_turns.len() < MAX_TRACKED_HISTORY {
                    guard.emitted_terminal_turns.insert(turn_id.clone());
                }
                let (event_kind, turn_status) = if stop_reason == "cancelled" {
                    (
                        ObservationEventKind::TurnInterrupted,
                        ObservedTurnStatus::Interrupted,
                    )
                } else {
                    (
                        ObservationEventKind::TurnCompleted,
                        ObservedTurnStatus::Completed,
                    )
                };
                if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
                    guard.buffered_observations.push_back(BufferedObservation {
                        attribution: EventAttribution::Attributed,
                        event_kind,
                        native_method: "session/prompt".to_string(),
                        correlation: ObservationCorrelation {
                            request_id: Some(fid.to_string()),
                            thread_id: Some(session_id),
                            turn_id: Some(turn_id),
                            item_id: None,
                            client_correlation_id: guard.active_prompt_client_corr_id.clone(),
                        },
                        turn_status,
                        proves_new_turn: false,
                        coverage_gaps: Vec::new(),
                    });
                } else {
                    guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                }
            }

            if !guard.unreconciled_unknown_present && !guard.safety_capacity_exhausted {
                guard.local_target_state = ObservedTargetState::Idle;
                guard.active_turn_id = None;
            }
            guard.active_prompt_rpc_id = None;
            guard.active_prompt_client_corr_id = None;
            guard.active_prompt_content_sha256 = None;
            guard.active_prompt_started_turn_id = None;
            guard.active_prompt_verified_turn_id = None;
            guard.active_prompt_turn_started_emitted = false;
        } else if guard.active_prompt_verified_turn_id.is_some() || guard.active_turn_id.is_some() {
            guard.latch_unreconciled_unknown();
            guard.push_coverage_gap(CoverageGapReason::UnparsedFrame);
        }
    }

    fn wait_for_turn_start_or_response(
        &self,
        expected_id: &str,
    ) -> io::Result<PromptStartWaitOutcome> {
        let deadline = Instant::now() + self.config.rpc_timeout;
        let mut control_frames_pumped = 0usize;
        let mut streaming_frames_pumped = 0usize;
        loop {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                let now = Instant::now();
                if now >= deadline {
                    guard.pending_rpc_ids.remove(expected_id);
                    guard.rpc_responses.remove(expected_id);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "session/prompt turn-start wait deadline exceeded",
                    ));
                }
                if guard.unreconciled_unknown_present {
                    guard.pending_rpc_ids.remove(expected_id);
                    guard.rpc_responses.remove(expected_id);
                    return Ok(PromptStartWaitOutcome::UnreconciledForeignTurn);
                }
                if let Some(resp) = guard.rpc_responses.remove(expected_id) {
                    guard.pending_rpc_ids.remove(expected_id);
                    guard.active_prompt_rpc_id = None;
                    return Ok(PromptStartWaitOutcome::ImmediateResponse(resp));
                }
                if let Some(started_tid) = guard.active_prompt_started_turn_id.take() {
                    return Ok(PromptStartWaitOutcome::TurnStarted(started_tid));
                }
                if control_frames_pumped >= MAX_RPC_WAIT_FRAMES
                    || streaming_frames_pumped >= MAX_STREAMING_WAIT_FRAMES
                {
                    guard.pending_rpc_ids.remove(expected_id);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "session/prompt turn-start frame budget exceeded",
                    ));
                }
                if guard.reader_busy {
                    let wait_dur = deadline.saturating_duration_since(now);
                    let (mut guard_after, timeout_res) = self
                        .demux_cv
                        .wait_timeout(guard, wait_dur)
                        .expect("controller state mutex");
                    if timeout_res.timed_out() || Instant::now() >= deadline {
                        guard_after.pending_rpc_ids.remove(expected_id);
                        guard_after.rpc_responses.remove(expected_id);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "session/prompt timed out while waiting on active reader",
                        ));
                    }
                    if guard_after.unreconciled_unknown_present {
                        guard_after.pending_rpc_ids.remove(expected_id);
                        guard_after.rpc_responses.remove(expected_id);
                        return Ok(PromptStartWaitOutcome::UnreconciledForeignTurn);
                    }
                    if let Some(resp) = guard_after.rpc_responses.remove(expected_id) {
                        guard_after.pending_rpc_ids.remove(expected_id);
                        guard_after.active_prompt_rpc_id = None;
                        return Ok(PromptStartWaitOutcome::ImmediateResponse(resp));
                    }
                    if let Some(started_tid) = guard_after.active_prompt_started_turn_id.take() {
                        return Ok(PromptStartWaitOutcome::TurnStarted(started_tid));
                    }
                    continue;
                }
                guard.reader_busy = true;
            }

            let read_res = self.read_next_wire_frame(deadline);
            match self.finish_wire_read(read_res, None) {
                Ok(AcpFrameClass::StreamingChunk) => streaming_frames_pumped += 1,
                Ok(AcpFrameClass::ControlOrLifecycle) => control_frames_pumped += 1,
                Err(err) => {
                    self.unregister_rpc_id(expected_id);
                    return Err(err);
                }
            }
        }
    }

    fn wait_for_cancel_confirmation(&self, turn_id: &str) -> io::Result<bool> {
        let deadline = Instant::now() + self.config.rpc_timeout;
        let mut control_frames_pumped = 0usize;
        let mut streaming_frames_pumped = 0usize;
        loop {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "session/cancel confirmation deadline exceeded",
                    ));
                }
                if guard.unreconciled_unknown_present {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "session/cancel encountered unreconciled turn state",
                    ));
                }
                if let Some(wait_rpc) = guard.cancel_wait_rpc_id.clone() {
                    if let Some(resp) = guard.rpc_responses.remove(&wait_rpc) {
                        guard.pending_rpc_ids.remove(&wait_rpc);
                        guard.cancel_wait_rpc_id = None;
                        if resp.get("error").is_some() {
                            return Ok(false);
                        }
                        let resp_turn_id = resp["result"]["_meta"]["promptId"]
                            .as_str()
                            .or_else(|| resp["result"]["promptId"].as_str())
                            .or_else(|| resp["result"]["turnId"].as_str());
                        if resp["result"]["stopReason"].as_str() == Some("cancelled")
                            && resp_turn_id == Some(turn_id)
                        {
                            return Ok(true);
                        }
                        guard.latch_unreconciled_unknown();
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "session/prompt completed without matching cancelled promptId",
                        ));
                    }
                } else if guard.cancelled_turns.contains(turn_id) {
                    return Ok(true);
                }

                if control_frames_pumped >= MAX_RPC_WAIT_FRAMES
                    || streaming_frames_pumped >= MAX_STREAMING_WAIT_FRAMES
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "session/cancel confirmation frame budget exceeded",
                    ));
                }
                if guard.reader_busy {
                    let wait_dur = deadline.saturating_duration_since(now);
                    let (guard_after, timeout_res) = self
                        .demux_cv
                        .wait_timeout(guard, wait_dur)
                        .expect("controller state mutex");
                    if timeout_res.timed_out() || Instant::now() >= deadline {
                        drop(guard_after);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "session/cancel timed out while waiting on active reader",
                        ));
                    }
                    continue;
                }
                guard.reader_busy = true;
            }

            let read_res = self.read_next_wire_frame(deadline);
            match self.finish_wire_read(read_res, None)? {
                AcpFrameClass::StreamingChunk => streaming_frames_pumped += 1,
                AcpFrameClass::ControlOrLifecycle => control_frames_pumped += 1,
            }
        }
    }

    fn wait_for_rpc_response(&self, expected_id: &str) -> io::Result<Value> {
        let deadline = Instant::now() + self.config.rpc_timeout;
        let mut control_frames_pumped = 0usize;
        let mut streaming_frames_pumped = 0usize;
        loop {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                let now = Instant::now();
                if now >= deadline {
                    guard.pending_rpc_ids.remove(expected_id);
                    guard.rpc_responses.remove(expected_id);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "RPC response deadline exceeded",
                    ));
                }
                if let Some(resp) = guard.rpc_responses.remove(expected_id) {
                    guard.pending_rpc_ids.remove(expected_id);
                    return Ok(resp);
                }
                if control_frames_pumped >= MAX_RPC_WAIT_FRAMES
                    || streaming_frames_pumped >= MAX_STREAMING_WAIT_FRAMES
                {
                    guard.pending_rpc_ids.remove(expected_id);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "RPC response frame budget exceeded",
                    ));
                }
                if guard.reader_busy {
                    let wait_dur = deadline.saturating_duration_since(now);
                    let (mut guard_after, timeout_res) = self
                        .demux_cv
                        .wait_timeout(guard, wait_dur)
                        .expect("controller state mutex");
                    if timeout_res.timed_out() || Instant::now() >= deadline {
                        guard_after.pending_rpc_ids.remove(expected_id);
                        guard_after.rpc_responses.remove(expected_id);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "RPC response timed out while waiting on active reader",
                        ));
                    }
                    if let Some(resp) = guard_after.rpc_responses.remove(expected_id) {
                        guard_after.pending_rpc_ids.remove(expected_id);
                        return Ok(resp);
                    }
                    continue;
                }
                guard.reader_busy = true;
            }

            let read_res = self.read_next_wire_frame(deadline);
            match self.finish_wire_read(read_res, None) {
                Ok(AcpFrameClass::StreamingChunk) => streaming_frames_pumped += 1,
                Ok(AcpFrameClass::ControlOrLifecycle) => control_frames_pumped += 1,
                Err(err) => {
                    self.unregister_rpc_id(expected_id);
                    return Err(err);
                }
            }
        }
    }

    fn record_unparsed_frame_observation(&self) {
        let mut guard = self.state.lock().expect("controller state mutex");
        guard.push_coverage_gap(CoverageGapReason::UnparsedFrame);
        if guard.buffered_observations.len() >= MAX_BUFFERED_OBSERVATIONS {
            guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
            return;
        }
        guard.buffered_observations.push_back(BufferedObservation {
            attribution: EventAttribution::SessionScopedUnattributed,
            event_kind: ObservationEventKind::CoverageGap,
            native_method: "coverage/unparsed-frame".to_string(),
            correlation: ObservationCorrelation {
                request_id: None,
                thread_id: None,
                turn_id: None,
                item_id: None,
                client_correlation_id: None,
            },
            turn_status: ObservedTurnStatus::NotApplicable,
            proves_new_turn: false,
            coverage_gaps: vec![CoverageGapReason::UnparsedFrame],
        });
    }

    fn resolve_current_timestamps(&self, observed_at_hint: Option<&str>) -> (String, String) {
        let base_dt = observed_at_hint
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
            .unwrap_or_else(|| (self.clock)());
        let ttl = time::Duration::try_from(self.config.callback_ttl)
            .unwrap_or(time::Duration::seconds(30));
        let deadline_dt = base_dt.saturating_add(ttl);
        (format_rfc3339(base_dt), format_rfc3339(deadline_dt))
    }

    /// Demultiplexes a non-response ACP v1 frame (`method` present) immediately upon receipt,
    /// routing `session/request_permission` through the callback seam and stripping all
    /// prompt, thought, message, and tool-argument content before buffering.
    #[allow(clippy::too_many_lines)]
    fn ingest_non_response_frame(&self, raw_val: &Value, observed_at_hint: Option<&str>) {
        let method = raw_val["method"]
            .as_str()
            .unwrap_or("session/unknown")
            .to_string();
        let params = &raw_val["params"];
        let session_id = params["sessionId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let attributed = session_id
            .as_deref()
            .is_some_and(|sid| sid == self.attachment.target_identity.native_target_id);

        let explicit_turn_id = params["turnId"]
            .as_str()
            .or_else(|| params["promptId"].as_str())
            .or_else(|| params["runningPromptId"].as_str())
            .or_else(|| params["_meta"]["promptId"].as_str())
            .or_else(|| params["update"]["prompt_id"].as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let item_id = params["toolCall"]["toolCallId"]
            .as_str()
            .or_else(|| params["update"]["toolCallId"].as_str())
            .or_else(|| params["update"]["tool_call_id"].as_str())
            .or_else(|| params["itemId"].as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        // Server-originated callback request (`id` and `method` both present).
        if let Some(id_val) = raw_val
            .get("id")
            .filter(|v| v.is_string() || v.is_i64() || v.is_u64())
        {
            let native_req_id = id_val
                .as_str()
                .map(ToString::to_string)
                .or_else(|| id_val.as_i64().map(|n| n.to_string()))
                .or_else(|| id_val.as_u64().map(|n| n.to_string()))
                .unwrap_or_default();

            if attributed {
                let (resolved_turn_id, turn_verified) = {
                    let guard = self.state.lock().expect("controller state mutex");
                    let tid = explicit_turn_id
                        .clone()
                        .or_else(|| {
                            item_id
                                .as_ref()
                                .and_then(|tc_id| guard.tool_call_turn_ids.get(tc_id).cloned())
                        })
                        .or_else(|| guard.active_turn_id.clone());
                    let verified = tid.as_ref().is_some_and(|t| {
                        guard.verified_prompt_ids.contains(t)
                            && !guard.foreign_prompt_ids.contains(t)
                    });
                    (tid, verified)
                };

                let mut obs_gaps = Vec::new();
                let (cb_id, cancel_token, turn_done) = {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    let seq = guard.next_callback_seq;
                    guard.next_callback_seq += 1;
                    let gen = self.attachment.owner_generation;
                    let done = resolved_turn_id
                        .as_ref()
                        .is_some_and(|tid| guard.completed_turns.contains(tid));
                    (
                        format!("cb-wire-{seq:04}"),
                        format!("cancel-cb-{gen}-{seq:04}"),
                        done,
                    )
                };
                let (received_at, deadline_at) = self.resolve_current_timestamps(observed_at_hint);

                if !turn_verified {
                    {
                        let mut guard = self.state.lock().expect("controller state mutex");
                        guard.latch_unreconciled_unknown();
                        guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                    }
                    obs_gaps.push(CoverageGapReason::UnattributedNotification);
                    if !turn_done
                        && self.config.current_attachment_generation
                            == self.attachment.owner_generation
                    {
                        self.emit_fail_closed_server_request_rejection(id_val, &method, params);
                    }
                } else if let Ok(cb_req) = self.parse_callback_request(
                    raw_val,
                    &cb_id,
                    &received_at,
                    &deadline_at,
                    &cancel_token,
                    self.config.callback_handler_registered,
                ) {
                    if self.config.callback_handler_registered {
                        let overflowed = {
                            let mut guard = self.state.lock().expect("controller state mutex");
                            if guard.pending_callbacks.len() < MAX_PENDING_CALLBACKS {
                                guard.pending_callbacks.push_back(cb_req.clone());
                                false
                            } else {
                                guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                                true
                            }
                        };
                        if overflowed {
                            let mut decline_req = cb_req;
                            decline_req.handler_registered = false;
                            let _ = self.resolve_callback(
                                &decline_req,
                                &CallbackEvalContext {
                                    presented_at: received_at,
                                    request_cancelled: false,
                                    request_completed: turn_done,
                                    current_attachment_generation: self
                                        .config
                                        .current_attachment_generation,
                                    grant: None,
                                    await_peer_confirmation: false,
                                },
                            );
                        }
                    } else {
                        let _ = self.resolve_callback(
                            &cb_req,
                            &CallbackEvalContext {
                                presented_at: received_at,
                                request_cancelled: false,
                                request_completed: turn_done,
                                current_attachment_generation: self
                                    .config
                                    .current_attachment_generation,
                                grant: None,
                                await_peer_confirmation: false,
                            },
                        );
                    }
                } else {
                    {
                        let mut guard = self.state.lock().expect("controller state mutex");
                        guard.push_coverage_gap(CoverageGapReason::UnparsedFrame);
                    }
                    obs_gaps.push(CoverageGapReason::UnparsedFrame);
                    if !turn_done
                        && self.config.current_attachment_generation
                            == self.attachment.owner_generation
                    {
                        self.emit_fail_closed_server_request_rejection(id_val, &method, params);
                    }
                }

                let mut guard = self.state.lock().expect("controller state mutex");
                if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
                    let has_gap = !obs_gaps.is_empty() || resolved_turn_id.is_none();
                    guard.buffered_observations.push_back(BufferedObservation {
                        attribution: EventAttribution::Attributed,
                        event_kind: if has_gap {
                            ObservationEventKind::CoverageGap
                        } else {
                            ObservationEventKind::ItemLifecycle
                        },
                        native_method: method,
                        correlation: ObservationCorrelation {
                            request_id: Some(native_req_id),
                            thread_id: session_id,
                            turn_id: resolved_turn_id,
                            item_id,
                            client_correlation_id: None,
                        },
                        turn_status: if has_gap {
                            ObservedTurnStatus::NotApplicable
                        } else {
                            ObservedTurnStatus::InProgress
                        },
                        proves_new_turn: false,
                        coverage_gaps: obs_gaps,
                    });
                } else {
                    guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                }
                return;
            }

            // Foreign-session or unattributed server request on owned stdio child:
            // latch Unknown, reject explicitly on wire so the child neither executes nor blocks,
            // and record SessionScopedUnattributed + UnattributedNotification.
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.latch_unreconciled_unknown();
                guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
                    guard.buffered_observations.push_back(BufferedObservation {
                        attribution: EventAttribution::SessionScopedUnattributed,
                        event_kind: ObservationEventKind::SessionUnsolicited,
                        native_method: method.clone(),
                        correlation: ObservationCorrelation {
                            request_id: Some(native_req_id),
                            thread_id: None,
                            turn_id: None,
                            item_id: None,
                            client_correlation_id: None,
                        },
                        turn_status: ObservedTurnStatus::NotApplicable,
                        proves_new_turn: false,
                        coverage_gaps: vec![CoverageGapReason::UnattributedNotification],
                    });
                } else {
                    guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                }
            }
            if self.config.current_attachment_generation == self.attachment.owner_generation {
                self.emit_fail_closed_server_request_rejection(id_val, &method, params);
            }
            return;
        }

        let mut guard = self.state.lock().expect("controller state mutex");

        if !attributed {
            guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
            if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
                guard.buffered_observations.push_back(BufferedObservation {
                    attribution: EventAttribution::SessionScopedUnattributed,
                    event_kind: ObservationEventKind::SessionUnsolicited,
                    native_method: method,
                    correlation: ObservationCorrelation {
                        request_id: None,
                        thread_id: None,
                        turn_id: None,
                        item_id: None,
                        client_correlation_id: None,
                    },
                    turn_status: ObservedTurnStatus::NotApplicable,
                    proves_new_turn: false,
                    coverage_gaps: vec![CoverageGapReason::UnattributedNotification],
                });
            } else {
                guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
            }
            return;
        }

        let session_update_kind = params["update"]["sessionUpdate"].as_str().unwrap_or("");

        if method == "session/update"
            && matches!(session_update_kind, "tool_call" | "tool_call_update")
        {
            if let (Some(tc_id), Some(tid)) = (&item_id, &explicit_turn_id) {
                if guard.tool_call_turn_ids.len() < MAX_TRACKED_HISTORY {
                    guard.tool_call_turn_ids.insert(tc_id.clone(), tid.clone());
                }
            }
        }

        // Track peer denial confirmation on `session/update` (`tool_call_update` with
        // `_meta.toolNotRun == "rejected"`). Plain `status == "failed"` without
        // `toolNotRun == "rejected"` can be an ordinary execution failure after approval
        // and must not be treated as a confirmed permission denial (`SEM-C09`).
        if method == "session/update" && session_update_kind == "tool_call_update" {
            let not_run = params["update"]["_meta"]["toolNotRun"]
                .as_str()
                .unwrap_or("");
            if not_run == "rejected" && guard.declined_tool_calls.len() < MAX_TRACKED_HISTORY {
                if let (Some(sid), Some(tc_id)) = (&session_id, &item_id) {
                    guard.declined_tool_calls.insert(DeclinedToolCallKey {
                        session_id: sid.clone(),
                        tool_call_id: tc_id.clone(),
                    });
                }
            }
        }

        let (event_kind, turn_status, proves_new_turn, obs_turn_id, obs_gaps) = match method
            .as_str()
        {
            "_x.ai/queue/changed" => {
                let mut entry_conflict_tid: Option<String> = None;
                if let Some(entries) = params["entries"].as_array() {
                    for entry in entries {
                        if let (Some(eid), Some(etext)) = (
                            entry["id"].as_str().filter(|s| !s.is_empty()),
                            entry["text"].as_str(),
                        ) {
                            let digest_matches = guard
                                .active_prompt_content_sha256
                                .as_deref()
                                .is_some_and(|exp| exp == sha256_hex(etext.as_bytes()));
                            if digest_matches
                                && !guard.foreign_prompt_ids.contains(eid)
                                && !guard.completed_turns.contains(eid)
                            {
                                if guard.verified_prompt_ids.len() < MAX_TRACKED_HISTORY {
                                    guard.verified_prompt_ids.insert(eid.to_string());
                                }
                            } else {
                                let was_verified_or_active = guard.verified_prompt_ids.remove(eid)
                                    || guard.active_turn_id.as_deref() == Some(eid)
                                    || guard.active_prompt_verified_turn_id.as_deref() == Some(eid);
                                if (was_verified_or_active
                                    || guard.active_prompt_content_sha256.is_some())
                                    && guard.foreign_prompt_ids.len() < MAX_TRACKED_HISTORY
                                {
                                    guard.foreign_prompt_ids.insert(eid.to_string());
                                }
                                if was_verified_or_active
                                    || guard.active_prompt_content_sha256.is_some()
                                {
                                    entry_conflict_tid = Some(eid.to_string());
                                }
                            }
                        }
                    }
                }

                if let Some(running_pid) = params["runningPromptId"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                {
                    let running_text_opt = params["runningText"].as_str();
                    let running_digest_matches = running_text_opt.is_some_and(|rtext| {
                        guard
                            .active_prompt_content_sha256
                            .as_deref()
                            .is_some_and(|exp| exp == sha256_hex(rtext.as_bytes()))
                    });
                    if running_digest_matches
                        && !guard.foreign_prompt_ids.contains(&running_pid)
                        && !guard.completed_turns.contains(&running_pid)
                        && guard.verified_prompt_ids.len() < MAX_TRACKED_HISTORY
                    {
                        guard.verified_prompt_ids.insert(running_pid.clone());
                    }
                    let running_text_conflicts =
                        running_text_opt.is_some() && !running_digest_matches;
                    if running_text_conflicts {
                        guard.verified_prompt_ids.remove(&running_pid);
                    }
                    let active_conflict = guard
                        .active_turn_id
                        .as_ref()
                        .is_some_and(|active| active != &running_pid);
                    let is_verified = guard.verified_prompt_ids.contains(&running_pid)
                        && !guard.foreign_prompt_ids.contains(&running_pid)
                        && !running_text_conflicts
                        && !active_conflict
                        && !guard.completed_turns.contains(&running_pid);

                    if !is_verified
                        || entry_conflict_tid.is_some()
                        || guard.unreconciled_unknown_present
                        || guard.safety_capacity_exhausted
                    {
                        if guard.foreign_prompt_ids.len() < MAX_TRACKED_HISTORY {
                            guard.foreign_prompt_ids.insert(running_pid.clone());
                        }
                        guard.latch_unreconciled_unknown();
                        guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                        (
                            ObservationEventKind::CoverageGap,
                            ObservedTurnStatus::NotApplicable,
                            false,
                            Some(running_pid),
                            vec![CoverageGapReason::UnattributedNotification],
                        )
                    } else {
                        guard.local_target_state = ObservedTargetState::InProgress;
                        guard.active_turn_id = Some(running_pid.clone());
                        if guard.active_prompt_started_turn_id.is_none() {
                            guard.active_prompt_started_turn_id = Some(running_pid.clone());
                        }
                        if guard.active_prompt_verified_turn_id.is_none() {
                            guard.active_prompt_verified_turn_id = Some(running_pid.clone());
                        }
                        let first_start = !guard.active_prompt_turn_started_emitted;
                        if first_start {
                            guard.active_prompt_turn_started_emitted = true;
                            (
                                ObservationEventKind::TurnStarted,
                                ObservedTurnStatus::InProgress,
                                true,
                                Some(running_pid),
                                Vec::new(),
                            )
                        } else {
                            (
                                ObservationEventKind::QueueItemDrained,
                                ObservedTurnStatus::InProgress,
                                false,
                                Some(running_pid),
                                Vec::new(),
                            )
                        }
                    }
                } else if let Some(conflict_tid) = entry_conflict_tid {
                    guard.latch_unreconciled_unknown();
                    guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                    (
                        ObservationEventKind::CoverageGap,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        Some(conflict_tid),
                        vec![CoverageGapReason::UnattributedNotification],
                    )
                } else if params["entries"].as_array().is_some_and(|a| !a.is_empty()) {
                    (
                        ObservationEventKind::QueueItemAdded,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        explicit_turn_id,
                        Vec::new(),
                    )
                } else {
                    (
                        ObservationEventKind::ThreadStatusChanged,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        None,
                        Vec::new(),
                    )
                }
            }
            "session/update" => {
                let is_session_meta_kind = matches!(
                    session_update_kind,
                    "available_commands_update"
                        | "session_info_update"
                        | "current_mode_update"
                        | "config_option_update"
                );
                let Some(tid) = explicit_turn_id else {
                    if is_session_meta_kind {
                        return Self::push_attributed_observation_locked(
                            &mut guard,
                            ObservationEventKind::ThreadStatusChanged,
                            method,
                            session_id,
                            None,
                            item_id,
                            ObservedTurnStatus::NotApplicable,
                            false,
                            Vec::new(),
                        );
                    }
                    return Self::push_attributed_observation_locked(
                        &mut guard,
                        ObservationEventKind::ItemLifecycle,
                        method,
                        session_id,
                        None,
                        item_id,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        Vec::new(),
                    );
                };

                if let Some(meta_text) = params["_meta"]["promptText"]
                    .as_str()
                    .or_else(|| params["promptText"].as_str())
                {
                    let digest_matches = guard
                        .active_prompt_content_sha256
                        .as_deref()
                        .is_some_and(|exp| exp == sha256_hex(meta_text.as_bytes()));
                    if digest_matches
                        && !guard.foreign_prompt_ids.contains(&tid)
                        && !guard.completed_turns.contains(&tid)
                    {
                        if guard.verified_prompt_ids.len() < MAX_TRACKED_HISTORY {
                            guard.verified_prompt_ids.insert(tid.clone());
                        }
                    } else {
                        guard.verified_prompt_ids.remove(&tid);
                        if guard.foreign_prompt_ids.len() < MAX_TRACKED_HISTORY {
                            guard.foreign_prompt_ids.insert(tid.clone());
                        }
                    }
                }

                let active_conflict = guard
                    .active_turn_id
                    .as_ref()
                    .is_some_and(|active| active != &tid);
                let is_verified = guard.verified_prompt_ids.contains(&tid)
                    && !guard.foreign_prompt_ids.contains(&tid)
                    && !active_conflict
                    && !guard.completed_turns.contains(&tid);

                if !is_verified
                    || guard.unreconciled_unknown_present
                    || guard.safety_capacity_exhausted
                {
                    if guard.foreign_prompt_ids.len() < MAX_TRACKED_HISTORY {
                        guard.foreign_prompt_ids.insert(tid.clone());
                    }
                    guard.latch_unreconciled_unknown();
                    guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                    (
                        ObservationEventKind::CoverageGap,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        Some(tid),
                        vec![CoverageGapReason::UnattributedNotification],
                    )
                } else {
                    guard.local_target_state = ObservedTargetState::InProgress;
                    if guard.active_turn_id.is_none() {
                        guard.active_turn_id = Some(tid.clone());
                    }
                    if guard.active_prompt_started_turn_id.is_none() {
                        guard.active_prompt_started_turn_id = Some(tid.clone());
                    }
                    if guard.active_prompt_verified_turn_id.is_none() {
                        guard.active_prompt_verified_turn_id = Some(tid.clone());
                    }
                    let first_start = !guard.active_prompt_turn_started_emitted;
                    if first_start {
                        guard.active_prompt_turn_started_emitted = true;
                        (
                            ObservationEventKind::TurnStarted,
                            ObservedTurnStatus::InProgress,
                            true,
                            Some(tid),
                            Vec::new(),
                        )
                    } else {
                        (
                            ObservationEventKind::ItemLifecycle,
                            ObservedTurnStatus::InProgress,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    }
                }
            }
            "_x.ai/session_notification" if session_update_kind == "turn_completed" => {
                let stop_reason = params["update"]["stop_reason"]
                    .as_str()
                    .unwrap_or("end_turn");
                let cancel_cat = params["_meta"]["cancellationCategory"]
                    .as_str()
                    .unwrap_or("");
                let expected_turn_id = guard
                    .active_turn_id
                    .clone()
                    .or_else(|| guard.active_prompt_verified_turn_id.clone())
                    .or_else(|| guard.cancel_wait_turn_id.clone());
                let is_trailing_completed_verified =
                    explicit_turn_id.as_ref().is_some_and(|actual| {
                        expected_turn_id.as_ref() != Some(actual)
                            && guard.completed_verified_turns.contains(actual)
                            && !guard.foreign_prompt_ids.contains(actual)
                    });
                let turn_id_matches = match (&explicit_turn_id, &expected_turn_id) {
                    (Some(actual), Some(expected)) => {
                        actual == expected && !guard.foreign_prompt_ids.contains(actual)
                    }
                    (Some(actual), None) => {
                        guard.active_prompt_rpc_id.is_none()
                            && guard.completed_verified_turns.contains(actual)
                            && !guard.foreign_prompt_ids.contains(actual)
                    }
                    (None, _) => false,
                };
                if turn_id_matches {
                    let tid = explicit_turn_id.expect("verified non-empty turn_id");
                    guard.record_completed_verified_turn(&tid);
                    if stop_reason == "cancelled" {
                        guard.record_cancelled_turn(&tid);
                    }
                    if cancel_cat == "PermissionRejected"
                        && guard.permission_rejected_turns.len() < MAX_TRACKED_HISTORY
                    {
                        guard.permission_rejected_turns.insert(tid.clone());
                    }
                    if guard.emitted_terminal_turns.len() < MAX_TRACKED_HISTORY {
                        guard.emitted_terminal_turns.insert(tid.clone());
                    }
                    if !guard.unreconciled_unknown_present
                        && !guard.safety_capacity_exhausted
                        && guard.cancel_wait_rpc_id.is_none()
                    {
                        guard.local_target_state = ObservedTargetState::Idle;
                        guard.active_turn_id = None;
                    }
                    if stop_reason == "cancelled" {
                        (
                            ObservationEventKind::TurnInterrupted,
                            ObservedTurnStatus::Interrupted,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    } else {
                        (
                            ObservationEventKind::TurnCompleted,
                            ObservedTurnStatus::Completed,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    }
                } else if is_trailing_completed_verified {
                    // Trailing completion notification for an already-completed verified
                    // prior turn arriving after the next turn was dispatched — record cleanly
                    // without disturbing the active turn or latching `Unknown`.
                    let tid = explicit_turn_id.expect("verified non-empty turn_id");
                    if stop_reason == "cancelled" {
                        guard.record_cancelled_turn(&tid);
                    }
                    if cancel_cat == "PermissionRejected"
                        && guard.permission_rejected_turns.len() < MAX_TRACKED_HISTORY
                    {
                        guard.permission_rejected_turns.insert(tid.clone());
                    }
                    let already_emitted = guard.emitted_terminal_turns.contains(&tid);
                    if !already_emitted && guard.emitted_terminal_turns.len() < MAX_TRACKED_HISTORY
                    {
                        guard.emitted_terminal_turns.insert(tid.clone());
                    }
                    if already_emitted {
                        (
                            ObservationEventKind::ThreadStatusChanged,
                            ObservedTurnStatus::NotApplicable,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    } else if stop_reason == "cancelled" {
                        (
                            ObservationEventKind::TurnInterrupted,
                            ObservedTurnStatus::Interrupted,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    } else {
                        (
                            ObservationEventKind::TurnCompleted,
                            ObservedTurnStatus::Completed,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    }
                } else {
                    guard.latch_unreconciled_unknown();
                    guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                    (
                        ObservationEventKind::CoverageGap,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        explicit_turn_id,
                        vec![CoverageGapReason::UnattributedNotification],
                    )
                }
            }
            "_x.ai/session/prompt_complete" => {
                let stop_reason = params["stopReason"].as_str().unwrap_or("end_turn");
                let cancel_cat = params["cancellationCategory"].as_str().unwrap_or("");
                let expected_turn_id = guard
                    .active_turn_id
                    .clone()
                    .or_else(|| guard.active_prompt_verified_turn_id.clone())
                    .or_else(|| guard.cancel_wait_turn_id.clone());
                let is_trailing_completed_verified =
                    explicit_turn_id.as_ref().is_some_and(|actual| {
                        expected_turn_id.as_ref() != Some(actual)
                            && guard.completed_verified_turns.contains(actual)
                            && !guard.foreign_prompt_ids.contains(actual)
                    });
                let turn_id_matches = match (&explicit_turn_id, &expected_turn_id) {
                    (Some(actual), Some(expected)) => {
                        actual == expected && !guard.foreign_prompt_ids.contains(actual)
                    }
                    (Some(actual), None) => {
                        guard.active_prompt_rpc_id.is_none()
                            && guard.completed_verified_turns.contains(actual)
                            && !guard.foreign_prompt_ids.contains(actual)
                    }
                    (None, _) => false,
                };
                if turn_id_matches {
                    let tid = explicit_turn_id.expect("verified non-empty turn_id");
                    guard.record_completed_verified_turn(&tid);
                    if stop_reason == "cancelled" {
                        guard.record_cancelled_turn(&tid);
                    }
                    if cancel_cat == "PermissionRejected"
                        && guard.permission_rejected_turns.len() < MAX_TRACKED_HISTORY
                    {
                        guard.permission_rejected_turns.insert(tid.clone());
                    }
                    if !guard.unreconciled_unknown_present
                        && !guard.safety_capacity_exhausted
                        && guard.cancel_wait_rpc_id.is_none()
                    {
                        guard.local_target_state = ObservedTargetState::Idle;
                        guard.active_turn_id = None;
                    }
                    let already_emitted = guard.emitted_terminal_turns.contains(&tid);
                    if already_emitted {
                        (
                            ObservationEventKind::ThreadStatusChanged,
                            ObservedTurnStatus::NotApplicable,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    } else {
                        if guard.emitted_terminal_turns.len() < MAX_TRACKED_HISTORY {
                            guard.emitted_terminal_turns.insert(tid.clone());
                        }
                        if stop_reason == "cancelled" {
                            (
                                ObservationEventKind::TurnInterrupted,
                                ObservedTurnStatus::Interrupted,
                                false,
                                Some(tid),
                                Vec::new(),
                            )
                        } else {
                            (
                                ObservationEventKind::TurnCompleted,
                                ObservedTurnStatus::Completed,
                                false,
                                Some(tid),
                                Vec::new(),
                            )
                        }
                    }
                } else if is_trailing_completed_verified {
                    let tid = explicit_turn_id.expect("verified non-empty turn_id");
                    if stop_reason == "cancelled" {
                        guard.record_cancelled_turn(&tid);
                    }
                    if cancel_cat == "PermissionRejected"
                        && guard.permission_rejected_turns.len() < MAX_TRACKED_HISTORY
                    {
                        guard.permission_rejected_turns.insert(tid.clone());
                    }
                    let already_emitted = guard.emitted_terminal_turns.contains(&tid);
                    if !already_emitted && guard.emitted_terminal_turns.len() < MAX_TRACKED_HISTORY
                    {
                        guard.emitted_terminal_turns.insert(tid.clone());
                    }
                    if already_emitted {
                        (
                            ObservationEventKind::ThreadStatusChanged,
                            ObservedTurnStatus::NotApplicable,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    } else if stop_reason == "cancelled" {
                        (
                            ObservationEventKind::TurnInterrupted,
                            ObservedTurnStatus::Interrupted,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    } else {
                        (
                            ObservationEventKind::TurnCompleted,
                            ObservedTurnStatus::Completed,
                            false,
                            Some(tid),
                            Vec::new(),
                        )
                    }
                } else {
                    guard.latch_unreconciled_unknown();
                    guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
                    (
                        ObservationEventKind::CoverageGap,
                        ObservedTurnStatus::NotApplicable,
                        false,
                        explicit_turn_id,
                        vec![CoverageGapReason::UnattributedNotification],
                    )
                }
            }
            "_x.ai/mcp_initialized" => (
                ObservationEventKind::McpStartupStatus,
                ObservedTurnStatus::NotApplicable,
                false,
                None,
                Vec::new(),
            ),
            _ => (
                ObservationEventKind::ThreadStatusChanged,
                ObservedTurnStatus::NotApplicable,
                false,
                None,
                Vec::new(),
            ),
        };

        Self::push_attributed_observation_locked(
            &mut guard,
            event_kind,
            method,
            session_id,
            obs_turn_id,
            item_id,
            turn_status,
            proves_new_turn,
            obs_gaps,
        );
    }

    fn emit_fail_closed_server_request_rejection(
        &self,
        id_val: &Value,
        method: &str,
        params: &Value,
    ) {
        let serialized = if method == "session/request_permission" {
            let mut reject_option_id = "reject-once".to_string();
            if let Some(opts) = params["options"].as_array() {
                for opt in opts {
                    let kind = opt["kind"].as_str().unwrap_or("");
                    if let Some(oid) = opt["optionId"].as_str().filter(|s| !s.is_empty()) {
                        if matches!(kind, "reject_once" | "reject_always")
                            || matches!(oid, "reject-once" | "reject-always")
                        {
                            reject_option_id = oid.to_string();
                        }
                    }
                }
            }
            serde_json::to_string(&PermissionDecisionResponse {
                jsonrpc: "2.0",
                id: id_val,
                result: PermissionOutcomeResult {
                    outcome: SelectedPermissionOutcome {
                        outcome: "selected",
                        option_id: &reject_option_id,
                    },
                },
            })
        } else {
            serde_json::to_string(&JsonRpcErrorResponse {
                jsonrpc: "2.0",
                id: id_val,
                error: JsonRpcErrorObject {
                    code: -32601,
                    message: "unattributed or unsupported server request",
                },
            })
        };
        if let Ok(raw) = serialized {
            if self.send_raw_frame(&raw).is_err() {
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.latch_unreconciled_unknown();
                guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_attributed_observation_locked(
        guard: &mut ClientState,
        event_kind: ObservationEventKind,
        native_method: String,
        thread_id: Option<String>,
        turn_id: Option<String>,
        item_id: Option<String>,
        turn_status: ObservedTurnStatus,
        proves_new_turn: bool,
        coverage_gaps: Vec<CoverageGapReason>,
    ) {
        if guard.buffered_observations.len() >= MAX_BUFFERED_OBSERVATIONS {
            let is_lifecycle = !matches!(event_kind, ObservationEventKind::ItemLifecycle)
                || proves_new_turn
                || !coverage_gaps.is_empty();
            if is_lifecycle {
                if let Some(idx) = guard.buffered_observations.iter().position(|obs| {
                    obs.event_kind == ObservationEventKind::ItemLifecycle
                        && !obs.proves_new_turn
                        && obs.coverage_gaps.is_empty()
                }) {
                    guard.buffered_observations.remove(idx);
                    guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                }
            }
        }
        if guard.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
            guard.buffered_observations.push_back(BufferedObservation {
                attribution: EventAttribution::Attributed,
                event_kind,
                native_method,
                correlation: ObservationCorrelation {
                    request_id: None,
                    thread_id,
                    turn_id,
                    item_id,
                    client_correlation_id: None,
                },
                turn_status,
                proves_new_turn,
                coverage_gaps,
            });
        } else {
            guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
        }
    }

    const fn operation_descriptor(&self, op: ControllerOperation) -> &OperationDescriptor {
        match op {
            ControllerOperation::StartTurn => &self.capability.operations.start_turn,
            ControllerOperation::QueueTurn => &self.capability.operations.queue_turn,
            ControllerOperation::ModifyInProgressTurn => {
                &self.capability.operations.modify_in_progress_turn
            }
            ControllerOperation::Interrupt => &self.capability.operations.interrupt,
            ControllerOperation::ReconcileTargetState => {
                &self.capability.operations.reconcile_target_state
            }
            ControllerOperation::RejoinOwnedAttachment => {
                &self.capability.operations.rejoin_owned_attachment
            }
        }
    }

    /// Reads and normalizes the next Class 4 notification frame into a content-free
    /// [`ObservationRecord`] (stripping all `text`, `content`, `rawInput`, and `command` fields).
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if reading from the transport fails or times out.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex was poisoned.
    pub fn observe_next_notification(&self, observed_at: &str) -> io::Result<ObservationRecord> {
        let deadline = Instant::now() + self.config.rpc_timeout;
        let mut control_frames_pumped = 0usize;
        let mut streaming_frames_pumped = 0usize;
        loop {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                let now = Instant::now();
                if now >= deadline {
                    if control_frames_pumped > 0 || streaming_frames_pumped > 0 {
                        guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "observation wait deadline exceeded",
                    ));
                }
                if let Some(b) = guard.buffered_observations.pop_front() {
                    let seq = guard.next_observation_seq;
                    guard.next_observation_seq += 1;
                    guard.observations_recorded += 1;
                    let rec = ObservationRecord {
                        contract: "crowprims/controllers/observation-record/v0".to_string(),
                        observation_id: format!("obs-{seq:04}"),
                        attachment_id: self.attachment.attachment_id.clone(),
                        attachment_generation: self.attachment.owner_generation,
                        sequence: seq,
                        observed_at: observed_at.to_string(),
                        attribution: b.attribution,
                        event_kind: b.event_kind,
                        native_method: b.native_method,
                        correlation: b.correlation,
                        turn_status: b.turn_status,
                        proves_new_turn: b.proves_new_turn,
                        content_retained: false,
                        coverage_gaps: b.coverage_gaps,
                    };
                    guard.push_observation_event(ExportedObservationEvent {
                        sequence: rec.sequence,
                        attribution: rec.attribution,
                        event_kind: rec.event_kind,
                        native_method: rec.native_method.clone(),
                        thread_id: rec.correlation.thread_id.clone(),
                        turn_id: rec.correlation.turn_id.clone(),
                        proves_new_turn: rec.proves_new_turn,
                    });
                    return Ok(rec);
                }

                if control_frames_pumped >= MAX_RPC_WAIT_FRAMES
                    || streaming_frames_pumped >= MAX_STREAMING_WAIT_FRAMES
                {
                    guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "observation wait frame budget exceeded",
                    ));
                }
                if guard.reader_busy {
                    let wait_dur = deadline.saturating_duration_since(now);
                    let (mut guard_after, timeout_res) = self
                        .demux_cv
                        .wait_timeout(guard, wait_dur)
                        .expect("controller state mutex");
                    if timeout_res.timed_out() || Instant::now() >= deadline {
                        guard_after.push_coverage_gap(CoverageGapReason::EofMidTurn);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "observation timed out while waiting on active reader",
                        ));
                    }
                    continue;
                }
                guard.reader_busy = true;
            }

            let read_res = self.read_next_wire_frame(deadline);
            match self.finish_wire_read(read_res, Some(observed_at))? {
                AcpFrameClass::StreamingChunk => streaming_frames_pumped += 1,
                AcpFrameClass::ControlOrLifecycle => control_frames_pumped += 1,
            }
        }
    }

    /// Parses an ACP v1 `session/request_permission` frame into a [`CallbackRequest`],
    /// validating that `params.sessionId` matches the pinned target and registering the
    /// native callback `(attachment_generation, turn_id, native_request_id)` for once-only
    /// resolution.
    ///
    /// # Errors
    ///
    /// Returns [`AcpAdapterError::InvalidAttachment`] if the frame is not a valid
    /// `session/request_permission` callback request or targets a foreign session.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    #[allow(clippy::too_many_lines)]
    pub fn parse_callback_request(
        &self,
        frame: &Value,
        callback_id: &str,
        received_at: &str,
        deadline_at: &str,
        cancellation_token: &str,
        handler_registered: bool,
    ) -> Result<CallbackRequest, AcpAdapterError> {
        if frame["jsonrpc"].as_str() != Some("2.0") {
            return Err(AcpAdapterError::InvalidAttachment(
                "ACP callback frame missing jsonrpc == \"2.0\"".to_string(),
            ));
        }
        if !is_valid_id_token(callback_id, 128)
            || cancellation_token.is_empty()
            || cancellation_token.len() > 128
            || OffsetDateTime::parse(received_at, &Rfc3339).is_err()
            || OffsetDateTime::parse(deadline_at, &Rfc3339).is_err()
        {
            return Err(AcpAdapterError::InvalidAttachment(
                "invalid callback_id, cancellation_token, or RFC 3339 timestamps".to_string(),
            ));
        }
        let method = frame["method"].as_str().unwrap_or("");
        if method != "session/request_permission" {
            return Err(AcpAdapterError::InvalidAttachment(format!(
                "unsupported ACP callback method {method}"
            )));
        }
        let wire_id = frame
            .get("id")
            .filter(|v| {
                v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128)
                    || v.is_i64()
                    || v.is_u64()
            })
            .cloned()
            .ok_or_else(|| {
                AcpAdapterError::InvalidAttachment("callback frame missing valid id".to_string())
            })?;
        let native_request_id = wire_id
            .as_str()
            .map(ToString::to_string)
            .or_else(|| wire_id.as_i64().map(|n| n.to_string()))
            .or_else(|| wire_id.as_u64().map(|n| n.to_string()))
            .ok_or_else(|| {
                AcpAdapterError::InvalidAttachment("callback frame missing id".to_string())
            })?;

        let params = &frame["params"];
        let frame_session_id = params["sessionId"].as_str().ok_or_else(|| {
            AcpAdapterError::InvalidAttachment(
                "callback frame missing params.sessionId".to_string(),
            )
        })?;
        if frame_session_id != self.attachment.target_identity.native_target_id {
            return Err(AcpAdapterError::InvalidAttachment(
                "callback sessionId does not match pinned attachment target".to_string(),
            ));
        }

        let raw_tool_kind = params["toolCall"]["kind"]
            .as_str()
            .or_else(|| params["toolCall"]["_meta"]["x.ai/tool"]["kind"].as_str())
            .or_else(|| params["kind"].as_str())
            .unwrap_or("execute");
        let callback_kind = match raw_tool_kind {
            "edit" | "write" | "read" | "delete" | "move" | "file" | "file-permission" => {
                CallbackKind::FilePermission
            }
            "mcp" | "mcp-tool" | "mcp-tool-approval" => CallbackKind::McpToolApproval,
            "clarification" | "ask_user_question" => CallbackKind::Clarification,
            _ => CallbackKind::CommandApproval,
        };

        let tool_call_id = params["toolCall"]["toolCallId"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(ToString::to_string);

        let mut allow_option_id = "allow-once".to_string();
        let mut reject_option_id = "reject-once".to_string();
        if let Some(opts) = params["options"].as_array() {
            for opt in opts {
                let kind = opt["kind"].as_str().unwrap_or("");
                if let Some(oid) = opt["optionId"].as_str().filter(|s| !s.is_empty()) {
                    if kind == "allow_once" || oid == "allow-once" {
                        allow_option_id = oid.to_string();
                    } else if matches!(kind, "reject_once" | "reject_always")
                        || matches!(oid, "reject-once" | "reject-always")
                    {
                        reject_option_id = oid.to_string();
                    }
                }
            }
        }

        let explicit_turn_id = params["turnId"]
            .as_str()
            .or_else(|| params["promptId"].as_str())
            .or_else(|| params["_meta"]["promptId"].as_str())
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(ToString::to_string);

        let turn_id = {
            let mut guard = self.state.lock().expect("controller state mutex");
            let Some(resolved_turn_id) = explicit_turn_id
                .or_else(|| {
                    tool_call_id
                        .as_ref()
                        .and_then(|tc_id| guard.tool_call_turn_ids.get(tc_id).cloned())
                })
                .or_else(|| guard.active_turn_id.clone())
            else {
                guard.latch_unreconciled_unknown();
                return Err(AcpAdapterError::InvalidAttachment(
                    "callback frame missing turnId/promptId and no active turn is in progress"
                        .to_string(),
                ));
            };

            let key = NativeCallbackKey {
                attachment_generation: self.attachment.owner_generation,
                turn_id: resolved_turn_id.clone(),
                native_request_id: native_request_id.clone(),
            };

            if let Some(existing) = guard.native_callbacks.get_mut(&key) {
                if existing.callback_id != callback_id {
                    existing.state = CallbackLifecycleState::Resolved;
                }
            } else {
                if guard.native_callbacks.len() >= MAX_TRACKED_HISTORY {
                    guard.latch_safety_capacity_exhausted();
                    return Err(AcpAdapterError::InvalidAttachment(
                        "native callback tracking table capacity exhausted".to_string(),
                    ));
                }
                let already_cancelled =
                    guard.cancelled_callback_tokens.contains(cancellation_token);
                let already_completed = guard.completed_turns.contains(&resolved_turn_id);
                guard.native_callbacks.insert(
                    key,
                    NativeCallbackEntry {
                        callback_id: callback_id.to_string(),
                        cancellation_token: cancellation_token.to_string(),
                        wire_id,
                        tool_call_id,
                        allow_option_id,
                        reject_option_id,
                        cancelled: already_cancelled,
                        turn_completed: already_completed,
                        state: CallbackLifecycleState::Pending,
                    },
                );
            }
            resolved_turn_id
        };

        Ok(CallbackRequest {
            contract: "crowprims/controllers/callback-request/v0".to_string(),
            callback_id: callback_id.to_string(),
            attachment_id: self.attachment.attachment_id.clone(),
            attachment_generation: self.attachment.owner_generation,
            turn_id,
            native_request_id,
            callback_kind,
            native_method: method.to_string(),
            received_at: received_at.to_string(),
            deadline_at: deadline_at.to_string(),
            cancellation_token: cancellation_token.to_string(),
            handler_registered,
            pinned_refusal_method: GROK_ACP_V1_PINNED_REFUSAL_METHOD.to_string(),
        })
    }

    /// Evaluates and resolves a [`CallbackRequest`] according to `SEM-C07..SEM-C09`:
    /// - Performs an atomic `Pending -> Resolving` check-and-consume transition under
    ///   the state lock keyed by `(attachment_generation, turn_id, native_request_id)`.
    /// - Terminal states (`SEM-C08`: deadline expired with nanosecond precision,
    ///   cancelled, turn already completed on wire or context, or generation stale)
    ///   take precedence even when `handler_registered == false`, producing
    ///   `LateAnswerRejected` and performing **zero native I/O**.
    /// - Emits `{"jsonrpc":"2.0","id":wire_id,"result":{"outcome":{"outcome":"selected","optionId":...}}}`
    ///   when live.
    ///
    /// # Errors
    ///
    /// Returns [`CallbackResolutionError`] if writing or flushing the callback response
    /// frame fails in a way that cannot be represented as a valid [`CallbackAnswer`].
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex was poisoned.
    #[allow(clippy::too_many_lines)]
    pub fn resolve_callback(
        &self,
        req: &CallbackRequest,
        ctx: &CallbackEvalContext,
    ) -> Result<CallbackAnswer, CallbackResolutionError> {
        let presented_dt = OffsetDateTime::parse(&ctx.presented_at, &Rfc3339).ok();
        let deadline_dt = OffsetDateTime::parse(&req.deadline_at, &Rfc3339).ok();
        let deadline_expired = match (presented_dt, deadline_dt) {
            (Some(p), Some(d)) => p > d,
            _ => true,
        };

        let native_key = NativeCallbackKey {
            attachment_generation: req.attachment_generation,
            turn_id: req.turn_id.clone(),
            native_request_id: req.native_request_id.clone(),
        };

        // Atomic check-and-transition (`Pending -> Resolving`) under a single state lock.
        let (wire_id, tool_call_id, allow_option_id, reject_option_id) = {
            let mut guard = self.state.lock().expect("controller state mutex");

            let entry_cancelled = guard
                .native_callbacks
                .get(&native_key)
                .is_some_and(|e| e.cancelled);
            let entry_turn_completed = guard
                .native_callbacks
                .get(&native_key)
                .is_some_and(|e| e.turn_completed);
            let turn_completed = ctx.request_completed
                || entry_turn_completed
                || guard.completed_turns.contains(&req.turn_id);
            let request_cancelled = ctx.request_cancelled
                || entry_cancelled
                || guard.safety_capacity_exhausted
                || guard
                    .cancelled_callback_tokens
                    .contains(&req.cancellation_token);
            let generation_stale = req.attachment_generation != self.attachment.owner_generation
                || self.config.current_attachment_generation != self.attachment.owner_generation
                || ctx.current_attachment_generation != req.attachment_generation;

            let entry_valid = self.attachment.exclusive_writer
                && req.contract == "crowprims/controllers/callback-request/v0"
                && req.attachment_id == self.attachment.attachment_id
                && guard.native_callbacks.get(&native_key).is_some_and(|e| {
                    e.callback_id == req.callback_id && e.state == CallbackLifecycleState::Pending
                });

            let late_reason = if generation_stale {
                Some(LateReason::GenerationStale)
            } else if !entry_valid || request_cancelled {
                Some(LateReason::RequestCancelled)
            } else if turn_completed {
                Some(LateReason::TurnAlreadyCompleted)
            } else if deadline_expired {
                Some(LateReason::DeadlineExpired)
            } else {
                None
            };

            if let Some(reason) = late_reason {
                if entry_valid && !generation_stale {
                    if let Some(entry) = guard.native_callbacks.get_mut(&native_key) {
                        entry.state = CallbackLifecycleState::Resolved;
                    }
                }
                drop(guard);
                return Ok(self.record_callback_and_return(
                    req,
                    CallbackResolution::LateAnswerRejected,
                    &ctx.presented_at,
                    None,
                    reason,
                    false,
                    None,
                ));
            }

            if req.handler_registered {
                let Some(presented) = &ctx.grant else {
                    drop(guard);
                    return Ok(self.record_callback_and_return(
                        req,
                        CallbackResolution::LateAnswerRejected,
                        &ctx.presented_at,
                        None,
                        LateReason::RequestCancelled,
                        false,
                        None,
                    ));
                };
                let grant_cap_hit = guard.consumed_grants.len() >= MAX_TRACKED_HISTORY;
                if grant_cap_hit {
                    guard.latch_safety_capacity_exhausted();
                }
                if presented.grant.grant_id.is_empty()
                    || presented.grant.grant_id.len() > 128
                    || presented.grant.policy_handle != self.attachment.policy_handle
                    || presented.attachment_generation != req.attachment_generation
                    || presented.turn_id != req.turn_id
                    || presented.native_request_id != req.native_request_id
                    || grant_cap_hit
                    || guard.consumed_grants.contains(&presented.grant.grant_id)
                {
                    drop(guard);
                    return Ok(self.record_callback_and_return(
                        req,
                        CallbackResolution::LateAnswerRejected,
                        &ctx.presented_at,
                        None,
                        LateReason::GenerationStale,
                        false,
                        None,
                    ));
                }
                guard
                    .consumed_grants
                    .insert(presented.grant.grant_id.clone());
            }

            let entry = guard
                .native_callbacks
                .get_mut(&native_key)
                .expect("validated native callback entry");
            entry.state = CallbackLifecycleState::Resolving;
            (
                entry.wire_id.clone(),
                entry.tool_call_id.clone(),
                entry.allow_option_id.clone(),
                entry.reject_option_id.clone(),
            )
        };

        // 2. SEM-C09: absent handler never approves
        if !req.handler_registered {
            let msg = PermissionDecisionResponse {
                jsonrpc: "2.0",
                id: &wire_id,
                result: PermissionOutcomeResult {
                    outcome: SelectedPermissionOutcome {
                        outcome: "selected",
                        option_id: &reject_option_id,
                    },
                },
            };
            let raw = serde_json::to_string(&msg).expect("serialize ACP callback reject");
            let write_res = self.send_raw_frame_tracked(&raw);
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                if let Some(entry) = guard.native_callbacks.get_mut(&native_key) {
                    entry.state = CallbackLifecycleState::Resolved;
                }
            }
            let (ack_status, failure_reason) = match write_res {
                Ok(()) => {
                    if ctx.await_peer_confirmation {
                        self.wait_for_peer_denial_confirmation(req, tool_call_id.as_deref())
                    } else {
                        (
                            NativeAckStatus::Unknown,
                            RefusalFailureReason::LostAcknowledgement,
                        )
                    }
                }
                Err((err, false)) => {
                    {
                        let mut guard = self.state.lock().expect("controller state mutex");
                        guard.latch_unreconciled_unknown();
                        guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                    }
                    return Err(CallbackResolutionError {
                        callback_id: req.callback_id.clone(),
                        native_request_id: req.native_request_id.clone(),
                        attempted_decision: None,
                        grant: None,
                        native_io_performed: false,
                        source: err,
                    });
                }
                Err((err, true)) => {
                    {
                        let mut guard = self.state.lock().expect("controller state mutex");
                        guard.latch_unreconciled_unknown();
                        guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                    }
                    let reason = match err.kind() {
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                            RefusalFailureReason::Timeout
                        }
                        _ => RefusalFailureReason::Disconnect,
                    };
                    (NativeAckStatus::Unknown, reason)
                }
            };
            let receipt = RefusalReceipt {
                pinned_refusal_method: req.pinned_refusal_method.clone(),
                pinned_refusal_emitted: true,
                native_ack_status: ack_status,
                failure_reason,
            };
            return Ok(self.record_callback_and_return(
                req,
                CallbackResolution::AbsentHandlerRefused,
                &ctx.presented_at,
                None,
                LateReason::None,
                true,
                Some(receipt),
            ));
        }

        // 3. SEM-C07: handler registered -> transmit allow/reject option and surface transport failure honestly
        let presented = ctx
            .grant
            .as_ref()
            .expect("grant validated in atomic check-and-transition");
        let (option_id, resolution) = match presented.grant.decision {
            GrantDecision::Approve => (allow_option_id.as_str(), CallbackResolution::HostApproved),
            GrantDecision::Deny => (reject_option_id.as_str(), CallbackResolution::HostDenied),
        };
        let msg = PermissionDecisionResponse {
            jsonrpc: "2.0",
            id: &wire_id,
            result: PermissionOutcomeResult {
                outcome: SelectedPermissionOutcome {
                    outcome: "selected",
                    option_id,
                },
            },
        };
        let raw = serde_json::to_string(&msg).expect("serialize ACP callback decision");
        let write_res = self.send_raw_frame_tracked(&raw);
        {
            let mut guard = self.state.lock().expect("controller state mutex");
            if let Some(entry) = guard.native_callbacks.get_mut(&native_key) {
                entry.state = CallbackLifecycleState::Resolved;
            }
        }
        match write_res {
            Ok(()) => Ok(self.record_callback_and_return(
                req,
                resolution,
                &ctx.presented_at,
                Some(presented.grant.clone()),
                LateReason::None,
                true,
                None,
            )),
            Err((err, any_bytes_written)) => {
                {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    guard.latch_unreconciled_unknown();
                    guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                }
                Err(CallbackResolutionError {
                    callback_id: req.callback_id.clone(),
                    native_request_id: req.native_request_id.clone(),
                    attempted_decision: Some(presented.grant.decision),
                    grant: Some(presented.grant.clone()),
                    native_io_performed: any_bytes_written,
                    source: err,
                })
            }
        }
    }

    fn wait_for_peer_denial_confirmation(
        &self,
        req: &CallbackRequest,
        tool_call_id: Option<&str>,
    ) -> (NativeAckStatus, RefusalFailureReason) {
        let Some(expected_tc_id) = tool_call_id.filter(|s| !s.is_empty()) else {
            return (
                NativeAckStatus::Unknown,
                RefusalFailureReason::LostAcknowledgement,
            );
        };
        let target_key = DeclinedToolCallKey {
            session_id: self.attachment.target_identity.native_target_id.clone(),
            tool_call_id: expected_tc_id.to_string(),
        };

        let deadline = Instant::now() + self.config.rpc_timeout;
        let mut frames_pumped = 0usize;
        loop {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                let now = Instant::now();
                if now >= deadline {
                    return (NativeAckStatus::Unknown, RefusalFailureReason::Timeout);
                }
                if guard.declined_tool_calls.remove(&target_key)
                    || guard.permission_rejected_turns.remove(&req.turn_id)
                {
                    return (NativeAckStatus::ConfirmedDenial, RefusalFailureReason::None);
                }
                if frames_pumped >= MAX_RPC_WAIT_FRAMES {
                    return (NativeAckStatus::Unknown, RefusalFailureReason::Timeout);
                }
                if guard.reader_busy {
                    let wait_dur = deadline.saturating_duration_since(now);
                    let (mut guard_after, timeout_res) = self
                        .demux_cv
                        .wait_timeout(guard, wait_dur)
                        .expect("controller state mutex");
                    if timeout_res.timed_out() || Instant::now() >= deadline {
                        return (NativeAckStatus::Unknown, RefusalFailureReason::Timeout);
                    }
                    if guard_after.declined_tool_calls.remove(&target_key)
                        || guard_after.permission_rejected_turns.remove(&req.turn_id)
                    {
                        return (NativeAckStatus::ConfirmedDenial, RefusalFailureReason::None);
                    }
                    continue;
                }
                guard.reader_busy = true;
            }

            frames_pumped += 1;
            let read_res = self.read_next_wire_frame(deadline);
            if let Err(err) = self.finish_wire_read(read_res, None) {
                let reason = match err.kind() {
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                        RefusalFailureReason::Timeout
                    }
                    io::ErrorKind::UnexpectedEof => RefusalFailureReason::LostAcknowledgement,
                    _ => RefusalFailureReason::Disconnect,
                };
                return (NativeAckStatus::Unknown, reason);
            }
            let mut guard = self.state.lock().expect("controller state mutex");
            if guard.declined_tool_calls.remove(&target_key)
                || guard.permission_rejected_turns.remove(&req.turn_id)
            {
                return (NativeAckStatus::ConfirmedDenial, RefusalFailureReason::None);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_callback_and_return(
        &self,
        req: &CallbackRequest,
        resolution: CallbackResolution,
        presented_at: &str,
        grant: Option<CallbackAuthorizationGrant>,
        late_reason: LateReason,
        native_io_performed: bool,
        refusal_receipt: Option<RefusalReceipt>,
    ) -> CallbackAnswer {
        let refusal_ack_status = match (&resolution, &refusal_receipt) {
            (CallbackResolution::AbsentHandlerRefused, Some(r)) => match r.native_ack_status {
                NativeAckStatus::ConfirmedDenial => ExportedRefusalAckStatus::ConfirmedDenial,
                NativeAckStatus::Unknown => ExportedRefusalAckStatus::Unknown,
            },
            _ => ExportedRefusalAckStatus::NotApplicable,
        };
        {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.push_callback(ExportedCallbackRecord {
                callback_id: req.callback_id.clone(),
                turn_id: req.turn_id.clone(),
                native_request_id: req.native_request_id.clone(),
                resolution,
                native_io_performed,
                refusal_ack_status,
            });
        }
        CallbackAnswer {
            contract: "crowprims/controllers/callback-answer/v0".to_string(),
            callback_id: req.callback_id.clone(),
            attachment_id: req.attachment_id.clone(),
            attachment_generation: req.attachment_generation,
            turn_id: req.turn_id.clone(),
            native_request_id: req.native_request_id.clone(),
            resolution,
            presented_at: presented_at.to_string(),
            grant,
            late_reason,
            native_io_performed,
            refusal_receipt,
        }
    }

    /// Exports a bounded, content-free [`EvidenceExport`] record (`crowprims/controllers/evidence-export/v0`)
    /// for the test-driver seam.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    #[must_use]
    pub fn export_evidence(&self, scenario_id: &str) -> EvidenceExport {
        let guard = self.state.lock().expect("controller state mutex");
        EvidenceExport {
            contract: "crowprims/controllers/evidence-export/v0".to_string(),
            scenario_id: scenario_id.to_string(),
            adapter_id: self.capability.adapter_id.clone(),
            dialect_pin: self.capability.protocol_pin.clone(),
            attachment: ExportedAttachmentSummary {
                attachment_id: self.attachment.attachment_id.clone(),
                attachment_generation: self.attachment.owner_generation,
                transport: self.attachment.transport,
                exclusive_writer: self.attachment.exclusive_writer,
                target_id: self.attachment.target_identity.native_target_id.clone(),
            },
            requests_issued: guard.requests_issued,
            outcomes_recorded: guard.outcomes_recorded.clone(),
            callbacks_recorded: guard.callbacks_recorded.clone(),
            observations_recorded: guard.observations_recorded,
            observation_events: guard.observation_events.clone(),
            coverage_gaps: guard.coverage_gaps.clone(),
            content_retained: false,
            credentials_retained: false,
        }
    }
}
