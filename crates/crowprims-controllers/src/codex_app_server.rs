//! Feature-gated Codex app-server controller adapter (`feature = "codex-app-server"`).
//!
//! Implements the `controllers/v0` contract over both sanctioned Codex app-server
//! topologies:
//! 1. Owned `stdio://` child cell (`codex-app-server-0.163.0-stdio-ndjson`, NDJSON).
//! 2. Live-attached `unix://` socket (`codex-app-server-0.166.0-uds-websocket`,
//!    RFC 6455 WebSocket text frames over `AF_UNIX`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, BufRead, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::contract::{
    AgentAdapterConfidence, AgentSeatClass, AgentTransport, AttachmentHandle, CallbackAnswer,
    CallbackAuthorizationGrant, CallbackKind, CallbackRequest, CallbackResolution,
    CapabilityOperations, CapabilityReport, ControllerOperation, CorrelationSemantics,
    CoverageGapReason, EndpointKind, EnvelopeKind, EventAttribution, EvidenceExport,
    ExportedAttachmentSummary, ExportedCallbackRecord, ExportedObservationEvent,
    ExportedOutcomeRecord, ExportedRefusalAckStatus, GrantDecision, HarnessKind, LateReason,
    NativeAckStatus, NativeCorrelation, ObservationCorrelation, ObservationEventKind,
    ObservationRecord, ObservedTargetState, ObservedTurnStatus, OperationDescriptor,
    OperationOrigin, OperationOutcome, OperationRequest, OutcomeReasonCode, OutcomeStatus,
    ReconciledTargetState, ReconciliationSnapshot, RefusalFailureReason, RefusalReceipt,
    SurfaceStability,
};
use crate::ws_uds::{
    is_valid_sha256_hex, measure_executable_sha256, sha256_hex, WireReader, WireTransport,
    WireWriter,
};

/// Pinned dialect ID for owned `stdio://` NDJSON (`codex-cli 0.163.0`).
pub const CODEX_STDIO_0163_DIALECT_PIN: &str = "codex-app-server-0.163.0-stdio-ndjson";
/// Pinned runtime version for owned `stdio://` NDJSON.
pub const CODEX_STDIO_0163_RUNTIME_VERSION: &str = "codex-cli 0.163.0";
/// Pinned binary SHA-256 for `codex-cli 0.163.0`.
pub const CODEX_STDIO_0163_BINARY_SHA256: &str =
    "8813367285524ac798dd96d1b071aea30d58708c7226fd236cd275cf1cfdee31";

/// Pinned dialect ID for owned `stdio://` NDJSON (`codex-cli 0.166.0`).
pub const CODEX_STDIO_0166_DIALECT_PIN: &str = "codex-app-server-0.166.0-stdio-ndjson";
/// Pinned runtime version for owned `stdio://` NDJSON (`codex-cli 0.166.0`).
pub const CODEX_STDIO_0166_RUNTIME_VERSION: &str = "codex-cli 0.166.0";
/// Pinned binary SHA-256 for `codex-cli 0.166.0` over owned `stdio://` NDJSON.
pub const CODEX_STDIO_0166_BINARY_SHA256: &str = CODEX_UDS_0166_BINARY_SHA256;

/// Pinned dialect ID for live-attached `unix://` WebSocket (`codex-cli 0.166.0`).
pub const CODEX_UDS_0166_DIALECT_PIN: &str = "codex-app-server-0.166.0-uds-websocket";
/// Pinned runtime version for live-attached `unix://` WebSocket.
pub const CODEX_UDS_0166_RUNTIME_VERSION: &str = "codex-cli 0.166.0";
/// Pinned binary SHA-256 for `codex-cli 0.166.0`.
pub const CODEX_UDS_0166_BINARY_SHA256: &str =
    "39acf979729dd290f9a24ee38b2914e036c91b65952872e28ae2a6b88a7db7c1";

/// Maximum pagination pages followed during `reconcile-target-state`.
pub const MAX_RECONCILE_PAGES: usize = 16;
/// Maximum correlation IDs retained per reconciliation list (`operation-outcome.schema.json`).
pub const MAX_RECONCILE_IDS: usize = 256;
/// Maximum content-free observations buffered in memory waiting for caller drainage.
pub const MAX_BUFFERED_OBSERVATIONS: usize = 256;
/// Maximum pending callbacks buffered in memory waiting for host resolution.
pub const MAX_PENDING_CALLBACKS: usize = 64;
/// Maximum control or lifecycle frames pumped while waiting for a single RPC response or confirmation.
pub const MAX_RPC_WAIT_FRAMES: usize = 256;
/// Maximum streaming-delta notifications pumped while waiting for a single RPC response or confirmation.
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

/// Errors returned when constructing or initializing a [`CodexControllerClient`].
#[derive(Debug, Error)]
pub enum CodexAdapterError {
    /// Attachment violates structural `attachment-handle/v0` constraints.
    #[error("invalid attachment handle: {0}")]
    InvalidAttachment(String),
    /// Transport I/O or WebSocket handshake failed during setup.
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

/// Host-supplied configuration for [`CodexControllerClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexControllerConfig {
    /// Explicit host opt-in to experimental protocol surfaces (`thread/queue/add`,
    /// `thread/queue/list`, and the `0.166.0` UDS WebSocket surface).
    pub allow_experimental: bool,
    /// Categorical adapter confidence assessed by the host (`NeverQualified` by default).
    pub adapter_confidence: AgentAdapterConfidence,
    /// Current attachment owner generation known to the host (validated against `attachment.owner_generation`).
    pub current_attachment_generation: u64,
    /// Read/write and overall RPC wait timeout applied to socket transports (`5s` by default).
    pub rpc_timeout: Duration,
    /// Host-policy lifetime window for incoming wire callback requests (`30s` by default).
    pub callback_ttl: Duration,
    /// Whether the host has registered a callback handler to resolve queued callbacks
    /// via [`CodexControllerClient::next_pending_callback`] and [`CodexControllerClient::resolve_callback`].
    /// When `false` (default) on an owned attachment (`exclusive_writer == true`), incoming
    /// wire callback requests are automatically declined (`SEM-C09`).
    pub callback_handler_registered: bool,
    /// Optional SHA-256 hex digest measured from the actual runtime executable on disk.
    /// When `Some(...)` does not match the pinned binary digest for the target topology,
    /// [`CodexControllerClient::build_capability_report`] downgrades adapter and operation
    /// confidence to [`AgentAdapterConfidence::DriftOrStale`] so dispatch fails closed pre-I/O.
    pub measured_runtime_executable_sha256: Option<String>,
}

impl Default for CodexControllerConfig {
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

impl CodexControllerConfig {
    /// Measures the SHA-256 digest of `executable_path` (resolving symlinks and
    /// verifying a regular file descriptor) and records it on [`Self::measured_runtime_executable_sha256`].
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if `executable_path` cannot be opened, is not a
    /// regular file, or cannot be read.
    pub fn with_measured_executable(mut self, executable_path: &Path) -> io::Result<Self> {
        self.measured_runtime_executable_sha256 = Some(measure_executable_sha256(executable_path)?);
        Ok(self)
    }
}

/// Closed outbound wire structs. None of these structs contain `model`, `cwd`,
/// `sandboxPolicy`, `approvalPolicy`, `effort`, or instruction override fields.
#[derive(Serialize)]
struct OutboundRpc<'a, P: Serialize> {
    id: &'a str,
    method: &'a str,
    params: P,
}

#[derive(Serialize)]
struct OutboundNotification<'a, P: Serialize> {
    method: &'a str,
    params: P,
}

#[derive(Serialize)]
struct EmptyObject {}

#[derive(Serialize)]
struct ClientInfo<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct InitializeCapabilities {
    #[serde(rename = "experimentalApi")]
    experimental_api: bool,
}

#[derive(Serialize)]
struct InitializeParams<'a> {
    #[serde(rename = "clientInfo")]
    client_info: ClientInfo<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities: Option<InitializeCapabilities>,
}

#[derive(Serialize)]
struct TextInputItem<'a> {
    #[serde(rename = "type")]
    item_type: &'a str,
    text: &'a str,
}

#[derive(Serialize)]
struct TurnStartParams<'a> {
    #[serde(rename = "threadId")]
    thread_id: &'a str,
    input: [TextInputItem<'a>; 1],
    #[serde(rename = "clientUserMessageId")]
    client_user_message_id: &'a str,
}

#[derive(Serialize)]
struct ThreadQueueAddParams<'a> {
    #[serde(rename = "threadId")]
    thread_id: &'a str,
    input: [TextInputItem<'a>; 1],
    #[serde(rename = "clientUserMessageId")]
    client_user_message_id: &'a str,
}

#[derive(Serialize)]
struct TurnInterruptParams<'a> {
    #[serde(rename = "threadId")]
    thread_id: &'a str,
    #[serde(rename = "turnId")]
    turn_id: &'a str,
}

#[derive(Serialize)]
struct ThreadTargetParams<'a> {
    #[serde(rename = "threadId")]
    thread_id: &'a str,
}

#[derive(Serialize)]
struct ThreadListParams<'a> {
    #[serde(rename = "threadId")]
    thread_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<&'a str>,
}

#[derive(Serialize)]
struct CallbackDecisionResult<'a> {
    decision: &'a str,
}

#[derive(Serialize)]
struct CallbackDecisionResponse<'a> {
    id: &'a Value,
    result: CallbackDecisionResult<'a>,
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
    /// waits through the receive demultiplexer after writing `{decision: "decline"}` and
    /// upgrades the receipt to [`NativeAckStatus::ConfirmedDenial`] only if the peer emits
    /// a pinned `item/completed` notification with `params.item.status == "declined"` bound
    /// to `(native_target_id, turn_id, item_type, item_id)`.
    pub await_peer_confirmation: bool,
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
    callback_kind: CallbackKind,
    item_id: Option<String>,
    cancelled: bool,
    turn_completed: bool,
    state: CallbackLifecycleState,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DeclinedItemKey {
    thread_id: String,
    turn_id: String,
    item_type: String,
    item_id: String,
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

struct ClientState {
    next_rpc_id: u64,
    next_observation_seq: u64,
    next_callback_seq: u64,
    local_target_state: ObservedTargetState,
    active_turn_id: Option<String>,
    reader_busy: bool,
    pending_rpc_ids: BTreeSet<String>,
    rpc_responses: BTreeMap<String, Value>,
    declined_items: BTreeSet<DeclinedItemKey>,
    completed_turns: BTreeSet<String>,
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
    }

    fn latch_safety_capacity_exhausted(&mut self) {
        self.safety_capacity_exhausted = true;
        self.unreconciled_unknown_present = true;
        self.local_target_state = ObservedTargetState::Unknown;
        self.active_turn_id = None;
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

    fn push_buffered_observation(&mut self, obs: BufferedObservation) {
        if self.buffered_observations.len() < MAX_BUFFERED_OBSERVATIONS {
            self.buffered_observations.push_back(obs);
            return;
        }
        if let Some(evict_idx) = self.buffered_observations.iter().position(|existing| {
            existing.event_kind == ObservationEventKind::SessionUnsolicited
                && is_streaming_delta_method(&existing.native_method)
        }) {
            self.buffered_observations.remove(evict_idx);
            self.push_coverage_gap(CoverageGapReason::DroppedFrames);
            self.buffered_observations.push_back(obs);
        } else {
            self.push_coverage_gap(CoverageGapReason::DroppedFrames);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodexFrameClass {
    ControlOrLifecycle,
    StreamingDelta,
}

fn is_streaming_delta_method(method: &str) -> bool {
    method.ends_with("/delta")
        || method.ends_with("Delta")
        || method.ends_with("_delta")
        || method == "thread/tokenUsage/updated"
        || method == "account/rateLimits/updated"
        || method == "item/mcpToolCall/progress"
        || method == "item/reasoning/summaryPartAdded"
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

fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Codex app-server controller client (`controllers/v0`).
///
/// Coordinates a single logical receive demultiplexer across `reader`, `writer`,
/// `state`, and `demux_cv` so JSON-RPC responses are never stolen by concurrent
/// `observe_next_notification` callers and `state` is never held across blocking
/// transport reads.
pub struct CodexControllerClient {
    attachment: AttachmentHandle,
    capability: CapabilityReport,
    config: CodexControllerConfig,
    is_websocket: bool,
    clock: Arc<dyn Fn() -> OffsetDateTime + Send + Sync>,
    dispatch_lock: Mutex<()>,
    reader: Mutex<WireReader>,
    writer: Mutex<WireWriter>,
    state: Mutex<ClientState>,
    demux_cv: Condvar,
}

impl CodexControllerClient {
    /// Builds a capability report for `attachment` and `config` after validating
    /// structural attachment invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CodexAdapterError::InvalidAttachment`] if `attachment` violates
    /// `attachment-handle/v0` constraints.
    #[allow(clippy::too_many_lines)]
    pub fn build_capability_report(
        attachment: &AttachmentHandle,
        config: &CodexControllerConfig,
    ) -> Result<CapabilityReport, CodexAdapterError> {
        if attachment.contract != "crowprims/controllers/attachment-handle/v0" {
            return Err(CodexAdapterError::InvalidAttachment(
                "unexpected attachment contract version".to_string(),
            ));
        }
        if !is_valid_id_token(&attachment.attachment_id, 128) {
            return Err(CodexAdapterError::InvalidAttachment(
                "invalid attachment_id format".to_string(),
            ));
        }
        if attachment.harness != HarnessKind::Codex {
            return Err(CodexAdapterError::InvalidAttachment(
                "CodexControllerClient requires harness == codex".to_string(),
            ));
        }
        if attachment.owner_generation == 0 {
            return Err(CodexAdapterError::InvalidAttachment(
                "owner_generation must be >= 1".to_string(),
            ));
        }
        if config.current_attachment_generation != attachment.owner_generation {
            return Err(CodexAdapterError::InvalidAttachment(
                "config.current_attachment_generation must match attachment.owner_generation"
                    .to_string(),
            ));
        }
        if !is_valid_prefixed_handle(&attachment.policy_handle, "policy:", 256) {
            return Err(CodexAdapterError::InvalidAttachment(
                "invalid policy_handle format".to_string(),
            ));
        }
        if !is_valid_prefixed_handle(&attachment.credentials_handle, "cred-handle:", 256) {
            return Err(CodexAdapterError::InvalidAttachment(
                "invalid credentials_handle format".to_string(),
            ));
        }
        if !is_valid_locator_handle(&attachment.endpoint.locator_handle) {
            return Err(CodexAdapterError::InvalidAttachment(
                "invalid endpoint.locator_handle format".to_string(),
            ));
        }
        if !attachment.target_identity.single_target_pinned
            || attachment
                .target_identity
                .native_target_id
                .trim()
                .is_empty()
            || attachment.target_identity.native_target_id.len() > 256
        {
            return Err(CodexAdapterError::InvalidAttachment(
                "single_target_pinned must be true with 1..=256 byte native_target_id".to_string(),
            ));
        }
        if attachment.seat_class == AgentSeatClass::Live && attachment.exclusive_writer {
            return Err(CodexAdapterError::InvalidAttachment(
                "live seat attachment cannot claim exclusive_writer == true".to_string(),
            ));
        }
        if let Some(sha) = &config.measured_runtime_executable_sha256 {
            if !is_valid_sha256_hex(sha) {
                return Err(CodexAdapterError::InvalidAttachment(
                    "measured_runtime_executable_sha256 must be a 64-character lowercase hex SHA-256 digest"
                        .to_string(),
                ));
            }
        }

        match attachment.endpoint.kind {
            EndpointKind::OwnedChildStdio => {
                if attachment.transport != AgentTransport::Stdio
                    || attachment.seat_class != AgentSeatClass::Headless
                    || !attachment.exclusive_writer
                    || attachment.endpoint.shared_daemon_opt_in
                {
                    return Err(CodexAdapterError::InvalidAttachment(
                        "owned-child-stdio requires transport=stdio, seat_class=headless, exclusive_writer=true, shared_daemon_opt_in=false"
                            .to_string(),
                    ));
                }
                let (
                    protocol_pin,
                    runtime_version_pin,
                    runtime_executable_sha256,
                    conf,
                    rejoin_supported,
                ) = match config.measured_runtime_executable_sha256.as_deref() {
                    None => (
                        CODEX_STDIO_0163_DIALECT_PIN.to_string(),
                        CODEX_STDIO_0163_RUNTIME_VERSION.to_string(),
                        CODEX_STDIO_0163_BINARY_SHA256.to_string(),
                        config.adapter_confidence,
                        false,
                    ),
                    Some(sha) if sha == CODEX_STDIO_0163_BINARY_SHA256 => (
                        CODEX_STDIO_0163_DIALECT_PIN.to_string(),
                        CODEX_STDIO_0163_RUNTIME_VERSION.to_string(),
                        CODEX_STDIO_0163_BINARY_SHA256.to_string(),
                        config.adapter_confidence,
                        false,
                    ),
                    Some(sha) if sha == CODEX_STDIO_0166_BINARY_SHA256 => (
                        CODEX_STDIO_0166_DIALECT_PIN.to_string(),
                        CODEX_STDIO_0166_RUNTIME_VERSION.to_string(),
                        CODEX_STDIO_0166_BINARY_SHA256.to_string(),
                        config.adapter_confidence,
                        true,
                    ),
                    Some(other_sha) => (
                        CODEX_STDIO_0166_DIALECT_PIN.to_string(),
                        CODEX_STDIO_0166_RUNTIME_VERSION.to_string(),
                        other_sha.to_string(),
                        AgentAdapterConfidence::DriftOrStale,
                        true,
                    ),
                };
                Ok(CapabilityReport {
                    contract: "crowprims/controllers/capability-report/v0".to_string(),
                    adapter_id: "codex-app-server-stdio".to_string(),
                    adapter_revision: env!("CARGO_PKG_VERSION").to_string(),
                    harness: HarnessKind::Codex,
                    protocol_pin,
                    runtime_version_pin,
                    runtime_executable_sha256,
                    seat_class: attachment.seat_class,
                    control_surface: attachment.control_surface,
                    transport: AgentTransport::Stdio,
                    adapter_confidence: conf,
                    surface_stability: SurfaceStability::Stable,
                    exposed_action_classes: vec![3, 4],
                    correlation_semantics: CorrelationSemantics {
                        envelope_kind: EnvelopeKind::CodexAppServerNdjson,
                        server_side_deduplication: false,
                        requires_list_reconciliation: true,
                        turn_completion_signal: "turn/completed".to_string(),
                    },
                    operations: CapabilityOperations {
                        start_turn: OperationDescriptor {
                            supported: true,
                            native_method: Some("turn/start".to_string()),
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
                            native_method: Some("turn/interrupt".to_string()),
                            surface_stability: SurfaceStability::Stable,
                            confidence: conf,
                        },
                        reconcile_target_state: OperationDescriptor {
                            supported: true,
                            native_method: Some("thread/turns/list".to_string()),
                            surface_stability: SurfaceStability::Stable,
                            confidence: conf,
                        },
                        rejoin_owned_attachment: if rejoin_supported {
                            OperationDescriptor {
                                supported: true,
                                native_method: Some("thread/resume".to_string()),
                                surface_stability: SurfaceStability::Stable,
                                confidence: conf,
                            }
                        } else {
                            OperationDescriptor {
                                supported: false,
                                native_method: None,
                                surface_stability: SurfaceStability::NotSupported,
                                confidence: conf,
                            }
                        },
                    },
                })
            }
            EndpointKind::UnixSocketWebsocket | EndpointKind::UnixSocketNdjson => {
                if attachment.transport != AgentTransport::UnixSocket {
                    return Err(CodexAdapterError::InvalidAttachment(
                        "unix-socket endpoint requires transport=unix-socket".to_string(),
                    ));
                }
                let (runtime_executable_sha256, conf) =
                    match config.measured_runtime_executable_sha256.as_deref() {
                        None => (
                            CODEX_UDS_0166_BINARY_SHA256.to_string(),
                            config.adapter_confidence,
                        ),
                        Some(sha) if sha == CODEX_UDS_0166_BINARY_SHA256 => (
                            CODEX_UDS_0166_BINARY_SHA256.to_string(),
                            config.adapter_confidence,
                        ),
                        Some(other_sha) => {
                            (other_sha.to_string(), AgentAdapterConfidence::DriftOrStale)
                        }
                    };
                Ok(CapabilityReport {
                    contract: "crowprims/controllers/capability-report/v0".to_string(),
                    adapter_id: "codex-app-server-uds".to_string(),
                    adapter_revision: env!("CARGO_PKG_VERSION").to_string(),
                    harness: HarnessKind::Codex,
                    protocol_pin: CODEX_UDS_0166_DIALECT_PIN.to_string(),
                    runtime_version_pin: CODEX_UDS_0166_RUNTIME_VERSION.to_string(),
                    runtime_executable_sha256,
                    seat_class: attachment.seat_class,
                    control_surface: attachment.control_surface,
                    transport: AgentTransport::UnixSocket,
                    adapter_confidence: conf,
                    surface_stability: SurfaceStability::Experimental,
                    exposed_action_classes: vec![3, 4],
                    correlation_semantics: CorrelationSemantics {
                        envelope_kind: EnvelopeKind::CodexAppServerUdsWebsocket,
                        server_side_deduplication: false,
                        requires_list_reconciliation: true,
                        turn_completion_signal: "turn/completed".to_string(),
                    },
                    operations: CapabilityOperations {
                        start_turn: OperationDescriptor {
                            supported: false,
                            native_method: None,
                            surface_stability: SurfaceStability::NotSupported,
                            confidence: conf,
                        },
                        queue_turn: OperationDescriptor {
                            supported: true,
                            native_method: Some("thread/queue/add".to_string()),
                            surface_stability: SurfaceStability::Experimental,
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
                            native_method: Some("turn/interrupt".to_string()),
                            surface_stability: SurfaceStability::Stable,
                            confidence: conf,
                        },
                        reconcile_target_state: OperationDescriptor {
                            supported: true,
                            native_method: Some("thread/queue/list+thread/turns/list".to_string()),
                            surface_stability: SurfaceStability::Experimental,
                            confidence: conf,
                        },
                        rejoin_owned_attachment: OperationDescriptor {
                            supported: true,
                            native_method: Some("thread/resume".to_string()),
                            surface_stability: SurfaceStability::Stable,
                            confidence: conf,
                        },
                    },
                })
            }
            EndpointKind::LoopbackHttp => Err(CodexAdapterError::InvalidAttachment(
                "Codex app-server adapter does not support loopback-http".to_string(),
            )),
        }
    }

    /// Creates a client for an owned `stdio://` attachment over host-supplied
    /// `reader` and `writer` streams.
    ///
    /// # Errors
    ///
    /// Returns [`CodexAdapterError::InvalidAttachment`] if `attachment` is not a valid
    /// `owned-child-stdio` attachment.
    pub fn from_stdio_streams<R, W>(
        attachment: AttachmentHandle,
        config: CodexControllerConfig,
        reader: R,
        writer: W,
    ) -> Result<Self, CodexAdapterError>
    where
        R: BufRead + Send + 'static,
        W: Write + Send + 'static,
    {
        if attachment.endpoint.kind != EndpointKind::OwnedChildStdio {
            return Err(CodexAdapterError::InvalidAttachment(
                "from_stdio_streams requires endpoint.kind == owned-child-stdio".to_string(),
            ));
        }
        let capability = Self::build_capability_report(&attachment, &config)?;
        Ok(Self::new_with_transport(
            attachment,
            capability,
            config,
            WireTransport::new_ndjson(reader, writer),
        ))
    }

    /// Creates a client for a `unix://` WebSocket attachment over host-supplied
    /// `reader` and `writer` streams (performing the RFC 6455 HTTP/1.1 101 Upgrade handshake).
    ///
    /// # Errors
    ///
    /// Returns [`CodexAdapterError`] if the attachment is invalid or the WebSocket
    /// upgrade handshake fails.
    pub fn connect_uds_websocket_streams<R, W>(
        attachment: AttachmentHandle,
        config: CodexControllerConfig,
        reader: R,
        writer: W,
    ) -> Result<Self, CodexAdapterError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        if attachment.endpoint.kind != EndpointKind::UnixSocketWebsocket {
            return Err(CodexAdapterError::InvalidAttachment(
                "connect_uds_websocket_streams requires endpoint.kind == unix-socket-websocket"
                    .to_string(),
            ));
        }
        let capability = Self::build_capability_report(&attachment, &config)?;
        let transport = WireTransport::connect_websocket(reader, writer)?;
        Ok(Self::new_with_transport(
            attachment, capability, config, transport,
        ))
    }

    /// Connects to a host-supplied Unix domain socket path (`AF_UNIX`), applies
    /// [`CodexControllerConfig::rpc_timeout`] to both read and write directions,
    /// and performs the RFC 6455 WebSocket upgrade handshake.
    ///
    /// # Errors
    ///
    /// Returns [`CodexAdapterError`] if connecting to `socket_path`, setting socket
    /// timeouts, or the WebSocket handshake fails.
    #[cfg(unix)]
    pub fn connect_uds_websocket_path(
        attachment: AttachmentHandle,
        config: CodexControllerConfig,
        socket_path: &Path,
    ) -> Result<Self, CodexAdapterError> {
        let stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(config.rpc_timeout))?;
        stream.set_write_timeout(Some(config.rpc_timeout))?;
        let reader = stream.try_clone()?;
        reader.set_read_timeout(Some(config.rpc_timeout))?;
        reader.set_write_timeout(Some(config.rpc_timeout))?;
        Self::connect_uds_websocket_streams(attachment, config, reader, stream)
    }

    fn new_with_transport(
        attachment: AttachmentHandle,
        capability: CapabilityReport,
        config: CodexControllerConfig,
        transport: WireTransport,
    ) -> Self {
        let (reader, writer) = transport.into_split();
        let is_websocket = writer.is_websocket();
        Self {
            attachment,
            capability,
            config,
            is_websocket,
            clock: Arc::new(OffsetDateTime::now_utc),
            dispatch_lock: Mutex::new(()),
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            state: Mutex::new(ClientState {
                next_rpc_id: 1,
                next_observation_seq: 1,
                next_callback_seq: 1,
                local_target_state: ObservedTargetState::Unknown,
                active_turn_id: None,
                reader_busy: false,
                pending_rpc_ids: BTreeSet::new(),
                rpc_responses: BTreeMap::new(),
                declined_items: BTreeSet::new(),
                completed_turns: BTreeSet::new(),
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
        }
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
    /// This latch is **permanent for the lifetime of the [`CodexControllerClient`] instance**:
    /// once latched, [`ControllerOperation::ReconcileTargetState`] will not clear it, positive
    /// callback decisions (`HostApproved`) are refused pre-I/O, and state-changing operations
    /// return [`OutcomeReasonCode::UnreconciledPriorUnknownPreIo`]. The host must drop the
    /// exhausted client and construct a fresh client over a new or re-verified attachment
    /// boundary (without replaying consumed durable grants).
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
        }
    }

    /// Pops the next pending [`CallbackRequest`] demultiplexed from the wire when
    /// [`CodexControllerConfig::callback_handler_registered`] is `true` on an owned
    /// attachment (`exclusive_writer == true`).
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

    /// Sends the `initialize` request and `initialized` notification over the wire.
    ///
    /// # Errors
    ///
    /// Returns [`CodexAdapterError::HandshakeFailed`] if the peer rejects or fails
    /// to respond to `initialize` with a valid result object.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex was poisoned.
    pub fn initialize(&self) -> Result<(), CodexAdapterError> {
        let _dispatch_guard = self.dispatch_lock.lock().expect("dispatch mutex");
        let req_id = self.alloc_and_register_rpc_id();
        let capabilities = if self.attachment.transport == AgentTransport::UnixSocket
            && self.config.allow_experimental
        {
            Some(InitializeCapabilities {
                experimental_api: true,
            })
        } else {
            None
        };
        let init_msg = OutboundRpc {
            id: &req_id,
            method: "initialize",
            params: InitializeParams {
                client_info: ClientInfo {
                    name: "crowprims-controllers",
                    version: env!("CARGO_PKG_VERSION"),
                },
                capabilities,
            },
        };
        let serialized = serde_json::to_string(&init_msg)
            .map_err(|e| CodexAdapterError::HandshakeFailed(e.to_string()))?;
        if let Err(e) = self.send_raw_frame(&serialized) {
            self.unregister_rpc_id(&req_id);
            return Err(CodexAdapterError::HandshakeFailed(e.to_string()));
        }

        let resp = self
            .wait_for_rpc_response(&req_id)
            .map_err(|e| CodexAdapterError::HandshakeFailed(e.to_string()))?;
        if resp.get("error").is_some() || !resp.get("result").is_some_and(Value::is_object) {
            return Err(CodexAdapterError::HandshakeFailed(
                "peer returned error or malformed result to initialize".to_string(),
            ));
        }

        let initialized_note = OutboundNotification {
            method: "initialized",
            params: EmptyObject {},
        };
        let note_str = serde_json::to_string(&initialized_note)
            .map_err(|e| CodexAdapterError::HandshakeFailed(e.to_string()))?;
        self.send_raw_frame(&note_str)
            .map_err(|e| CodexAdapterError::HandshakeFailed(e.to_string()))?;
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

        // 2. SEM-C02: owner_generation binding for all operations (including reconcile)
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
        if op != ControllerOperation::ReconcileTargetState {
            let blocked_by_unknown_or_dup = {
                let guard = self.state.lock().expect("controller state mutex");
                let duplicate_corr = client_corr_id
                    .as_ref()
                    .is_some_and(|cid| guard.known_server_correlation_ids.contains(cid));
                guard.safety_capacity_exhausted
                    || guard.unreconciled_unknown_present
                    || duplicate_corr
            };
            if blocked_by_unknown_or_dup {
                return self.record_and_return(
                    req,
                    OutcomeStatus::NotSent,
                    false,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    None,
                    None,
                );
            }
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

        // 8. SEM-C02 (UDS): verify remoteControl/status/read == "disabled" before state-changing I/O
        if op != ControllerOperation::ReconcileTargetState
            && self.attachment.transport == AgentTransport::UnixSocket
            && !self.verify_remote_control_disabled()
        {
            return self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::RemoteControlActivePreIo,
                None,
                None,
            );
        }

        // Consume single-use fence before wire I/O
        if let Some(auth) = &req.authorization {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.consumed_claims.insert(auth.claim_id.clone());
            guard.consumed_deliveries.insert(auth.delivery_id.clone());
        }

        let thread_id = self.attachment.target_identity.native_target_id.clone();
        match op {
            ControllerOperation::StartTurn => {
                let text = payload_text.unwrap_or("");
                let corr_id = client_corr_id.clone().unwrap_or_default();
                let rpc_id = self.alloc_and_register_rpc_id();
                let msg = OutboundRpc {
                    id: &rpc_id,
                    method: "turn/start",
                    params: TurnStartParams {
                        thread_id: &thread_id,
                        input: [TextInputItem {
                            item_type: "text",
                            text,
                        }],
                        client_user_message_id: &corr_id,
                    },
                };
                self.execute_turn_or_queue_rpc(
                    req,
                    "turn/start",
                    &rpc_id,
                    &thread_id,
                    client_corr_id,
                    &msg,
                    true,
                )
            }
            ControllerOperation::QueueTurn => {
                let text = payload_text.unwrap_or("");
                let corr_id = client_corr_id.clone().unwrap_or_default();
                let rpc_id = self.alloc_and_register_rpc_id();
                let msg = OutboundRpc {
                    id: &rpc_id,
                    method: "thread/queue/add",
                    params: ThreadQueueAddParams {
                        thread_id: &thread_id,
                        input: [TextInputItem {
                            item_type: "text",
                            text,
                        }],
                        client_user_message_id: &corr_id,
                    },
                };
                self.execute_turn_or_queue_rpc(
                    req,
                    "thread/queue/add",
                    &rpc_id,
                    &thread_id,
                    client_corr_id,
                    &msg,
                    false,
                )
            }
            ControllerOperation::Interrupt => {
                let turn_id = req
                    .input
                    .as_ref()
                    .and_then(|i| i.interrupt_turn_id.clone())
                    .expect("validated non-empty interrupt_turn_id");
                let rpc_id = self.alloc_and_register_rpc_id();
                let msg = OutboundRpc {
                    id: &rpc_id,
                    method: "turn/interrupt",
                    params: TurnInterruptParams {
                        thread_id: &thread_id,
                        turn_id: &turn_id,
                    },
                };
                self.execute_simple_rpc(
                    req,
                    "turn/interrupt",
                    &rpc_id,
                    &thread_id,
                    Some(turn_id.clone()),
                    client_corr_id,
                    &msg,
                )
            }
            ControllerOperation::RejoinOwnedAttachment => {
                let rpc_id = self.alloc_and_register_rpc_id();
                let msg = OutboundRpc {
                    id: &rpc_id,
                    method: "thread/resume",
                    params: ThreadTargetParams {
                        thread_id: &thread_id,
                    },
                };
                self.execute_simple_rpc(req, "thread/resume", &rpc_id, &thread_id, None, None, &msg)
            }
            ControllerOperation::ReconcileTargetState => {
                self.execute_reconcile(req, &thread_id, self.config.allow_experimental)
            }
            ControllerOperation::ModifyInProgressTurn => self.record_and_return(
                req,
                OutcomeStatus::NotSent,
                false,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                None,
                None,
            ),
        }
    }

    fn verify_remote_control_disabled(&self) -> bool {
        let rpc_id = self.alloc_and_register_rpc_id();
        let msg = OutboundRpc {
            id: &rpc_id,
            method: "remoteControl/status/read",
            params: EmptyObject {},
        };
        let Ok(raw) = serde_json::to_string(&msg) else {
            self.unregister_rpc_id(&rpc_id);
            return false;
        };
        if self.send_raw_frame(&raw).is_err() {
            self.unregister_rpc_id(&rpc_id);
            return false;
        }
        let Ok(resp) = self.wait_for_rpc_response(&rpc_id) else {
            return false;
        };
        if resp.get("error").is_some() {
            return false;
        }
        let status = resp["result"]["status"].as_str();
        let enabled = resp["result"]["enabled"].as_bool();
        status == Some("disabled") && enabled != Some(true)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn execute_turn_or_queue_rpc<P: Serialize>(
        &self,
        req: &OperationRequest,
        native_method: &str,
        rpc_id: &str,
        thread_id: &str,
        client_corr_id: Option<String>,
        msg: &OutboundRpc<'_, P>,
        is_turn_start: bool,
    ) -> OperationOutcome {
        let raw = serde_json::to_string(msg).expect("serialize outbound RPC");
        if let Err(err) = self.send_raw_frame(&raw) {
            self.unregister_rpc_id(rpc_id);
            return self.handle_post_send_io_error(
                req,
                native_method,
                rpc_id,
                thread_id,
                None,
                client_corr_id,
                &err,
            );
        }
        match self.wait_for_rpc_response(rpc_id) {
            Ok(resp) => {
                if resp.get("error").is_some() {
                    let corr = NativeCorrelation {
                        native_method: native_method.to_string(),
                        native_request_id: rpc_id.to_string(),
                        thread_id: thread_id.to_string(),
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
                let turn_id = resp["result"]["turn"]["id"]
                    .as_str()
                    .or_else(|| resp["result"]["turnId"].as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let queue_item_id = resp["result"]["queuedSubmission"]["id"]
                    .as_str()
                    .or_else(|| resp["result"]["item"]["id"].as_str())
                    .or_else(|| resp["result"]["queueItemId"].as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);

                let valid_result = if is_turn_start {
                    turn_id.is_some()
                } else {
                    queue_item_id.is_some()
                };
                if !valid_result {
                    {
                        let mut guard = self.state.lock().expect("controller state mutex");
                        guard.unreconciled_unknown_present = true;
                        guard.local_target_state = ObservedTargetState::Unknown;
                    }
                    let corr = NativeCorrelation {
                        native_method: native_method.to_string(),
                        native_request_id: rpc_id.to_string(),
                        thread_id: thread_id.to_string(),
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
                    if is_turn_start {
                        if guard.unreconciled_unknown_present || guard.safety_capacity_exhausted {
                            guard.local_target_state = ObservedTargetState::Unknown;
                            guard.active_turn_id = None;
                        } else if let Some(tid) = &turn_id {
                            if guard.completed_turns.contains(tid) {
                                guard.local_target_state = ObservedTargetState::Idle;
                                guard.active_turn_id = None;
                            } else {
                                guard.local_target_state = ObservedTargetState::InProgress;
                                guard.active_turn_id = Some(tid.clone());
                            }
                        }
                    }
                    if let Some(cid) = &client_corr_id {
                        guard.record_server_correlation(cid);
                    }
                }
                let corr = NativeCorrelation {
                    native_method: native_method.to_string(),
                    native_request_id: rpc_id.to_string(),
                    thread_id: thread_id.to_string(),
                    turn_id,
                    queue_item_id,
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
            Err(err) => self.handle_post_send_io_error(
                req,
                native_method,
                rpc_id,
                thread_id,
                None,
                client_corr_id,
                &err,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_simple_rpc<P: Serialize>(
        &self,
        req: &OperationRequest,
        native_method: &str,
        rpc_id: &str,
        thread_id: &str,
        turn_id: Option<String>,
        client_corr_id: Option<String>,
        msg: &OutboundRpc<'_, P>,
    ) -> OperationOutcome {
        let raw = serde_json::to_string(msg).expect("serialize outbound RPC");
        if let Err(err) = self.send_raw_frame(&raw) {
            self.unregister_rpc_id(rpc_id);
            return self.handle_post_send_io_error(
                req,
                native_method,
                rpc_id,
                thread_id,
                turn_id,
                client_corr_id,
                &err,
            );
        }
        match self.wait_for_rpc_response(rpc_id) {
            Ok(resp) => {
                let corr = NativeCorrelation {
                    native_method: native_method.to_string(),
                    native_request_id: rpc_id.to_string(),
                    thread_id: thread_id.to_string(),
                    turn_id: turn_id.clone(),
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                };
                if resp.get("error").is_some() {
                    return self.record_and_return(
                        req,
                        OutcomeStatus::NativeRejected,
                        true,
                        OutcomeReasonCode::NativeProtocolError,
                        Some(corr),
                        None,
                    );
                }
                if !resp.get("result").is_some_and(Value::is_object) {
                    {
                        let mut guard = self.state.lock().expect("controller state mutex");
                        guard.unreconciled_unknown_present = true;
                        guard.local_target_state = ObservedTargetState::Unknown;
                    }
                    return self.record_and_return(
                        req,
                        OutcomeStatus::Unknown,
                        true,
                        OutcomeReasonCode::LostAcknowledgement,
                        Some(corr),
                        None,
                    );
                }
                if req.operation == ControllerOperation::Interrupt {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    let already_terminal = turn_id
                        .as_ref()
                        .is_some_and(|tid| guard.completed_turns.contains(tid));
                    if !already_terminal
                        && !guard.unreconciled_unknown_present
                        && !guard.safety_capacity_exhausted
                    {
                        if guard.active_turn_id.is_none() {
                            guard.active_turn_id = turn_id;
                        }
                        guard.local_target_state = ObservedTargetState::InProgress;
                    }
                }
                self.record_and_return(
                    req,
                    OutcomeStatus::Accepted,
                    true,
                    OutcomeReasonCode::None,
                    Some(corr),
                    None,
                )
            }
            Err(err) => self.handle_post_send_io_error(
                req,
                native_method,
                rpc_id,
                thread_id,
                turn_id,
                client_corr_id,
                &err,
            ),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_reconcile(
        &self,
        req: &OperationRequest,
        thread_id: &str,
        allow_experimental: bool,
    ) -> OperationOutcome {
        let mut queued_ids = Vec::new();
        let mut queued_item_count = 0usize;
        let use_queue_list = self.is_websocket && allow_experimental;
        let native_method = if use_queue_list {
            "thread/queue/list+thread/turns/list"
        } else {
            "thread/turns/list"
        };

        let mark_reconcile_failed =
            |this: &Self, last_rpc_id: String, status: OutcomeStatus, reason: OutcomeReasonCode| {
                {
                    let mut guard = this.state.lock().expect("controller state mutex");
                    guard.unreconciled_unknown_present = true;
                    guard.local_target_state = ObservedTargetState::Unknown;
                }
                let corr = NativeCorrelation {
                    native_method: native_method.to_string(),
                    native_request_id: last_rpc_id,
                    thread_id: thread_id.to_string(),
                    turn_id: None,
                    queue_item_id: None,
                    client_correlation_id: None,
                };
                this.record_and_return(req, status, true, reason, Some(corr), None)
            };

        if use_queue_list {
            let mut cursor: Option<String> = None;
            let mut seen_cursors = BTreeSet::new();
            let mut page = 0usize;
            loop {
                if page >= MAX_RECONCILE_PAGES {
                    return mark_reconcile_failed(
                        self,
                        "queue-list-bound".to_string(),
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    );
                }
                page += 1;
                let q_rpc_id = self.alloc_and_register_rpc_id();
                let q_msg = OutboundRpc {
                    id: &q_rpc_id,
                    method: "thread/queue/list",
                    params: ThreadListParams {
                        thread_id,
                        cursor: cursor.as_deref(),
                    },
                };
                let raw = serde_json::to_string(&q_msg).expect("serialize thread/queue/list");
                if let Err(err) = self.send_raw_frame(&raw) {
                    self.unregister_rpc_id(&q_rpc_id);
                    return self.handle_post_send_io_error(
                        req,
                        native_method,
                        &q_rpc_id,
                        thread_id,
                        None,
                        None,
                        &err,
                    );
                }
                let resp = match self.wait_for_rpc_response(&q_rpc_id) {
                    Ok(r) => r,
                    Err(err) => {
                        return self.handle_post_send_io_error(
                            req,
                            native_method,
                            &q_rpc_id,
                            thread_id,
                            None,
                            None,
                            &err,
                        );
                    }
                };
                if resp.get("error").is_some() {
                    return mark_reconcile_failed(
                        self,
                        q_rpc_id,
                        OutcomeStatus::NativeRejected,
                        OutcomeReasonCode::NativeProtocolError,
                    );
                }
                let Some(items) = resp["result"]["data"]
                    .as_array()
                    .or_else(|| resp["result"]["items"].as_array())
                else {
                    return mark_reconcile_failed(
                        self,
                        q_rpc_id,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    );
                };
                for item in items {
                    fn parse_non_empty_str(opt_val: Option<&Value>) -> Result<Option<&str>, ()> {
                        match opt_val {
                            None | Some(Value::Null) => Ok(None),
                            Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.as_str())),
                            _ => Err(()),
                        }
                    }
                    if !item.is_object() {
                        return mark_reconcile_failed(
                            self,
                            q_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                    let nested_qs = match item.get("queuedSubmission") {
                        None | Some(Value::Null) => None,
                        Some(v) if v.is_object() => Some(v),
                        _ => {
                            return mark_reconcile_failed(
                                self,
                                q_rpc_id,
                                OutcomeStatus::Unknown,
                                OutcomeReasonCode::LostAcknowledgement,
                            );
                        }
                    };
                    let (Ok(id_a), Ok(id_b), Ok(id_c)) = (
                        parse_non_empty_str(item.get("id")),
                        parse_non_empty_str(nested_qs.and_then(|qs| qs.get("id"))),
                        parse_non_empty_str(item.get("queueItemId")),
                    ) else {
                        return mark_reconcile_failed(
                            self,
                            q_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    };
                    let has_item_id = id_a.or(id_b).or(id_c).is_some();
                    let (Ok(top_cid), Ok(nested_cid)) = (
                        parse_non_empty_str(item.get("clientUserMessageId")),
                        parse_non_empty_str(nested_qs.and_then(|qs| qs.get("clientUserMessageId"))),
                    ) else {
                        return mark_reconcile_failed(
                            self,
                            q_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    };
                    if let (Some(t), Some(n)) = (top_cid, nested_cid) {
                        if t != n {
                            return mark_reconcile_failed(
                                self,
                                q_rpc_id,
                                OutcomeStatus::Unknown,
                                OutcomeReasonCode::LostAcknowledgement,
                            );
                        }
                    }
                    let cid_opt = top_cid.or(nested_cid);
                    if !has_item_id && cid_opt.is_none() {
                        return mark_reconcile_failed(
                            self,
                            q_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                    queued_item_count += 1;
                    if queued_item_count > MAX_RECONCILE_IDS {
                        return mark_reconcile_failed(
                            self,
                            q_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                    if let Some(cid) = cid_opt {
                        if queued_ids.len() >= MAX_RECONCILE_IDS {
                            return mark_reconcile_failed(
                                self,
                                q_rpc_id,
                                OutcomeStatus::Unknown,
                                OutcomeReasonCode::LostAcknowledgement,
                            );
                        }
                        queued_ids.push(cid.to_string());
                    }
                }
                match resp["result"].get("nextCursor") {
                    None | Some(Value::Null) => break,
                    Some(Value::String(next)) if !next.is_empty() => {
                        if !seen_cursors.insert(next.clone()) {
                            return mark_reconcile_failed(
                                self,
                                q_rpc_id,
                                OutcomeStatus::Unknown,
                                OutcomeReasonCode::LostAcknowledgement,
                            );
                        }
                        cursor = Some(next.clone());
                    }
                    _ => {
                        return mark_reconcile_failed(
                            self,
                            q_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                }
            }
        }

        let mut observed_turn_ids = Vec::new();
        let mut active_turn_id = None;
        let mut completed_turn_ids = Vec::new();
        let mut target_state = ReconciledTargetState::Idle;
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut page = 0usize;
        let last_t_rpc_id;

        loop {
            if page >= MAX_RECONCILE_PAGES {
                return mark_reconcile_failed(
                    self,
                    "turns-list-bound".to_string(),
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                );
            }
            page += 1;
            let t_rpc_id = self.alloc_and_register_rpc_id();
            let t_msg = OutboundRpc {
                id: &t_rpc_id,
                method: "thread/turns/list",
                params: ThreadListParams {
                    thread_id,
                    cursor: cursor.as_deref(),
                },
            };
            let raw = serde_json::to_string(&t_msg).expect("serialize thread/turns/list");
            if let Err(err) = self.send_raw_frame(&raw) {
                self.unregister_rpc_id(&t_rpc_id);
                return self.handle_post_send_io_error(
                    req,
                    native_method,
                    &t_rpc_id,
                    thread_id,
                    None,
                    None,
                    &err,
                );
            }
            let resp = match self.wait_for_rpc_response(&t_rpc_id) {
                Ok(r) => r,
                Err(err) => {
                    return self.handle_post_send_io_error(
                        req,
                        native_method,
                        &t_rpc_id,
                        thread_id,
                        None,
                        None,
                        &err,
                    );
                }
            };
            if resp.get("error").is_some() {
                return mark_reconcile_failed(
                    self,
                    t_rpc_id,
                    OutcomeStatus::NativeRejected,
                    OutcomeReasonCode::NativeProtocolError,
                );
            }
            let Some(turns) = resp["result"]["data"].as_array() else {
                return mark_reconcile_failed(
                    self,
                    t_rpc_id,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                );
            };
            for turn in turns {
                let Some(tid) = turn["id"].as_str().filter(|s| !s.is_empty()) else {
                    return mark_reconcile_failed(
                        self,
                        t_rpc_id,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    );
                };
                let Some(status) = turn["status"].as_str() else {
                    return mark_reconcile_failed(
                        self,
                        t_rpc_id,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    );
                };
                match status {
                    "inProgress" => {
                        target_state = ReconciledTargetState::InProgress;
                        if active_turn_id.is_none() {
                            active_turn_id = Some(tid.to_string());
                        }
                    }
                    "completed" | "interrupted" | "failed" => {
                        completed_turn_ids.push(tid.to_string());
                    }
                    _ => {
                        return mark_reconcile_failed(
                            self,
                            t_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                }
                let Some(items) = turn["items"].as_array() else {
                    return mark_reconcile_failed(
                        self,
                        t_rpc_id,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    );
                };
                for item in items {
                    if !item.is_object() {
                        return mark_reconcile_failed(
                            self,
                            t_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                    if item["type"].as_str() == Some("userMessage") {
                        if let Some(cid) = item["clientId"].as_str().filter(|s| !s.is_empty()) {
                            if observed_turn_ids.len() >= MAX_RECONCILE_IDS {
                                return mark_reconcile_failed(
                                    self,
                                    t_rpc_id,
                                    OutcomeStatus::Unknown,
                                    OutcomeReasonCode::LostAcknowledgement,
                                );
                            }
                            observed_turn_ids.push(cid.to_string());
                        }
                    }
                }
            }
            match resp["result"].get("nextCursor") {
                None | Some(Value::Null) => {
                    last_t_rpc_id = t_rpc_id;
                    break;
                }
                Some(Value::String(next)) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return mark_reconcile_failed(
                            self,
                            t_rpc_id,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                        );
                    }
                    cursor = Some(next.clone());
                }
                _ => {
                    return mark_reconcile_failed(
                        self,
                        t_rpc_id,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    );
                }
            }
        }

        let capacity_exhausted = {
            let mut guard = self.state.lock().expect("controller state mutex");
            for cid in &queued_ids {
                guard.record_server_correlation(cid);
            }
            for cid in &observed_turn_ids {
                guard.record_server_correlation(cid);
            }
            for tid in completed_turn_ids {
                guard.record_completed_turn(&tid);
            }
            if guard.safety_capacity_exhausted {
                guard.latch_safety_capacity_exhausted();
                true
            } else {
                guard.local_target_state = match target_state {
                    ReconciledTargetState::Idle
                        if queued_item_count == 0 && queued_ids.is_empty() =>
                    {
                        ObservedTargetState::Idle
                    }
                    ReconciledTargetState::Idle | ReconciledTargetState::InProgress => {
                        ObservedTargetState::InProgress
                    }
                    ReconciledTargetState::Unknown => ObservedTargetState::Unknown,
                };
                guard.active_turn_id.clone_from(&active_turn_id);
                guard.unreconciled_unknown_present = false;
                false
            }
        };
        if capacity_exhausted {
            return mark_reconcile_failed(
                self,
                last_t_rpc_id,
                OutcomeStatus::Unknown,
                OutcomeReasonCode::LostAcknowledgement,
            );
        }

        let corr = NativeCorrelation {
            native_method: native_method.to_string(),
            native_request_id: last_t_rpc_id,
            thread_id: thread_id.to_string(),
            turn_id: active_turn_id,
            queue_item_id: None,
            client_correlation_id: None,
        };
        let snapshot = ReconciliationSnapshot {
            thread_status: target_state,
            queued_client_correlation_ids: queued_ids,
            observed_turn_client_ids: observed_turn_ids,
        };
        self.record_and_return(
            req,
            OutcomeStatus::Accepted,
            true,
            OutcomeReasonCode::None,
            Some(corr),
            Some(snapshot),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_post_send_io_error(
        &self,
        req: &OperationRequest,
        native_method: &str,
        rpc_id: &str,
        thread_id: &str,
        turn_id: Option<String>,
        client_corr_id: Option<String>,
        err: &io::Error,
    ) -> OperationOutcome {
        let reason = match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                OutcomeReasonCode::TransportTimeout
            }
            _ => OutcomeReasonCode::DisconnectAfterSend,
        };
        {
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.unreconciled_unknown_present = true;
            guard.local_target_state = ObservedTargetState::Unknown;
        }
        let corr = NativeCorrelation {
            native_method: native_method.to_string(),
            native_request_id: rpc_id.to_string(),
            thread_id: thread_id.to_string(),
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
        reconciliation_snapshot: Option<ReconciliationSnapshot>,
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
        let mut reader = self.reader.lock().expect("controller reader mutex");
        reader.recv_frame_until(&self.writer, Some(deadline))
    }

    /// Processes a single wire read outcome through the central receive demultiplexer,
    /// releasing `reader_busy` and notifying all waiting threads on `demux_cv`.
    fn finish_wire_read(
        &self,
        read_res: io::Result<String>,
        observed_at_hint: Option<&str>,
    ) -> io::Result<CodexFrameClass> {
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

        let mut frame_class = CodexFrameClass::ControlOrLifecycle;
        if let Ok(val) = serde_json::from_str::<Value>(&frame_str) {
            if val.get("method").is_none() {
                let frame_id = val["id"]
                    .as_str()
                    .map(ToString::to_string)
                    .or_else(|| val["id"].as_i64().map(|n| n.to_string()))
                    .or_else(|| val["id"].as_u64().map(|n| n.to_string()));
                if let Some(fid) = frame_id {
                    let mut guard = self.state.lock().expect("controller state mutex");
                    if guard.pending_rpc_ids.contains(&fid) {
                        guard.rpc_responses.insert(fid, val);
                    } else {
                        guard.push_coverage_gap(CoverageGapReason::UnparsedFrame);
                    }
                    guard.reader_busy = false;
                    self.demux_cv.notify_all();
                    return Ok(CodexFrameClass::ControlOrLifecycle);
                }
                self.record_unparsed_frame_observation();
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.reader_busy = false;
                self.demux_cv.notify_all();
                return Ok(CodexFrameClass::ControlOrLifecycle);
            }
            if val.get("id").is_none()
                && val["method"]
                    .as_str()
                    .is_some_and(is_streaming_delta_method)
            {
                frame_class = CodexFrameClass::StreamingDelta;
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

    /// Waits for the JSON-RPC response matching `expected_id` through the coordinated
    /// receive demultiplexer, enforcing `rpc_timeout`, [`MAX_RPC_WAIT_FRAMES`] for
    /// control/lifecycle frames, and [`MAX_STREAMING_WAIT_FRAMES`] for streaming deltas.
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
                Ok(CodexFrameClass::ControlOrLifecycle) => control_frames_pumped += 1,
                Ok(CodexFrameClass::StreamingDelta) => streaming_frames_pumped += 1,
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
        guard.push_buffered_observation(BufferedObservation {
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

    /// Demultiplexes a non-response frame (`method` present) immediately upon receipt,
    /// routing server callback requests through the callback seam on owned attachments
    /// (`exclusive_writer == true`), leaving live-seat callbacks untouched on non-exclusive
    /// attachments (`exclusive_writer == false`), and stripping all message/transcript/command
    /// content before buffering.
    #[allow(clippy::too_many_lines)]
    fn ingest_non_response_frame(&self, raw_val: &Value, observed_at_hint: Option<&str>) {
        let method = raw_val["method"]
            .as_str()
            .unwrap_or("session/unknown")
            .to_string();
        let params = &raw_val["params"];
        let thread_id = params["threadId"]
            .as_str()
            .or_else(|| params["thread"]["id"].as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let turn_id = params["turnId"]
            .as_str()
            .or_else(|| params["turn"]["id"].as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let item_id = params["itemId"]
            .as_str()
            .or_else(|| params["item"]["id"].as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let client_corr_id = params["clientUserMessageId"]
            .as_str()
            .or_else(|| params["turn"]["userMessage"]["clientId"].as_str())
            .or_else(|| params["item"]["queuedSubmission"]["clientUserMessageId"].as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let attributed = thread_id
            .as_deref()
            .is_some_and(|tid| tid == self.attachment.target_identity.native_target_id);

        // Check if this is a server-originated callback request (has both `id` and `method`).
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
                if let Some(tid) = &turn_id {
                    // On non-exclusive live seats (exclusive_writer == false), the human
                    // operator owns callbacks. Never write a reply or queue for controller
                    // resolution on a non-exclusive attachment.
                    let mut obs_gaps = Vec::new();
                    if self.attachment.exclusive_writer {
                        let (cb_id, cancel_token, turn_done) = {
                            let mut guard = self.state.lock().expect("controller state mutex");
                            let seq = guard.next_callback_seq;
                            guard.next_callback_seq += 1;
                            let gen = self.attachment.owner_generation;
                            (
                                format!("cb-wire-{seq:04}"),
                                format!("cancel-cb-{gen}-{seq:04}"),
                                guard.completed_turns.contains(tid),
                            )
                        };
                        let (received_at, deadline_at) =
                            self.resolve_current_timestamps(observed_at_hint);

                        if let Ok(cb_req) = self.parse_callback_request(
                            raw_val,
                            &cb_id,
                            &received_at,
                            &deadline_at,
                            &cancel_token,
                            self.config.callback_handler_registered,
                        ) {
                            if self.config.callback_handler_registered {
                                let overflowed = {
                                    let mut guard =
                                        self.state.lock().expect("controller state mutex");
                                    if guard.pending_callbacks.len() < MAX_PENDING_CALLBACKS {
                                        guard.pending_callbacks.push_back(cb_req.clone());
                                        false
                                    } else {
                                        guard.push_coverage_gap(CoverageGapReason::DroppedFrames);
                                        true
                                    }
                                };
                                if overflowed {
                                    // Pending queue overflow on owned attachment: fail closed by
                                    // declining the native callback obligation rather than dropping it.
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
                                // Absent handler on owned attachment (SEM-C08 / SEM-C09):
                                // terminal state (e.g. turn_done) takes precedence over decline.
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
                            if !turn_done {
                                // Unsupported server request method on owned attributed target: decline fail-closed.
                                let decline_msg = CallbackDecisionResponse {
                                    id: id_val,
                                    result: CallbackDecisionResult {
                                        decision: "decline",
                                    },
                                };
                                if let Ok(raw) = serde_json::to_string(&decline_msg) {
                                    if self.send_raw_frame(&raw).is_err() {
                                        let mut guard =
                                            self.state.lock().expect("controller state mutex");
                                        guard.latch_unreconciled_unknown();
                                        guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                                    }
                                }
                            }
                        }
                    }

                    let mut guard = self.state.lock().expect("controller state mutex");
                    guard.push_buffered_observation(BufferedObservation {
                        attribution: EventAttribution::Attributed,
                        event_kind: ObservationEventKind::ItemLifecycle,
                        native_method: method,
                        correlation: ObservationCorrelation {
                            request_id: Some(native_req_id),
                            thread_id,
                            turn_id: Some(tid.clone()),
                            item_id,
                            client_correlation_id: client_corr_id,
                        },
                        turn_status: ObservedTurnStatus::InProgress,
                        proves_new_turn: false,
                        coverage_gaps: obs_gaps,
                    });
                    return;
                }
                if self.attachment.exclusive_writer {
                    // Attributed server request missing `turnId` on owned attachment: decline fail-closed.
                    let decline_msg = CallbackDecisionResponse {
                        id: id_val,
                        result: CallbackDecisionResult {
                            decision: "decline",
                        },
                    };
                    if let Ok(raw) = serde_json::to_string(&decline_msg) {
                        if self.send_raw_frame(&raw).is_err() {
                            let mut guard = self.state.lock().expect("controller state mutex");
                            guard.latch_unreconciled_unknown();
                            guard.push_coverage_gap(CoverageGapReason::EofMidTurn);
                        }
                    }
                }
                let mut guard = self.state.lock().expect("controller state mutex");
                guard.push_coverage_gap(CoverageGapReason::UnparsedFrame);
                guard.push_buffered_observation(BufferedObservation {
                    attribution: EventAttribution::Attributed,
                    event_kind: ObservationEventKind::CoverageGap,
                    native_method: method,
                    correlation: ObservationCorrelation {
                        request_id: Some(native_req_id),
                        thread_id,
                        turn_id: None,
                        item_id,
                        client_correlation_id: client_corr_id,
                    },
                    turn_status: ObservedTurnStatus::NotApplicable,
                    proves_new_turn: false,
                    coverage_gaps: vec![CoverageGapReason::UnparsedFrame],
                });
                return;
            }

            // Foreign-thread or unattributed callback request: never approve, record unattributed gap.
            let mut guard = self.state.lock().expect("controller state mutex");
            guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
            guard.push_buffered_observation(BufferedObservation {
                attribution: EventAttribution::SessionScopedUnattributed,
                event_kind: ObservationEventKind::SessionUnsolicited,
                native_method: method,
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
            return;
        }

        let attribution = if attributed {
            EventAttribution::Attributed
        } else {
            EventAttribution::SessionScopedUnattributed
        };

        let event_kind = match method.as_str() {
            "thread/started" => ObservationEventKind::ThreadStarted,
            "thread/status/changed" => ObservationEventKind::ThreadStatusChanged,
            "turn/started" => ObservationEventKind::TurnStarted,
            "turn/completed" => ObservationEventKind::TurnCompleted,
            "turn/interrupted" => ObservationEventKind::TurnInterrupted,
            "thread/queue/itemAdded" => ObservationEventKind::QueueItemAdded,
            "thread/queue/itemDrained" => ObservationEventKind::QueueItemDrained,
            "item/started" | "item/completed" => ObservationEventKind::ItemLifecycle,
            "mcpServer/startupStatus/updated" => ObservationEventKind::McpStartupStatus,
            _ => ObservationEventKind::SessionUnsolicited,
        };

        let mut guard = self.state.lock().expect("controller state mutex");

        // Record pinned `item/completed` denial confirmation (`ItemCompletedNotification`
        // in Codex 0.163.0 / 0.166.0 `ServerNotification.json`): requires `method == "item/completed"`,
        // `params.item.type` in `{"commandExecution", "fileChange"}`, `params.item.status == "declined"`,
        // and non-empty `params.item.id`.
        if attributed && method == "item/completed" {
            let item_obj = &params["item"];
            let item_type = item_obj["type"].as_str().unwrap_or("");
            let item_status = item_obj["status"].as_str().unwrap_or("");
            let completed_item_id = item_obj["id"].as_str().filter(|s| !s.is_empty());
            if matches!(item_type, "commandExecution" | "fileChange")
                && item_status == "declined"
                && guard.declined_items.len() < MAX_TRACKED_HISTORY
            {
                if let (Some(th_id), Some(tu_id), Some(it_id)) =
                    (&thread_id, &turn_id, completed_item_id)
                {
                    guard.declined_items.insert(DeclinedItemKey {
                        thread_id: th_id.clone(),
                        turn_id: tu_id.clone(),
                        item_type: item_type.to_string(),
                        item_id: it_id.to_string(),
                    });
                }
            }
        }

        let turn_status = if attributed {
            match event_kind {
                ObservationEventKind::ThreadStarted => {
                    if !guard.unreconciled_unknown_present
                        && !guard.safety_capacity_exhausted
                        && guard.active_turn_id.is_none()
                    {
                        guard.local_target_state = ObservedTargetState::Idle;
                    }
                    ObservedTurnStatus::NotApplicable
                }
                ObservationEventKind::TurnStarted => {
                    if guard.unreconciled_unknown_present || guard.safety_capacity_exhausted {
                        guard.local_target_state = ObservedTargetState::Unknown;
                        guard.active_turn_id = None;
                    } else if let Some(tid) = &turn_id {
                        if guard.completed_turns.contains(tid) {
                            guard.latch_unreconciled_unknown();
                        } else if let Some(active) = &guard.active_turn_id {
                            if active == tid {
                                guard.local_target_state = ObservedTargetState::InProgress;
                            } else {
                                // Contradictory/stale turn/started while another turn is active:
                                // latch into reconciliation-required Unknown state so a subsequent
                                // stale turn/completed cannot clear the active turn or admit a new start.
                                guard.latch_unreconciled_unknown();
                            }
                        } else {
                            guard.local_target_state = ObservedTargetState::InProgress;
                            guard.active_turn_id = Some(tid.clone());
                        }
                    } else {
                        guard.latch_unreconciled_unknown();
                    }
                    ObservedTurnStatus::InProgress
                }
                ObservationEventKind::TurnCompleted => {
                    let raw_status = params["turn"]["status"]
                        .as_str()
                        .or_else(|| params["status"].as_str())
                        .unwrap_or("completed");
                    let mapped = match raw_status {
                        "completed" => ObservedTurnStatus::Completed,
                        "interrupted" => ObservedTurnStatus::Interrupted,
                        "failed" => ObservedTurnStatus::Failed,
                        _ => ObservedTurnStatus::NotApplicable,
                    };
                    if mapped != ObservedTurnStatus::NotApplicable {
                        if let Some(tid) = &turn_id {
                            guard.record_completed_turn(tid);
                        }
                    }
                    let matches_active = guard.active_turn_id.is_some()
                        && turn_id.as_deref() == guard.active_turn_id.as_deref();
                    if guard.unreconciled_unknown_present || guard.safety_capacity_exhausted {
                        guard.local_target_state = ObservedTargetState::Unknown;
                        guard.active_turn_id = None;
                    } else if matches_active {
                        if mapped == ObservedTurnStatus::NotApplicable {
                            guard.latch_unreconciled_unknown();
                        } else {
                            guard.local_target_state = ObservedTargetState::Idle;
                            guard.active_turn_id = None;
                        }
                    } else if guard.active_turn_id.is_none() {
                        guard.latch_unreconciled_unknown();
                    }
                    mapped
                }
                ObservationEventKind::TurnInterrupted => {
                    if let Some(tid) = &turn_id {
                        guard.record_completed_turn(tid);
                    }
                    let matches_active = guard.active_turn_id.is_some()
                        && turn_id.as_deref() == guard.active_turn_id.as_deref();
                    if guard.unreconciled_unknown_present || guard.safety_capacity_exhausted {
                        guard.local_target_state = ObservedTargetState::Unknown;
                        guard.active_turn_id = None;
                    } else if matches_active {
                        guard.local_target_state = ObservedTargetState::Idle;
                        guard.active_turn_id = None;
                    } else if guard.active_turn_id.is_none() {
                        guard.latch_unreconciled_unknown();
                    }
                    ObservedTurnStatus::Interrupted
                }
                _ => ObservedTurnStatus::NotApplicable,
            }
        } else {
            ObservedTurnStatus::NotApplicable
        };

        let proves_new_turn = attributed
            && matches!(event_kind, ObservationEventKind::TurnStarted)
            && turn_id.is_some();
        let coverage_gaps = if attributed {
            Vec::new()
        } else {
            guard.push_coverage_gap(CoverageGapReason::UnattributedNotification);
            vec![CoverageGapReason::UnattributedNotification]
        };

        guard.push_buffered_observation(BufferedObservation {
            attribution,
            event_kind,
            native_method: method,
            correlation: ObservationCorrelation {
                request_id: None,
                thread_id: if attributed { thread_id } else { None },
                turn_id: if attributed { turn_id } else { None },
                item_id: if attributed { item_id } else { None },
                client_correlation_id: if attributed { client_corr_id } else { None },
            },
            turn_status,
            proves_new_turn,
            coverage_gaps,
        });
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
    /// [`ObservationRecord`] (stripping all `delta`, `text`, and `command` fields).
    ///
    /// Coordinates with concurrent `dispatch` callers via the central receive demultiplexer
    /// so JSON-RPC responses are routed to `rpc_responses` rather than consumed as
    /// notifications.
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
                CodexFrameClass::ControlOrLifecycle => control_frames_pumped += 1,
                CodexFrameClass::StreamingDelta => streaming_frames_pumped += 1,
            }
        }
    }

    /// Parses a server-originated approval frame (`item/commandExecution/requestApproval`
    /// or `item/fileChange/requestApproval`) into a [`CallbackRequest`], validating that
    /// `params.threadId` matches the pinned target and registering the native callback
    /// `(attachment_generation, turn_id, native_request_id)` for once-only resolution.
    ///
    /// # Errors
    ///
    /// Returns [`CodexAdapterError::InvalidAttachment`] if the frame is not a supported
    /// approval callback request or targets a foreign thread.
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
    ) -> Result<CallbackRequest, CodexAdapterError> {
        if !is_valid_id_token(callback_id, 128)
            || cancellation_token.is_empty()
            || cancellation_token.len() > 128
            || OffsetDateTime::parse(received_at, &Rfc3339).is_err()
            || OffsetDateTime::parse(deadline_at, &Rfc3339).is_err()
        {
            return Err(CodexAdapterError::InvalidAttachment(
                "invalid callback_id, cancellation_token, or RFC 3339 timestamps".to_string(),
            ));
        }
        let method = frame["method"].as_str().unwrap_or("");
        let callback_kind = match method {
            "item/commandExecution/requestApproval" => CallbackKind::CommandApproval,
            "item/fileChange/requestApproval" => CallbackKind::FilePermission,
            _ => {
                return Err(CodexAdapterError::InvalidAttachment(format!(
                    "unsupported callback method {method}"
                )))
            }
        };
        let wire_id = frame
            .get("id")
            .filter(|v| {
                v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128)
                    || v.is_i64()
                    || v.is_u64()
            })
            .cloned()
            .ok_or_else(|| {
                CodexAdapterError::InvalidAttachment("callback frame missing valid id".to_string())
            })?;
        let native_request_id = wire_id
            .as_str()
            .map(ToString::to_string)
            .or_else(|| wire_id.as_i64().map(|n| n.to_string()))
            .or_else(|| wire_id.as_u64().map(|n| n.to_string()))
            .ok_or_else(|| {
                CodexAdapterError::InvalidAttachment("callback frame missing id".to_string())
            })?;

        let frame_thread_id = frame["params"]["threadId"]
            .as_str()
            .or_else(|| frame["params"]["thread"]["id"].as_str())
            .ok_or_else(|| {
                CodexAdapterError::InvalidAttachment(
                    "callback frame missing params.threadId".to_string(),
                )
            })?;
        if frame_thread_id != self.attachment.target_identity.native_target_id {
            return Err(CodexAdapterError::InvalidAttachment(
                "callback threadId does not match pinned attachment target".to_string(),
            ));
        }

        let turn_id = frame["params"]["turnId"]
            .as_str()
            .or_else(|| frame["params"]["turn"]["id"].as_str())
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or_else(|| {
                CodexAdapterError::InvalidAttachment(
                    "callback frame missing params.turnId".to_string(),
                )
            })?
            .to_string();

        let item_id = frame["params"]["itemId"]
            .as_str()
            .or_else(|| frame["params"]["item"]["id"].as_str())
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(ToString::to_string);

        let key = NativeCallbackKey {
            attachment_generation: self.attachment.owner_generation,
            turn_id: turn_id.clone(),
            native_request_id: native_request_id.clone(),
        };

        {
            let mut guard = self.state.lock().expect("controller state mutex");
            if let Some(existing) = guard.native_callbacks.get_mut(&key) {
                // Re-registering the same native callback (even under a new local callback_id)
                // must never reset a Resolving/Resolved native request back to Pending, and if
                // a different callback_id is used for an already-registered native request,
                // mark it Resolved so duplicate resolution is refused.
                if existing.callback_id != callback_id {
                    existing.state = CallbackLifecycleState::Resolved;
                }
            } else {
                if guard.native_callbacks.len() >= MAX_TRACKED_HISTORY {
                    guard.latch_safety_capacity_exhausted();
                    return Err(CodexAdapterError::InvalidAttachment(
                        "native callback tracking table capacity exhausted".to_string(),
                    ));
                }
                let already_cancelled =
                    guard.cancelled_callback_tokens.contains(cancellation_token);
                let already_completed = guard.completed_turns.contains(&turn_id);
                guard.native_callbacks.insert(
                    key,
                    NativeCallbackEntry {
                        callback_id: callback_id.to_string(),
                        cancellation_token: cancellation_token.to_string(),
                        wire_id,
                        callback_kind,
                        item_id,
                        cancelled: already_cancelled,
                        turn_completed: already_completed,
                        state: CallbackLifecycleState::Pending,
                    },
                );
            }
        }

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
            pinned_refusal_method: format!("{method}:decline"),
        })
    }

    /// Evaluates and resolves a [`CallbackRequest`] according to `SEM-C07..SEM-C09`:
    /// - Performs an atomic `Pending -> Resolving` check-and-consume transition under
    ///   the state lock keyed by `(attachment_generation, turn_id, native_request_id)`.
    /// - Refuses callback emission on non-exclusive live-seat attachments (`exclusive_writer == false`).
    /// - Terminal states (`SEM-C08`: deadline expired with nanosecond precision,
    ///   cancelled, turn already completed on wire or context, or generation stale)
    ///   take precedence even when `handler_registered == false`, producing
    ///   `LateAnswerRejected` and performing **zero native I/O**.
    /// - Returns [`Err(CallbackResolutionError)`] if writing or flushing an authorized
    ///   callback answer fails on the transport, preserving the attempted grant decision
    ///   and whether any wire bytes were written (`native_io_performed`).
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
        let (wire_id, callback_kind, item_id) = {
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
                entry.callback_kind,
                entry.item_id.clone(),
            )
        };

        // 2. SEM-C09: absent handler never approves
        if !req.handler_registered {
            let msg = CallbackDecisionResponse {
                id: &wire_id,
                result: CallbackDecisionResult {
                    decision: "decline",
                },
            };
            let raw = serde_json::to_string(&msg).expect("serialize callback decline");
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
                        self.wait_for_peer_denial_confirmation(
                            req,
                            callback_kind,
                            item_id.as_deref(),
                        )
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
                        guard.unreconciled_unknown_present = true;
                        guard.local_target_state = ObservedTargetState::Unknown;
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
                        guard.unreconciled_unknown_present = true;
                        guard.local_target_state = ObservedTargetState::Unknown;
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

        // 3. SEM-C07: handler registered -> transmit accept/decline and surface transport failure honestly
        let presented = ctx
            .grant
            .as_ref()
            .expect("grant validated in atomic check-and-transition");
        let (decision_str, resolution) = match presented.grant.decision {
            GrantDecision::Approve => ("accept", CallbackResolution::HostApproved),
            GrantDecision::Deny => ("decline", CallbackResolution::HostDenied),
        };
        let msg = CallbackDecisionResponse {
            id: &wire_id,
            result: CallbackDecisionResult {
                decision: decision_str,
            },
        };
        let raw = serde_json::to_string(&msg).expect("serialize callback decision");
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
                    guard.unreconciled_unknown_present = true;
                    guard.local_target_state = ObservedTargetState::Unknown;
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

    /// Waits through the coordinated receive demultiplexer for a pinned `item/completed`
    /// notification (`ItemCompletedNotification`) proving that `(thread_id, turn_id, item_type, item_id)`
    /// transitioned to `status == "declined"`.
    fn wait_for_peer_denial_confirmation(
        &self,
        req: &CallbackRequest,
        callback_kind: CallbackKind,
        item_id: Option<&str>,
    ) -> (NativeAckStatus, RefusalFailureReason) {
        let Some(expected_item_id) = item_id.filter(|s| !s.is_empty()) else {
            // Without an itemId binding from the original requestApproval frame, the pinned
            // dialect cannot correlate an ItemCompletedNotification to this specific callback.
            return (
                NativeAckStatus::Unknown,
                RefusalFailureReason::LostAcknowledgement,
            );
        };
        let expected_item_type = match callback_kind {
            CallbackKind::CommandApproval => "commandExecution",
            CallbackKind::FilePermission => "fileChange",
            _ => {
                return (
                    NativeAckStatus::Unknown,
                    RefusalFailureReason::LostAcknowledgement,
                );
            }
        };
        let target_key = DeclinedItemKey {
            thread_id: self.attachment.target_identity.native_target_id.clone(),
            turn_id: req.turn_id.clone(),
            item_type: expected_item_type.to_string(),
            item_id: expected_item_id.to_string(),
        };

        let deadline = Instant::now() + self.config.rpc_timeout;
        let mut control_frames_pumped = 0usize;
        let mut streaming_frames_pumped = 0usize;
        loop {
            {
                let mut guard = self.state.lock().expect("controller state mutex");
                let now = Instant::now();
                if now >= deadline {
                    return (NativeAckStatus::Unknown, RefusalFailureReason::Timeout);
                }
                if guard.declined_items.remove(&target_key) {
                    return (NativeAckStatus::ConfirmedDenial, RefusalFailureReason::None);
                }
                if control_frames_pumped >= MAX_RPC_WAIT_FRAMES
                    || streaming_frames_pumped >= MAX_STREAMING_WAIT_FRAMES
                {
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
                    if guard_after.declined_items.remove(&target_key) {
                        return (NativeAckStatus::ConfirmedDenial, RefusalFailureReason::None);
                    }
                    continue;
                }
                guard.reader_busy = true;
            }

            let read_res = self.read_next_wire_frame(deadline);
            match self.finish_wire_read(read_res, None) {
                Ok(CodexFrameClass::ControlOrLifecycle) => control_frames_pumped += 1,
                Ok(CodexFrameClass::StreamingDelta) => streaming_frames_pumped += 1,
                Err(err) => {
                    let reason = match err.kind() {
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                            RefusalFailureReason::Timeout
                        }
                        io::ErrorKind::UnexpectedEof => RefusalFailureReason::LostAcknowledgement,
                        _ => RefusalFailureReason::Disconnect,
                    };
                    return (NativeAckStatus::Unknown, reason);
                }
            }
            let mut guard = self.state.lock().expect("controller state mutex");
            if guard.declined_items.remove(&target_key) {
                return (NativeAckStatus::ConfirmedDenial, RefusalFailureReason::None);
            }
            if control_frames_pumped >= 1 {
                return (
                    NativeAckStatus::Unknown,
                    RefusalFailureReason::LostAcknowledgement,
                );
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
