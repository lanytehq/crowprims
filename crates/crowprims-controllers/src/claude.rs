//! Feature-gated Claude Code `stream-json` stdio controller adapter (`feature = "claude-stream-json"`).
//!
//! Implements the `controllers/v0` contract for owned child `stdio://` NDJSON attachments
//! (`claude-stream-json-2.1.318`, targeting isolated
//! `claude -p --bare --input-format stream-json --output-format stream-json --verbose --replay-user-messages --strict-mcp-config --disable-slash-commands --no-session-persistence --permission-mode default --tools Bash --setting-sources "" --settings <isolated-settings.json>`),
//! verified against `2.1.318 (Claude Code)`
//! (`677a2ea7bf576cedd20e191d973914ed8a41796f53a63b1923381ddc4d5b5e7d`).
//!
//! ## Stdio Ownership & Turn-Attribution Invariants
//!
//! 1. **Owned-child headless scope only:** Refuses any non-Claude harness, non-headless seat,
//!    non-`session-api` surface, non-`stdio` transport, non-exclusive writer (`exclusive_writer == false`),
//!    non-`owned-child-stdio` endpoint, or `shared_daemon_opt_in == true`.
//! 2. **Strict `session_id` vs `turn_id` separation:** `session_id` is the session target
//!    identity (`attachment.target_identity.native_target_id`), never a turn identifier. Any frame
//!    carrying a mismatched `session_id` is rejected as `SessionScopedUnattributed` with a
//!    `CoverageGap` observation and latches `ObservedTargetState::Unknown`.
//! 3. **Caller-UUID turn correlation, `command_lifecycle:started` turn-start binding, and prompt digest verification:**
//!    - `start-turn` writes `{"type":"user","uuid":"<caller_uuid>","message":{"role":"user","content":"..."}}`
//!      where `<caller_uuid>` is `NarrowInput.client_correlation_id`.
//!    - `command_lifecycle` with `state == "queued"` records transport queueing only (`proves_new_turn: false`).
//!    - `ObservationEventKind::TurnStarted` (`proves_new_turn: true`) is bound strictly to
//!      `{"type":"command_lifecycle","command_uuid":"<caller_uuid>","state":"started"}` after the
//!      replayed `{"type":"user","uuid":"<caller_uuid>","isReplay":true}` frame passes the SHA-256
//!      `content_sha256` check.
//!    - Terminal `{"type":"result"}` frames must match the pinned `session_id`, the active
//!      verified `<caller_uuid>` (`user_message_uuid == <caller_uuid>`), and one of the qualified
//!      typed `(subtype, is_error, terminal_reason)` triples (`("success", false, "completed")` or
//!      `("error_during_execution", true, "aborted_streaming")`) before retiring the turn or
//!      transitioning the target state to `Idle`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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
use crate::ws_uds::sha256_hex;

/// Pinned adapter ID for Claude Code `stream-json` over owned `stdio://`.
pub const CLAUDE_STREAM_JSON_ADAPTER_ID: &str = "claude-code-stream-json-stdio";
/// Pinned dialect ID for Claude Code `stream-json` (`2.1.318`).
pub const CLAUDE_STREAM_JSON_DIALECT_PIN: &str = "claude-stream-json-2.1.318";
/// Pinned runtime version for Claude Code `stream-json`.
pub const CLAUDE_STREAM_JSON_RUNTIME_VERSION: &str = "2.1.318 (Claude Code)";
/// Pinned binary SHA-256 for `2.1.318 (Claude Code)` (`darwin-arm64`).
pub const CLAUDE_STREAM_JSON_BINARY_SHA256: &str =
    "677a2ea7bf576cedd20e191d973914ed8a41796f53a63b1923381ddc4d5b5e7d";
/// Pinned refusal method token for `control_request` (`subtype: "can_use_tool"`).
pub const CLAUDE_STREAM_JSON_PINNED_REFUSAL_METHOD: &str = "control_response:can_use_tool:deny";

/// Maximum content-free observations buffered in memory waiting for caller drainage.
pub const MAX_BUFFERED_OBSERVATIONS: usize = 256;
/// Maximum pending callbacks buffered in memory waiting for host resolution.
pub const MAX_PENDING_CALLBACKS: usize = 64;
/// Maximum non-streaming NDJSON frames pumped while waiting for turn progression.
pub const MAX_STDIO_WAIT_FRAMES: usize = 256;
/// Hard ceiling on total NDJSON frames (including streaming deltas) pumped in a single wait call.
pub const MAX_TOTAL_TURN_FRAMES: usize = 16_384;
/// Maximum bytes permitted in a single NDJSON stdout line (`1 MiB`).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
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
const MAX_BOUNDED_TIMEOUT: Duration = Duration::from_secs(86_400);

fn clamp_timeout(timeout: Duration) -> Duration {
    timeout.min(MAX_BOUNDED_TIMEOUT)
}

fn deadline_after(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(clamp_timeout(timeout))
        .unwrap_or_else(Instant::now)
}

/// Errors returned when constructing or operating a [`ClaudeControllerClient`].
#[derive(Debug, Error)]
pub enum ClaudeAdapterError {
    /// Attachment violates structural `attachment-handle/v0` or owned `stdio://` constraints.
    #[error("invalid attachment handle: {0}")]
    InvalidAttachment(String),
    /// Transport I/O failed.
    #[error("transport I/O failed: {0}")]
    TransportIo(#[from] io::Error),
}

/// Typed transport failure when emitting a callback answer over `stdio` (`SEM-C07..SEM-C09`).
#[derive(Debug, Error)]
#[error(
    "callback resolution transport failure (native_io_performed={native_io_performed}): {source}"
)]
pub struct CallbackResolutionError {
    /// Identifier of the callback request that failed to transmit.
    pub callback_id: String,
    /// Native `control_request.request_id` of the callback.
    pub native_request_id: String,
    /// Attempted host grant decision (`Some(Approve | Deny)` for registered handler, `None` for absent handler).
    pub attempted_decision: Option<GrantDecision>,
    /// Validated host authorization grant (if `handler_registered == true`).
    pub grant: Option<CallbackAuthorizationGrant>,
    /// `true` if one or more bytes were written to `stdin` before the write/flush failed.
    pub native_io_performed: bool,
    /// Underlying transport I/O error.
    #[source]
    pub source: io::Error,
}

/// Host-supplied configuration for [`ClaudeControllerClient`].
#[derive(Debug, Clone)]
pub struct ClaudeClientConfig {
    /// Explicit host opt-in to experimental protocol surfaces.
    pub allow_experimental: bool,
    /// Categorical adapter confidence assessed by the host (`NeverQualified` by default).
    pub adapter_confidence: AgentAdapterConfidence,
    /// Current attachment owner generation known to the host.
    pub current_attachment_generation: u64,
    /// Per-operation timeout for NDJSON turn progression and interrupt responses.
    pub rpc_timeout: Duration,
    /// Host-policy lifetime window for incoming `can_use_tool` callback requests (`30s` by default).
    pub callback_ttl: Duration,
    /// Whether the supervising host has registered an interactive callback handler (`SEM-C08`/`SEM-C09`).
    pub callback_handler_registered: bool,
    /// Optional runtime-measured SHA-256 digest of the `claude` executable (runtime drift check).
    pub measured_runtime_executable_sha256: Option<String>,
}

impl Default for ClaudeClientConfig {
    fn default() -> Self {
        Self {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 1,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            callback_handler_registered: false,
            measured_runtime_executable_sha256: None,
        }
    }
}

impl ClaudeClientConfig {
    /// Streams and records the SHA-256 digest of the canonical `claude` executable at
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

/// Validates that an [`AttachmentHandle`] satisfies all structural and policy requirements
/// for the Claude Code `stream-json` owned-stdio adapter (`claude-code-stream-json-stdio`).
///
/// # Errors
///
/// Returns [`ClaudeAdapterError::InvalidAttachment`] if any structural or owned-stdio constraint is violated.
pub fn validate_claude_attachment(attachment: &AttachmentHandle) -> Result<(), ClaudeAdapterError> {
    if attachment.contract != "crowprims/controllers/attachment-handle/v0" {
        return Err(ClaudeAdapterError::InvalidAttachment(format!(
            "unsupported attachment contract: {}",
            attachment.contract
        )));
    }
    if attachment.attachment_id.trim().is_empty() {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "attachment_id must not be empty".to_string(),
        ));
    }
    if attachment.owner_generation == 0 {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "owner_generation must be >= 1".to_string(),
        ));
    }
    if attachment.policy_handle.trim().is_empty() || attachment.credentials_handle.trim().is_empty()
    {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "policy_handle and credentials_handle must be non-empty".to_string(),
        ));
    }
    if attachment.harness != HarnessKind::Claude {
        return Err(ClaudeAdapterError::InvalidAttachment(format!(
            "claude adapter requires harness=claude-code, got {:?}",
            attachment.harness
        )));
    }
    if attachment.seat_class != AgentSeatClass::Headless {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter only supports headless owned-child attachments (seat_class=headless)"
                .to_string(),
        ));
    }
    if attachment.control_surface != AgentControlSurface::SessionApi {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter requires control_surface=session-api".to_string(),
        ));
    }
    if attachment.transport != AgentTransport::Stdio {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter requires transport=stdio".to_string(),
        ));
    }
    if !attachment.exclusive_writer {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter requires exclusive_writer=true (owned single-writer child only)"
                .to_string(),
        ));
    }
    if attachment.endpoint.kind != EndpointKind::OwnedChildStdio {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter requires endpoint.kind=owned-child-stdio".to_string(),
        ));
    }
    if attachment.endpoint.shared_daemon_opt_in {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter refuses shared_daemon_opt_in=true (shared or live sessions are out of scope)"
                .to_string(),
        ));
    }
    if !attachment.endpoint.locator_handle.starts_with("stdio:")
        || attachment.endpoint.locator_handle.len() <= "stdio:".len()
    {
        return Err(ClaudeAdapterError::InvalidAttachment(format!(
            "endpoint.locator_handle must be an opaque 'stdio:<handle>' identifier, got {:?}",
            attachment.endpoint.locator_handle
        )));
    }
    if attachment.target_identity.target_kind != TargetKind::Session
        || !attachment.target_identity.single_target_pinned
        || attachment
            .target_identity
            .native_target_id
            .trim()
            .is_empty()
    {
        return Err(ClaudeAdapterError::InvalidAttachment(
            "claude adapter requires target_identity.target_kind=session with single_target_pinned=true and non-empty native_target_id"
                .to_string(),
        ));
    }
    Ok(())
}

/// Builds the `crowprims/controllers/capability-report/v0` descriptor for a Claude Code `stream-json` attachment.
///
/// # Errors
///
/// Returns [`ClaudeAdapterError::InvalidAttachment`] if `attachment` fails validation.
pub fn build_capability_report(
    attachment: &AttachmentHandle,
    adapter_confidence: AgentAdapterConfidence,
    measured_runtime_sha256: Option<&str>,
) -> Result<CapabilityReport, ClaudeAdapterError> {
    validate_claude_attachment(attachment)?;
    if let Some(sha) = measured_runtime_sha256 {
        if !crate::ws_uds::is_valid_sha256_hex(sha) {
            return Err(ClaudeAdapterError::InvalidAttachment(
                "measured_runtime_executable_sha256 must be 64 lowercase hex characters"
                    .to_string(),
            ));
        }
    }
    let runtime_sha = measured_runtime_sha256.unwrap_or(CLAUDE_STREAM_JSON_BINARY_SHA256);
    let confidence = if runtime_sha == CLAUDE_STREAM_JSON_BINARY_SHA256 {
        adapter_confidence
    } else {
        AgentAdapterConfidence::DriftOrStale
    };
    Ok(CapabilityReport {
        contract: "crowprims/controllers/capability-report/v0".to_string(),
        adapter_id: CLAUDE_STREAM_JSON_ADAPTER_ID.to_string(),
        adapter_revision: env!("CARGO_PKG_VERSION").to_string(),
        harness: HarnessKind::Claude,
        protocol_pin: CLAUDE_STREAM_JSON_DIALECT_PIN.to_string(),
        runtime_version_pin: CLAUDE_STREAM_JSON_RUNTIME_VERSION.to_string(),
        runtime_executable_sha256: runtime_sha.to_string(),
        seat_class: attachment.seat_class,
        control_surface: attachment.control_surface,
        transport: attachment.transport,
        adapter_confidence: confidence,
        surface_stability: SurfaceStability::Stable,
        exposed_action_classes: vec![3, 4],
        correlation_semantics: CorrelationSemantics {
            envelope_kind: EnvelopeKind::ClaudeStreamJson,
            server_side_deduplication: false,
            requires_list_reconciliation: false,
            turn_completion_signal: "result".to_string(),
        },
        operations: CapabilityOperations {
            start_turn: OperationDescriptor {
                supported: true,
                native_method: Some("stream-json:user".to_string()),
                surface_stability: SurfaceStability::Stable,
                confidence,
            },
            queue_turn: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::Unknown,
            },
            modify_in_progress_turn: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::Unknown,
            },
            interrupt: OperationDescriptor {
                supported: true,
                native_method: Some("control_request:interrupt".to_string()),
                surface_stability: SurfaceStability::Stable,
                confidence,
            },
            reconcile_target_state: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::Unknown,
            },
            rejoin_owned_attachment: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::Unknown,
            },
        },
    })
}

#[derive(Debug)]
enum StdioItem {
    Line(String),
    FrameTooLarge,
    Eof,
    Error(io::Error),
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<(String, bool)>> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok([]) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(b) => b,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let line_slice = &available[..pos];
            let effective_len = if buf.is_empty() && line_slice.last() == Some(&b'\r') {
                line_slice.len().saturating_sub(1)
            } else if !buf.is_empty() && line_slice.is_empty() && buf.last() == Some(&b'\r') {
                buf.len().saturating_sub(1)
            } else if line_slice.last() == Some(&b'\r') {
                buf.len() + line_slice.len() - 1
            } else {
                buf.len() + line_slice.len()
            };
            if effective_len > max_bytes {
                reader.consume(pos + 1);
                return Ok(Some((String::new(), true)));
            }
            buf.extend_from_slice(line_slice);
            reader.consume(pos + 1);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            reader.consume(len);
            return Ok(Some((String::new(), true)));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let s = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some((s, false)))
}

#[derive(Debug, Clone)]
struct TrackedClaudeCallback {
    request: CallbackRequest,
    deadline_instant: Instant,
    deadline_utc: OffsetDateTime,
    tool_use_id: String,
    original_tool_input: Value,
    cancelled: bool,
    turn_completed: bool,
    turn_completed_atomic: Arc<AtomicBool>,
    resolved: bool,
}

#[derive(Clone, Copy)]
struct CallbackWriteFence<'a> {
    callback_id: &'a str,
    deadline: (Instant, OffsetDateTime),
    turn_completed: &'a AtomicBool,
    forbid_when_unknown: bool,
}

enum WriteReject {
    GenerationStale,
    CallbackCancelled,
    TurnCompleted,
    CallbackExpired(String),
    UnknownLatched,
    Io(io::Error, bool),
}

struct CountingWriter<W> {
    inner: W,
    corrupted: bool,
    active_generation: u64,
    cancelled_callback_ids: BTreeSet<String>,
    unknown_latched: Arc<AtomicBool>,
    #[cfg(test)]
    post_serialize_pre_write_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl<W: Write> CountingWriter<W> {
    fn check_fences(
        &self,
        expected_generation: u64,
        cb_fence: Option<&CallbackWriteFence<'_>>,
    ) -> Result<String, WriteReject> {
        if self.active_generation != expected_generation {
            return Err(WriteReject::GenerationStale);
        }
        let now_inst = Instant::now();
        let now_dt = OffsetDateTime::now_utc();
        let presented_at = now_dt
            .format(&Rfc3339)
            .unwrap_or_else(|_| "2026-11-06T00:00:00Z".to_string());
        if let Some(fence) = cb_fence {
            if self.cancelled_callback_ids.contains(fence.callback_id) {
                return Err(WriteReject::CallbackCancelled);
            }
            if fence.turn_completed.load(Ordering::SeqCst) {
                return Err(WriteReject::TurnCompleted);
            }
            let (dl_inst, dl_utc) = fence.deadline;
            if now_inst >= dl_inst || now_dt > dl_utc {
                return Err(WriteReject::CallbackExpired(presented_at));
            }
            if fence.forbid_when_unknown && self.unknown_latched.load(Ordering::SeqCst) {
                return Err(WriteReject::UnknownLatched);
            }
        }
        Ok(presented_at)
    }

    fn write_json_line_fenced(
        &mut self,
        value: &Value,
        expected_generation: u64,
        cb_fence: Option<CallbackWriteFence<'_>>,
    ) -> Result<String, WriteReject> {
        if self.corrupted {
            return Err(WriteReject::Io(
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "outbound NDJSON stream corrupted by prior partial write",
                ),
                false,
            ));
        }
        let _ = self.check_fences(expected_generation, cb_fence.as_ref())?;

        let mut bytes = serde_json::to_vec(value)
            .map_err(|e| WriteReject::Io(io::Error::new(io::ErrorKind::InvalidData, e), false))?;
        bytes.push(b'\n');

        #[cfg(test)]
        if let Some(hook) = self.post_serialize_pre_write_hook.take() {
            hook();
        }

        // Revalidate generation, cancellation, turn completion, deadline, and Unknown latch
        // immediately before the first `write` so concurrent frame arrivals during JSON
        // serialization can never emit post-deadline, post-completion, or post-Unknown bytes (`SEM-C08`).
        let presented_at = self.check_fences(expected_generation, cb_fence.as_ref())?;

        self.write_raw_bytes(&bytes)
            .map(|()| presented_at)
            .map_err(|(err, io_performed)| WriteReject::Io(err, io_performed))
    }

    fn write_raw_bytes(&mut self, bytes: &[u8]) -> Result<(), (io::Error, bool)> {
        if self.corrupted {
            return Err((
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "outbound NDJSON stream corrupted by prior partial write",
                ),
                false,
            ));
        }
        let mut io_performed = false;
        let mut buf: &[u8] = bytes;
        while !buf.is_empty() {
            match self.inner.write(buf) {
                Ok(0) => {
                    if io_performed {
                        self.corrupted = true;
                    }
                    return Err((
                        io::Error::new(io::ErrorKind::WriteZero, "failed to write frame bytes"),
                        io_performed,
                    ));
                }
                Ok(n) => {
                    io_performed = true;
                    buf = &buf[n..];
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if io_performed {
                        self.corrupted = true;
                    }
                    return Err((e, io_performed));
                }
            }
        }
        if let Err(e) = self.inner.flush() {
            return Err((e, io_performed));
        }
        Ok(())
    }
}

#[allow(clippy::struct_excessive_bools)]
struct ClientState {
    local_target_state: ObservedTargetState,
    current_attachment_generation: u64,
    /// Active caller-supplied `user.uuid` (`client_correlation_id`) for the in-flight turn.
    active_turn_id: Option<String>,
    /// Active `NarrowInput.content_sha256` for the in-flight turn.
    active_prompt_content_sha256: Option<String>,
    /// Set when `command_lifecycle` with `state == "started"` and `command_uuid == active_turn_id` is observed.
    command_started_seen: bool,
    /// Set when `user` with `isReplay == true`, `uuid == active_turn_id`, and matching `content_sha256` is observed.
    replay_user_verified: bool,
    /// Set once `TurnStarted` has been emitted for the active turn (`command_started_seen` + replay check).
    turn_started_emitted: bool,
    /// Verified API message IDs (`msg_...`) observed on `assistant`/`stream_event` frames during the active turn.
    verified_api_message_ids: BTreeSet<String>,
    /// Outstanding absent-handler refusal `tool_use_id -> callback_id` bindings awaiting post-send `tool_result` denial confirmation.
    pending_absent_refusal_by_tool_use_id: BTreeMap<String, String>,
    /// Outstanding registered-handler `Deny` `tool_use_id`s awaiting post-send `tool_result` denial confirmation.
    pending_registered_denial_tool_use_ids: BTreeSet<String>,
    /// Callback IDs whose bound post-send `tool_result` denial (`is_error == true` + `tool_result_meta` `reject`) was confirmed and awaits single-use consumption.
    confirmed_denial_callbacks: BTreeSet<String>,
    /// Outstanding in-flight `control_request` IDs awaiting a post-send `control_response` (single-use binding).
    pending_control_requests: BTreeSet<String>,
    /// Historical `control_request` IDs already issued on this attachment (prevents request-ID reuse).
    consumed_control_requests: BTreeSet<String>,
    /// Callback `request_id`s for which we sent a `c2s` `control_response` and may receive one `s2c` echo.
    pending_callback_response_echoes: BTreeSet<String>,
    /// Control request IDs whose bound `control_response` (`subtype == "success"`) has been observed on stdout and awaits consumption.
    acknowledged_control_requests: BTreeSet<String>,
    /// Most recently completed turn UUID (used to validate trailing `command_lifecycle:completed|cancelled`).
    last_completed_turn_id: Option<String>,
    /// Historical completed turn UUIDs and API message IDs.
    completed_turn_ids: BTreeSet<String>,
    /// Latched true once stdout EOF / reader disconnect has been observed and recorded.
    eof_latched: bool,
    /// Latched true when any unattributed/foreign frame, digest mismatch, or unexpected EOF occurs.
    unreconciled_unknown_present: bool,
    /// Latched true when any bounded tracking set or buffer hits capacity (`SEM-C03`).
    safety_capacity_exhausted: bool,
    /// Lock-free process-lifetime mirror of `unreconciled_unknown_present || safety_capacity_exhausted`
    /// visible to [`CountingWriter::write_json_line_fenced`] without inverting `writer -> state`.
    unknown_latched_atomic: Arc<AtomicBool>,
    next_seq: u64,
    requests_issued: usize,
    observations_recorded: usize,
    consumed_claims: BTreeSet<String>,
    consumed_deliveries: BTreeSet<String>,
    consumed_callback_grants: BTreeSet<String>,
    seen_callback_ids: BTreeSet<String>,
    pending_callbacks: BTreeMap<String, CallbackRequest>,
    tracked_callbacks: BTreeMap<String, TrackedClaudeCallback>,
    observations: VecDeque<ObservationRecord>,
    coverage_gaps: Vec<CoverageGapReason>,
    exported_outcomes: VecDeque<ExportedOutcomeRecord>,
    exported_callbacks: VecDeque<ExportedCallbackRecord>,
    exported_observations: VecDeque<ExportedObservationEvent>,
}

impl ClientState {
    fn new(current_attachment_generation: u64, unknown_latched_atomic: Arc<AtomicBool>) -> Self {
        Self {
            local_target_state: ObservedTargetState::Idle,
            current_attachment_generation,
            active_turn_id: None,
            active_prompt_content_sha256: None,
            command_started_seen: false,
            replay_user_verified: false,
            turn_started_emitted: false,
            verified_api_message_ids: BTreeSet::new(),
            pending_absent_refusal_by_tool_use_id: BTreeMap::new(),
            pending_registered_denial_tool_use_ids: BTreeSet::new(),
            confirmed_denial_callbacks: BTreeSet::new(),
            pending_control_requests: BTreeSet::new(),
            consumed_control_requests: BTreeSet::new(),
            pending_callback_response_echoes: BTreeSet::new(),
            acknowledged_control_requests: BTreeSet::new(),
            last_completed_turn_id: None,
            completed_turn_ids: BTreeSet::new(),
            eof_latched: false,
            unreconciled_unknown_present: false,
            safety_capacity_exhausted: false,
            unknown_latched_atomic,
            next_seq: 0,
            requests_issued: 0,
            observations_recorded: 0,
            consumed_claims: BTreeSet::new(),
            consumed_deliveries: BTreeSet::new(),
            consumed_callback_grants: BTreeSet::new(),
            seen_callback_ids: BTreeSet::new(),
            pending_callbacks: BTreeMap::new(),
            tracked_callbacks: BTreeMap::new(),
            observations: VecDeque::new(),
            coverage_gaps: Vec::new(),
            exported_outcomes: VecDeque::new(),
            exported_callbacks: VecDeque::new(),
            exported_observations: VecDeque::new(),
        }
    }

    fn latch_unknown(&mut self) {
        self.unreconciled_unknown_present = true;
        self.local_target_state = ObservedTargetState::Unknown;
        self.unknown_latched_atomic.store(true, Ordering::SeqCst);
    }

    fn latch_capacity_exhausted(&mut self) {
        self.safety_capacity_exhausted = true;
        self.unreconciled_unknown_present = true;
        self.local_target_state = ObservedTargetState::Unknown;
        self.unknown_latched_atomic.store(true, Ordering::SeqCst);
    }

    fn clear_active_turn(&mut self) {
        self.active_turn_id = None;
        self.active_prompt_content_sha256 = None;
        self.command_started_seen = false;
        self.replay_user_verified = false;
        self.turn_started_emitted = false;
        self.verified_api_message_ids.clear();
        self.pending_callback_response_echoes.clear();
        self.pending_absent_refusal_by_tool_use_id.clear();
        self.pending_registered_denial_tool_use_ids.clear();
        self.confirmed_denial_callbacks.clear();
        for tracked in self.tracked_callbacks.values_mut() {
            tracked.original_tool_input = Value::Null;
        }
    }

    fn record_coverage_gap(&mut self, gap: CoverageGapReason) {
        if !self.coverage_gaps.contains(&gap) {
            if self.coverage_gaps.len() >= MAX_EXPORTED_COVERAGE_GAPS {
                self.coverage_gaps.remove(0);
            }
            self.coverage_gaps.push(gap);
        }
    }

    fn push_exported_outcome(&mut self, record: ExportedOutcomeRecord) {
        if self.exported_outcomes.len() >= MAX_EXPORTED_OUTCOMES {
            self.exported_outcomes.pop_front();
        }
        self.exported_outcomes.push_back(record);
    }

    fn push_exported_callback(&mut self, record: ExportedCallbackRecord) {
        if self.exported_callbacks.len() >= MAX_EXPORTED_CALLBACKS {
            self.exported_callbacks.pop_front();
        }
        self.exported_callbacks.push_back(record);
    }

    fn push_observation(&mut self, obs: ObservationRecord) {
        self.observations_recorded += 1;
        if self.observations.len() >= MAX_BUFFERED_OBSERVATIONS {
            self.observations.pop_front();
            self.latch_capacity_exhausted();
            self.record_coverage_gap(CoverageGapReason::DroppedFrames);
        }
        if self.exported_observations.len() >= MAX_EXPORTED_OBSERVATIONS {
            self.exported_observations.pop_front();
        }
        self.exported_observations
            .push_back(ExportedObservationEvent {
                sequence: obs.sequence,
                attribution: obs.attribution,
                event_kind: obs.event_kind,
                native_method: obs.native_method.clone(),
                thread_id: obs.correlation.thread_id.clone(),
                turn_id: obs.correlation.turn_id.clone(),
                proves_new_turn: obs.proves_new_turn,
            });
        self.observations.push_back(obs);
    }
}

/// Claude Code `stream-json` owned-stdio controller client (`claude-code-stream-json-stdio`).
pub struct ClaudeControllerClient<W: Write + Send + 'static> {
    attachment: AttachmentHandle,
    capability_report: CapabilityReport,
    config: ClaudeClientConfig,
    reader_stop: Arc<AtomicBool>,
    reader_handle: Mutex<Option<JoinHandle<()>>>,
    dispatch_lock: Mutex<()>,
    writer: Arc<Mutex<CountingWriter<W>>>,
    rx: Mutex<Option<mpsc::Receiver<StdioItem>>>,
    state: Mutex<ClientState>,
    #[cfg(test)]
    pre_writer_acquire_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl<W: Write + Send + 'static> Drop for ClaudeControllerClient<W> {
    fn drop(&mut self) {
        self.reader_stop.store(true, Ordering::SeqCst);
        if let Ok(mut rx_guard) = self.rx.lock() {
            let _ = rx_guard.take();
        }
    }
}

impl<W: Write + Send + 'static> ClaudeControllerClient<W> {
    /// Creates a new [`ClaudeControllerClient`] bound to an owned child's `stdout` reader and `stdin` writer.
    ///
    /// Spawns a bounded background reader thread (`mpsc::sync_channel(64)`) so a silent child
    /// never blocks the caller thread past `config.rpc_timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`ClaudeAdapterError::InvalidAttachment`] if `attachment` or `config` is invalid.
    pub fn from_stdio_streams<R>(
        attachment: AttachmentHandle,
        config: ClaudeClientConfig,
        mut reader: R,
        writer: W,
    ) -> Result<Self, ClaudeAdapterError>
    where
        R: BufRead + Send + 'static,
    {
        validate_claude_attachment(&attachment)?;
        if config.current_attachment_generation != attachment.owner_generation {
            return Err(ClaudeAdapterError::InvalidAttachment(format!(
                "config.current_attachment_generation ({}) does not match attachment.owner_generation ({})",
                config.current_attachment_generation, attachment.owner_generation
            )));
        }
        let capability_report = build_capability_report(
            &attachment,
            config.adapter_confidence,
            config.measured_runtime_executable_sha256.as_deref(),
        )?;
        let reader_stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&reader_stop);
        let (tx, rx) = mpsc::sync_channel(64);
        let handle = std::thread::Builder::new()
            .name("claude-stdio-reader".to_string())
            .spawn(move || loop {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                match read_bounded_line(&mut reader, MAX_FRAME_BYTES) {
                    Ok(None) => {
                        let _ = tx.send(StdioItem::Eof);
                        break;
                    }
                    Ok(Some((_, true))) => {
                        let _ = tx.send(StdioItem::FrameTooLarge);
                        break;
                    }
                    Ok(Some((line, false))) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        if tx.send(StdioItem::Line(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(StdioItem::Error(e));
                        break;
                    }
                }
            })
            .map_err(ClaudeAdapterError::TransportIo)?;

        let init_gen = config.current_attachment_generation;
        let unknown_latched = Arc::new(AtomicBool::new(false));
        Ok(Self {
            attachment,
            capability_report,
            config,
            reader_stop,
            reader_handle: Mutex::new(Some(handle)),
            dispatch_lock: Mutex::new(()),
            writer: Arc::new(Mutex::new(CountingWriter {
                inner: writer,
                corrupted: false,
                active_generation: init_gen,
                cancelled_callback_ids: BTreeSet::new(),
                unknown_latched: Arc::clone(&unknown_latched),
                #[cfg(test)]
                post_serialize_pre_write_hook: None,
            })),
            rx: Mutex::new(Some(rx)),
            state: Mutex::new(ClientState::new(init_gen, unknown_latched)),
            #[cfg(test)]
            pre_writer_acquire_hook: Mutex::new(None),
        })
    }

    #[cfg(test)]
    fn run_pre_writer_acquire_hook(&self) {
        let hook = self
            .pre_writer_acquire_hook
            .lock()
            .expect("hook lock poisoned")
            .take();
        if let Some(f) = hook {
            f();
        }
    }

    /// Returns `true` if the background stdio reader thread has exited cleanly.
    ///
    /// # Panics
    ///
    /// Panics only if the internal reader-handle mutex is poisoned.
    #[must_use]
    pub fn is_reader_thread_finished(&self) -> bool {
        self.reader_handle
            .lock()
            .expect("reader_handle lock poisoned")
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
    /// Panics only if the internal reader-handle mutex is poisoned.
    pub fn join_reader_thread(&self) -> std::thread::Result<()> {
        self.reader_stop.store(true, Ordering::SeqCst);
        drop(self.rx.lock().expect("rx lock poisoned").take());
        let handle = self
            .reader_handle
            .lock()
            .expect("reader_handle lock poisoned")
            .take();
        if let Some(h) = handle {
            h.join()?;
        }
        Ok(())
    }

    /// Returns the validated [`AttachmentHandle`].
    pub fn attachment(&self) -> &AttachmentHandle {
        &self.attachment
    }

    /// Returns the [`CapabilityReport`] for this attachment.
    pub fn capability_report(&self) -> &CapabilityReport {
        &self.capability_report
    }

    /// Updates the current attachment owner generation known to the host (`SEM-C08` stale generation check).
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn set_current_attachment_generation(&self, generation: u64) {
        let mut writer = self.writer.lock().expect("writer lock poisoned");
        let mut st = self.state.lock().expect("state lock poisoned");
        st.current_attachment_generation = generation;
        writer.active_generation = generation;
    }

    /// Cancels a pending callback by its `cancellation_token` (`SEM-C08`).
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn cancel_callback(&self, cancellation_token: &str) -> bool {
        let mut writer = self.writer.lock().expect("writer lock poisoned");
        let mut st = self.state.lock().expect("state lock poisoned");
        let mut found = None;
        for (cb_id, tracked) in &mut st.tracked_callbacks {
            if tracked.request.cancellation_token == cancellation_token
                && !tracked.resolved
                && !tracked.cancelled
            {
                tracked.cancelled = true;
                found = Some(cb_id.clone());
                break;
            }
        }
        if let Some(cb_id) = found {
            writer.cancelled_callback_ids.insert(cb_id.clone());
            if let Some(tracked) = st.tracked_callbacks.get_mut(&cb_id) {
                tracked.original_tool_input = Value::Null;
            }
            st.pending_callbacks.remove(&cb_id);
            true
        } else {
            false
        }
    }

    fn queue_immediate_refusal(
        &self,
        st: &ClientState,
        deferred_writes: &mut Vec<Value>,
        req_id: &str,
        message: &str,
    ) {
        if st.current_attachment_generation != self.attachment.owner_generation {
            return;
        }
        deferred_writes.push(serde_json::json!({
            "type": "control_response",
            "response": {
                "subtype": "success",
                "request_id": req_id,
                "response": {
                    "behavior": "deny",
                    "message": message
                }
            }
        }));
    }

    fn queue_control_error(
        &self,
        st: &ClientState,
        deferred_writes: &mut Vec<Value>,
        req_id: &str,
        error_msg: &str,
    ) {
        if st.current_attachment_generation != self.attachment.owner_generation {
            return;
        }
        deferred_writes.push(serde_json::json!({
            "type": "control_response",
            "response": {
                "subtype": "error",
                "request_id": req_id,
                "error": error_msg
            }
        }));
    }

    fn flush_deferred_writes(&self, deferred_writes: Vec<Value>) {
        for frame_to_send in deferred_writes {
            let mut writer = self.writer.lock().expect("writer lock poisoned");
            {
                let st = self.state.lock().expect("state lock poisoned");
                if st.current_attachment_generation != self.attachment.owner_generation {
                    break;
                }
            }
            if matches!(
                writer.write_json_line_fenced(
                    &frame_to_send,
                    self.attachment.owner_generation,
                    None,
                ),
                Err(WriteReject::GenerationStale)
            ) {
                break;
            }
        }
    }

    fn emit_coverage_gap_observation(&self, st: &mut ClientState, native_method: &str) {
        st.next_seq += 1;
        let seq = st.next_seq;
        let gaps = if st.coverage_gaps.is_empty() {
            vec![CoverageGapReason::UnattributedNotification]
        } else {
            st.coverage_gaps.clone()
        };
        let obs = ObservationRecord {
            contract: "crowprims/controllers/observation-record/v0".to_string(),
            observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
            attachment_id: self.attachment.attachment_id.clone(),
            attachment_generation: self.attachment.owner_generation,
            sequence: seq,
            observed_at: now_rfc3339(),
            attribution: EventAttribution::SessionScopedUnattributed,
            event_kind: ObservationEventKind::CoverageGap,
            native_method: native_method.to_string(),
            correlation: ObservationCorrelation {
                request_id: None,
                thread_id: None,
                turn_id: None,
                item_id: None,
                client_correlation_id: None,
            },
            turn_status: ObservedTurnStatus::NotApplicable,
            proves_new_turn: false,
            content_retained: false,
            coverage_gaps: gaps,
        };
        st.push_observation(obs);
    }

    fn latch_unattributed_locked(&self, st: &mut ClientState, native_method: &str) {
        st.latch_unknown();
        st.clear_active_turn();
        st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
        self.emit_coverage_gap_observation(st, native_method);
    }

    fn maybe_emit_turn_started(&self, st: &mut ClientState) {
        if st.turn_started_emitted || !st.command_started_seen || !st.replay_user_verified {
            return;
        }
        let Some(turn_id) = st.active_turn_id.clone() else {
            return;
        };
        st.turn_started_emitted = true;
        st.local_target_state = ObservedTargetState::InProgress;
        st.next_seq += 1;
        let seq = st.next_seq;
        let pinned_sid = self.attachment.target_identity.native_target_id.clone();
        let obs = ObservationRecord {
            contract: "crowprims/controllers/observation-record/v0".to_string(),
            observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
            attachment_id: self.attachment.attachment_id.clone(),
            attachment_generation: self.attachment.owner_generation,
            sequence: seq,
            observed_at: now_rfc3339(),
            attribution: EventAttribution::Attributed,
            event_kind: ObservationEventKind::TurnStarted,
            native_method: "command_lifecycle:started".to_string(),
            correlation: ObservationCorrelation {
                request_id: None,
                thread_id: Some(pinned_sid),
                turn_id: Some(turn_id.clone()),
                item_id: None,
                client_correlation_id: Some(turn_id),
            },
            turn_status: ObservedTurnStatus::InProgress,
            proves_new_turn: true,
            content_retained: false,
            coverage_gaps: Vec::new(),
        };
        st.push_observation(obs);
    }

    #[allow(clippy::too_many_lines)]
    fn handle_frame(&self, st: &mut ClientState, frame: &Value, deferred_writes: &mut Vec<Value>) {
        let Some(frame_type) = frame.get("type").and_then(Value::as_str) else {
            st.latch_unknown();
            st.clear_active_turn();
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            self.emit_coverage_gap_observation(st, "stream-json:missing-type");
            return;
        };

        let pinned_sid = self.attachment.target_identity.native_target_id.as_str();
        let frame_sid = frame.get("session_id").and_then(Value::as_str);

        // `control_request` and `control_response` do not carry top-level `session_id` in 2.1.318;
        // all other server frame types MUST carry `session_id == pinned_sid`.
        let requires_session_id = !matches!(frame_type, "control_request" | "control_response");
        if requires_session_id && frame_sid != Some(pinned_sid) {
            self.latch_unattributed_locked(st, frame_type);
            return;
        }
        if !requires_session_id && frame_sid.is_some_and(|sid| sid != pinned_sid) {
            self.latch_unattributed_locked(st, frame_type);
            return;
        }

        match frame_type {
            "command_lifecycle" => {
                let state = frame.get("state").and_then(Value::as_str).unwrap_or("");
                let cmd_uuid = frame
                    .get("command_uuid")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let method_label = format!("command_lifecycle:{state}");

                if state == "completed" || state == "cancelled" {
                    let matches_active = st.active_turn_id.as_deref() == Some(cmd_uuid);
                    let matches_last = st.last_completed_turn_id.as_deref() == Some(cmd_uuid);
                    if cmd_uuid.is_empty() || (!matches_active && !matches_last) {
                        self.latch_unattributed_locked(st, &method_label);
                    }
                    return;
                }

                let Some(active_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_locked(st, &method_label);
                    return;
                };
                if cmd_uuid.is_empty()
                    || cmd_uuid != active_id
                    || st.completed_turn_ids.contains(cmd_uuid)
                {
                    self.latch_unattributed_locked(st, &method_label);
                    return;
                }

                match state {
                    "queued" => {
                        st.next_seq += 1;
                        let seq = st.next_seq;
                        let obs = ObservationRecord {
                            contract: "crowprims/controllers/observation-record/v0".to_string(),
                            observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
                            attachment_id: self.attachment.attachment_id.clone(),
                            attachment_generation: self.attachment.owner_generation,
                            sequence: seq,
                            observed_at: now_rfc3339(),
                            attribution: EventAttribution::Attributed,
                            event_kind: ObservationEventKind::QueueItemAdded,
                            native_method: "command_lifecycle:queued".to_string(),
                            correlation: ObservationCorrelation {
                                request_id: None,
                                thread_id: Some(pinned_sid.to_string()),
                                turn_id: None,
                                item_id: frame
                                    .get("uuid")
                                    .and_then(Value::as_str)
                                    .map(str::to_string),
                                client_correlation_id: Some(active_id),
                            },
                            turn_status: ObservedTurnStatus::NotApplicable,
                            proves_new_turn: false,
                            content_retained: false,
                            coverage_gaps: Vec::new(),
                        };
                        st.push_observation(obs);
                    }
                    "started" => {
                        st.command_started_seen = true;
                        st.local_target_state = ObservedTargetState::InProgress;
                        self.maybe_emit_turn_started(st);
                    }
                    _ => {
                        self.latch_unattributed_locked(st, &method_label);
                    }
                }
            }
            "system" => {
                let subtype = frame.get("subtype").and_then(Value::as_str).unwrap_or("");
                let method_label = format!("system:{subtype}");
                let Some(active_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_locked(st, &method_label);
                    return;
                };
                if let Some(u) = frame.get("user_message_uuid").and_then(Value::as_str) {
                    if u != active_id || st.completed_turn_ids.contains(u) {
                        self.latch_unattributed_locked(st, &method_label);
                        return;
                    }
                }
                if let Some(arr) = frame.get("user_message_uuids").and_then(Value::as_array) {
                    if arr.len() != 1 || arr[0].as_str() != Some(active_id.as_str()) {
                        self.latch_unattributed_locked(st, &method_label);
                        return;
                    }
                }
                if subtype == "init" {
                    st.next_seq += 1;
                    let seq = st.next_seq;
                    let obs = ObservationRecord {
                        contract: "crowprims/controllers/observation-record/v0".to_string(),
                        observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
                        attachment_id: self.attachment.attachment_id.clone(),
                        attachment_generation: self.attachment.owner_generation,
                        sequence: seq,
                        observed_at: now_rfc3339(),
                        attribution: EventAttribution::Attributed,
                        event_kind: ObservationEventKind::ThreadStarted,
                        native_method: "system:init".to_string(),
                        correlation: ObservationCorrelation {
                            request_id: None,
                            thread_id: Some(pinned_sid.to_string()),
                            turn_id: None,
                            item_id: None,
                            client_correlation_id: Some(active_id),
                        },
                        turn_status: ObservedTurnStatus::NotApplicable,
                        proves_new_turn: false,
                        content_retained: false,
                        coverage_gaps: Vec::new(),
                    };
                    st.push_observation(obs);
                }
            }
            "user" => {
                let is_replay = frame
                    .get("isReplay")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let msg_content = frame.get("message").and_then(|m| m.get("content"));
                if is_replay || msg_content.is_some_and(Value::is_string) {
                    let Some(active_id) = st.active_turn_id.clone() else {
                        self.latch_unattributed_locked(st, "user:replay");
                        return;
                    };
                    let echoed_uuid = frame.get("uuid").and_then(Value::as_str).unwrap_or("");
                    let echoed_text = msg_content.and_then(Value::as_str).unwrap_or("");
                    let Some(expected_sha) = st.active_prompt_content_sha256.clone() else {
                        self.latch_unattributed_locked(st, "user:replay");
                        return;
                    };
                    if !is_replay
                        || echoed_uuid != active_id
                        || st.completed_turn_ids.contains(echoed_uuid)
                        || sha256_hex(echoed_text.as_bytes()) != expected_sha
                    {
                        self.latch_unattributed_locked(st, "user:replay");
                        return;
                    }
                    st.replay_user_verified = true;
                    self.maybe_emit_turn_started(st);
                } else {
                    // Synthetic in-turn user block (e.g., `tool_result` after `can_use_tool` or `[Request interrupted by user]`).
                    if st.active_turn_id.is_none() || !st.command_started_seen {
                        self.latch_unattributed_locked(st, "user:synthetic");
                        return;
                    }
                    if !st.unreconciled_unknown_present {
                        if let (Some(content_arr), Some(meta_arr)) = (
                            msg_content.and_then(Value::as_array),
                            frame.get("tool_result_meta").and_then(Value::as_array),
                        ) {
                            for item in content_arr {
                                if item.get("type").and_then(Value::as_str) == Some("tool_result")
                                    && item.get("is_error").and_then(Value::as_bool) == Some(true)
                                {
                                    if let Some(tid) =
                                        item.get("tool_use_id").and_then(Value::as_str)
                                    {
                                        let meta_matches = meta_arr.iter().any(|m| {
                                            m.get("id").and_then(Value::as_str) == Some(tid)
                                                && m.pointer("/permission_decision/decision")
                                                    .and_then(Value::as_str)
                                                    == Some("reject")
                                        });
                                        if meta_matches && !tid.is_empty() {
                                            if let Some(bound_cb_id) =
                                                st.pending_absent_refusal_by_tool_use_id.remove(tid)
                                            {
                                                if !st
                                                    .confirmed_denial_callbacks
                                                    .contains(&bound_cb_id)
                                                    && st.confirmed_denial_callbacks.len()
                                                        >= MAX_TRACKED_HISTORY
                                                {
                                                    st.latch_capacity_exhausted();
                                                    st.record_coverage_gap(
                                                        CoverageGapReason::DroppedFrames,
                                                    );
                                                } else {
                                                    st.confirmed_denial_callbacks
                                                        .insert(bound_cb_id);
                                                }
                                            } else if st
                                                .pending_registered_denial_tool_use_ids
                                                .remove(tid)
                                            {
                                                // Bound post-send denial confirmation for a registered-handler `Deny`.
                                            } else {
                                                self.latch_unattributed_locked(
                                                    st,
                                                    "user:unsolicited_denial",
                                                );
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "assistant" | "stream_event" => {
                let Some(active_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_locked(st, frame_type);
                    return;
                };
                if let Some(u) = frame.get("user_message_uuid").and_then(Value::as_str) {
                    if u != active_id || st.completed_turn_ids.contains(u) {
                        self.latch_unattributed_locked(st, frame_type);
                        return;
                    }
                }
                let api_msg_id = if frame_type == "assistant" {
                    frame
                        .get("message")
                        .and_then(|m| m.get("id"))
                        .and_then(Value::as_str)
                } else {
                    frame.get("api_message_id").and_then(Value::as_str)
                };
                if let Some(mid) = api_msg_id {
                    if st.completed_turn_ids.contains(mid) {
                        self.latch_unattributed_locked(st, frame_type);
                        return;
                    }
                    let is_message_start = frame_type == "assistant"
                        || frame
                            .get("event")
                            .and_then(|e| e.get("type"))
                            .and_then(Value::as_str)
                            == Some("message_start");
                    if is_message_start {
                        if !st.verified_api_message_ids.contains(mid) {
                            let reserve_active =
                                usize::from(!st.completed_turn_ids.contains(&active_id));
                            if st
                                .completed_turn_ids
                                .len()
                                .saturating_add(st.verified_api_message_ids.len())
                                .saturating_add(reserve_active)
                                .saturating_add(1)
                                > MAX_TRACKED_HISTORY
                            {
                                st.latch_capacity_exhausted();
                                st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                                self.emit_coverage_gap_observation(st, frame_type);
                                return;
                            }
                            st.verified_api_message_ids.insert(mid.to_string());
                        }
                    } else if !st.verified_api_message_ids.contains(mid) {
                        self.latch_unattributed_locked(st, frame_type);
                    }
                }
            }
            "rate_limit_event" => {
                st.next_seq += 1;
                let seq = st.next_seq;
                let obs = ObservationRecord {
                    contract: "crowprims/controllers/observation-record/v0".to_string(),
                    observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
                    attachment_id: self.attachment.attachment_id.clone(),
                    attachment_generation: self.attachment.owner_generation,
                    sequence: seq,
                    observed_at: now_rfc3339(),
                    attribution: EventAttribution::Attributed,
                    event_kind: ObservationEventKind::SessionUnsolicited,
                    native_method: "rate_limit_event".to_string(),
                    correlation: ObservationCorrelation {
                        request_id: None,
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: st.active_turn_id.clone(),
                        item_id: None,
                        client_correlation_id: st.active_turn_id.clone(),
                    },
                    turn_status: ObservedTurnStatus::NotApplicable,
                    proves_new_turn: false,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            "control_request" => {
                let req_id = frame
                    .get("request_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let subtype = frame
                    .get("request")
                    .and_then(|r| r.get("subtype"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if req_id.is_empty() {
                    self.latch_unattributed_locked(st, "control_request");
                    return;
                }
                if subtype != "can_use_tool" {
                    self.latch_unattributed_locked(st, "control_request");
                    self.queue_control_error(
                        st,
                        deferred_writes,
                        req_id,
                        "Unsupported control_request subtype",
                    );
                    return;
                }
                if st.seen_callback_ids.contains(req_id) {
                    self.latch_unattributed_locked(st, "control_request");
                    return;
                }
                let tool_use_id = frame
                    .pointer("/request/tool_use_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let Some(turn_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_locked(st, "control_request");
                    self.queue_immediate_refusal(
                        st,
                        deferred_writes,
                        req_id,
                        "Refused by controller policy (no verified active turn)",
                    );
                    return;
                };
                if !st.turn_started_emitted
                    || st.unreconciled_unknown_present
                    || st.safety_capacity_exhausted
                    || tool_use_id.is_empty()
                {
                    self.latch_unattributed_locked(st, "control_request");
                    self.queue_immediate_refusal(
                        st,
                        deferred_writes,
                        req_id,
                        "Refused by controller policy (unverified turn state)",
                    );
                    return;
                }
                if st.pending_callbacks.len() >= MAX_PENDING_CALLBACKS
                    || st.seen_callback_ids.len() >= MAX_TRACKED_HISTORY
                    || st.tracked_callbacks.len() >= MAX_TRACKED_HISTORY
                {
                    st.latch_capacity_exhausted();
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    self.emit_coverage_gap_observation(st, "control_request");
                    self.queue_immediate_refusal(
                        st,
                        deferred_writes,
                        req_id,
                        "Refused by controller policy (callback capacity exhausted)",
                    );
                    return;
                }
                st.seen_callback_ids.insert(req_id.to_string());
                let tool_name = frame
                    .get("request")
                    .and_then(|r| r.get("tool_name"))
                    .and_then(Value::as_str)
                    .unwrap_or("Bash");
                let original_tool_input = frame
                    .pointer("/request/input")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let callback_kind = match tool_name {
                    "Write" | "Edit" | "Read" | "MultiEdit" | "NotebookEdit" => {
                        CallbackKind::FilePermission
                    }
                    "AskUserQuestion" => CallbackKind::Clarification,
                    s if s.starts_with("mcp__") => CallbackKind::McpToolApproval,
                    _ => CallbackKind::CommandApproval,
                };
                let cb_id = format!("cb-{}-{req_id}", self.attachment.attachment_id);
                let clamped_ttl = clamp_timeout(self.config.callback_ttl);
                let now_dt = OffsetDateTime::now_utc();
                let received_at = now_dt
                    .format(&Rfc3339)
                    .unwrap_or_else(|_| "2026-11-06T00:00:00Z".to_string());
                let deadline_utc = now_dt + clamped_ttl;
                let deadline_at = deadline_utc
                    .format(&Rfc3339)
                    .unwrap_or_else(|_| "2026-11-06T00:00:30Z".to_string());
                let cb = CallbackRequest {
                    contract: "crowprims/controllers/callback-request/v0".to_string(),
                    callback_id: cb_id.clone(),
                    attachment_id: self.attachment.attachment_id.clone(),
                    attachment_generation: self.attachment.owner_generation,
                    turn_id,
                    native_request_id: req_id.to_string(),
                    callback_kind,
                    native_method: "control_request:can_use_tool".to_string(),
                    received_at,
                    deadline_at,
                    cancellation_token: format!("cancel-{cb_id}"),
                    handler_registered: self.config.callback_handler_registered,
                    pinned_refusal_method: CLAUDE_STREAM_JSON_PINNED_REFUSAL_METHOD.to_string(),
                };
                st.pending_callbacks.insert(cb_id.clone(), cb.clone());
                st.tracked_callbacks.insert(
                    cb_id,
                    TrackedClaudeCallback {
                        request: cb,
                        deadline_instant: deadline_after(clamped_ttl),
                        deadline_utc,
                        tool_use_id: tool_use_id.to_string(),
                        original_tool_input,
                        cancelled: false,
                        turn_completed: false,
                        turn_completed_atomic: Arc::new(AtomicBool::new(false)),
                        resolved: false,
                    },
                );

                st.next_seq += 1;
                let seq = st.next_seq;
                let obs = ObservationRecord {
                    contract: "crowprims/controllers/observation-record/v0".to_string(),
                    observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
                    attachment_id: self.attachment.attachment_id.clone(),
                    attachment_generation: self.attachment.owner_generation,
                    sequence: seq,
                    observed_at: now_rfc3339(),
                    attribution: EventAttribution::Attributed,
                    event_kind: ObservationEventKind::ItemLifecycle,
                    native_method: "control_request:can_use_tool".to_string(),
                    correlation: ObservationCorrelation {
                        request_id: Some(req_id.to_string()),
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: st.active_turn_id.clone(),
                        item_id: Some(tool_use_id.to_string()),
                        client_correlation_id: st.active_turn_id.clone(),
                    },
                    turn_status: ObservedTurnStatus::InProgress,
                    proves_new_turn: false,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            "control_response" => {
                let resp = frame.get("response");
                let subtype = resp
                    .and_then(|r| r.get("subtype"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let resp_req_id = resp
                    .and_then(|r| r.get("request_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !resp_req_id.is_empty() && st.pending_control_requests.remove(resp_req_id) {
                    if subtype == "success" {
                        if !st.acknowledged_control_requests.contains(resp_req_id)
                            && st.acknowledged_control_requests.len() >= MAX_TRACKED_HISTORY
                        {
                            st.latch_capacity_exhausted();
                            st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                        } else {
                            st.acknowledged_control_requests
                                .insert(resp_req_id.to_string());
                        }
                    } else {
                        self.latch_unattributed_locked(st, "control_response:error");
                    }
                } else if subtype == "success"
                    && !resp_req_id.is_empty()
                    && st.pending_callback_response_echoes.remove(resp_req_id)
                {
                    // Bound single-use stdout echo of our own `c2s` callback `control_response`;
                    // never populate `acknowledged_control_requests`.
                } else {
                    self.latch_unattributed_locked(st, "control_response:unsolicited");
                }
            }
            "result" => {
                let subtype = frame.get("subtype").and_then(Value::as_str);
                let is_error = frame.get("is_error").and_then(Value::as_bool);
                let terminal_reason = frame.get("terminal_reason").and_then(Value::as_str);
                let result_user_uuid = frame
                    .get("user_message_uuid")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let Some(active_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_locked(st, "result");
                    return;
                };
                if !st.turn_started_emitted
                    || result_user_uuid.is_empty()
                    || result_user_uuid != active_id
                    || st.completed_turn_ids.contains(result_user_uuid)
                {
                    self.latch_unattributed_locked(st, "result");
                    return;
                }

                let (event_kind, turn_status, method_label) =
                    match (subtype, is_error, terminal_reason) {
                        (Some("success"), Some(false), Some("completed")) => (
                            ObservationEventKind::TurnCompleted,
                            ObservedTurnStatus::Completed,
                            "result:success",
                        ),
                        (Some("error_during_execution"), Some(true), Some("aborted_streaming")) => {
                            (
                                ObservationEventKind::TurnInterrupted,
                                ObservedTurnStatus::Interrupted,
                                "result:error_during_execution",
                            )
                        }
                        _ => {
                            self.latch_unattributed_locked(st, "result:unqualified-terminal");
                            return;
                        }
                    };

                let mut overflowed = false;
                if !st.completed_turn_ids.contains(&active_id) {
                    if st.completed_turn_ids.len() >= MAX_TRACKED_HISTORY {
                        overflowed = true;
                    } else {
                        st.completed_turn_ids.insert(active_id.clone());
                    }
                }
                for mid in std::mem::take(&mut st.verified_api_message_ids) {
                    if !st.completed_turn_ids.contains(&mid) {
                        if st.completed_turn_ids.len() >= MAX_TRACKED_HISTORY {
                            overflowed = true;
                            break;
                        }
                        st.completed_turn_ids.insert(mid);
                    }
                }
                if overflowed {
                    st.latch_capacity_exhausted();
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    self.emit_coverage_gap_observation(st, method_label);
                }
                for tracked in st.tracked_callbacks.values_mut() {
                    if tracked.request.turn_id == active_id {
                        tracked.turn_completed = true;
                        tracked.turn_completed_atomic.store(true, Ordering::SeqCst);
                        if !tracked.resolved {
                            tracked.original_tool_input = Value::Null;
                            st.pending_callbacks.remove(&tracked.request.callback_id);
                        }
                    }
                }
                st.last_completed_turn_id = Some(active_id.clone());
                st.clear_active_turn();

                if !st.unreconciled_unknown_present && !st.safety_capacity_exhausted {
                    st.local_target_state = ObservedTargetState::Idle;
                } else {
                    st.local_target_state = ObservedTargetState::Unknown;
                }

                st.next_seq += 1;
                let seq = st.next_seq;
                let obs = ObservationRecord {
                    contract: "crowprims/controllers/observation-record/v0".to_string(),
                    observation_id: format!("obs-{}-{seq}", self.attachment.attachment_id),
                    attachment_id: self.attachment.attachment_id.clone(),
                    attachment_generation: self.attachment.owner_generation,
                    sequence: seq,
                    observed_at: now_rfc3339(),
                    attribution: EventAttribution::Attributed,
                    event_kind,
                    native_method: method_label.to_string(),
                    correlation: ObservationCorrelation {
                        request_id: None,
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: Some(active_id.clone()),
                        item_id: None,
                        client_correlation_id: Some(active_id),
                    },
                    turn_status,
                    proves_new_turn: false,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            _ => {
                self.latch_unattributed_locked(st, frame_type);
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn pump_frames_until<F>(&self, timeout: Duration, mut predicate: F) -> Result<bool, io::Error>
    where
        F: FnMut(&ClientState, Option<&Value>) -> bool,
    {
        let deadline = deadline_after(timeout);
        let mut control_frames_seen = 0usize;
        let mut total_frames_seen = 0usize;
        loop {
            {
                let st = self.state.lock().expect("state lock poisoned");
                if predicate(&st, None) {
                    return Ok(true);
                }
            }
            if control_frames_seen >= MAX_STDIO_WAIT_FRAMES
                || total_frames_seen >= MAX_TOTAL_TURN_FRAMES
            {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.latch_unknown();
                st.clear_active_turn();
                st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                self.emit_coverage_gap_observation(&mut st, "stream-json:wait-bound");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "exceeded MAX_STDIO_WAIT_FRAMES waiting for stdio progression",
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let mut deferred_writes = Vec::new();
            let step_outcome: Result<Option<bool>, io::Error> = {
                let rx_guard = self.rx.lock().expect("rx lock poisoned");
                let item = if let Some(rx) = rx_guard.as_ref() {
                    if remaining.is_zero() {
                        match rx.try_recv() {
                            Ok(it) => Ok(it),
                            Err(mpsc::TryRecvError::Empty) => Err(mpsc::RecvTimeoutError::Timeout),
                            Err(mpsc::TryRecvError::Disconnected) => {
                                Err(mpsc::RecvTimeoutError::Disconnected)
                            }
                        }
                    } else {
                        rx.recv_timeout(remaining.min(Duration::from_millis(10)))
                    }
                } else {
                    Err(mpsc::RecvTimeoutError::Disconnected)
                };
                match item {
                    Ok(StdioItem::Line(line)) => {
                        total_frames_seen += 1;
                        if let Ok(parsed) = serde_json::from_str::<Value>(&line) {
                            let frame_type = parsed.get("type").and_then(Value::as_str);
                            let is_streaming_or_progress =
                                matches!(frame_type, Some("stream_event" | "assistant"))
                                    || (frame_type == Some("system")
                                        && matches!(
                                            parsed.get("subtype").and_then(Value::as_str),
                                            Some("thinking_tokens" | "status" | "task_progress")
                                        ))
                                    || (frame_type == Some("user")
                                        && !parsed
                                            .get("isReplay")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false)
                                        && parsed
                                            .get("message")
                                            .and_then(|m| m.get("content"))
                                            .is_some_and(Value::is_array));
                            let mut st = self.state.lock().expect("state lock poisoned");
                            self.handle_frame(&mut st, &parsed, &mut deferred_writes);
                            if !is_streaming_or_progress || st.unreconciled_unknown_present {
                                control_frames_seen += 1;
                            }
                            if predicate(&st, Some(&parsed)) {
                                Ok(Some(true))
                            } else {
                                Ok(None)
                            }
                        } else {
                            let mut st = self.state.lock().expect("state lock poisoned");
                            st.latch_unknown();
                            st.clear_active_turn();
                            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
                            self.emit_coverage_gap_observation(&mut st, "stream-json:unparsed");
                            Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unparsed JSON line on claude stream-json stdout",
                            ))
                        }
                    }
                    Ok(StdioItem::FrameTooLarge) => {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.latch_unknown();
                        st.clear_active_turn();
                        st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
                        self.emit_coverage_gap_observation(&mut st, "stream-json:frame-too-large");
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "NDJSON frame exceeded MAX_FRAME_BYTES on claude stream-json stdout",
                        ))
                    }
                    Ok(StdioItem::Eof) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.latch_unknown();
                        st.clear_active_turn();
                        if !st.eof_latched {
                            st.eof_latched = true;
                            st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                            self.emit_coverage_gap_observation(&mut st, "stream-json:eof");
                        }
                        if timeout.is_zero() {
                            Ok(Some(false))
                        } else {
                            Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "claude stream-json stdout closed unexpectedly",
                            ))
                        }
                    }
                    Ok(StdioItem::Error(e)) => {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.latch_unknown();
                        st.clear_active_turn();
                        st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                        self.emit_coverage_gap_observation(&mut st, "stream-json:io-error");
                        Err(e)
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if Instant::now() < deadline {
                            Ok(None)
                        } else {
                            let st = self.state.lock().expect("state lock poisoned");
                            Ok(Some(predicate(&st, None)))
                        }
                    }
                }
            };
            self.flush_deferred_writes(deferred_writes);
            match step_outcome {
                Ok(Some(done)) => return Ok(done),
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Drains any non-blocking frames currently waiting in the channel and returns buffered observations.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn drain_observations(&self) -> Vec<ObservationRecord> {
        let _ = self.pump_frames_until(Duration::ZERO, |_, _| false);
        let mut st = self.state.lock().expect("state lock poisoned");
        st.observations.drain(..).collect()
    }

    /// Pumps stdout until the current active turn reaches a terminal `result` frame (or `rpc_timeout` expires)
    /// and returns all buffered observations.
    ///
    /// When `callback_handler_registered` is `false`, any incoming `can_use_tool` callback is
    /// automatically refused on the wire (`SEM-C09`) so the child session never stalls waiting
    /// for a permission answer.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if the stream closes or errors before the turn completes.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn wait_for_turn_completion(&self) -> Result<Vec<ObservationRecord>, io::Error> {
        let deadline = deadline_after(self.config.rpc_timeout);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let pump_res = self.pump_frames_until(remaining, |st, _| {
                (!self.config.callback_handler_registered && !st.pending_callbacks.is_empty())
                    || st.unreconciled_unknown_present
                    || st.active_turn_id.is_none()
            });
            let mut refused_any = false;
            if !self.config.callback_handler_registered {
                let mut attempted = BTreeSet::new();
                loop {
                    let pending_ids: Vec<String> = {
                        let st = self.state.lock().expect("state lock poisoned");
                        st.pending_callbacks
                            .keys()
                            .filter(|id| !attempted.contains(*id))
                            .cloned()
                            .collect()
                    };
                    if pending_ids.is_empty() {
                        break;
                    }
                    for cb_id in pending_ids {
                        attempted.insert(cb_id.clone());
                        refused_any = true;
                        let _ = self.resolve_callback(&cb_id, None, None);
                    }
                }
            }
            pump_res?;
            let settled = {
                let st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present || st.active_turn_id.is_none()
            };
            if settled || !refused_any || Instant::now() >= deadline {
                break;
            }
        }
        let mut st = self.state.lock().expect("state lock poisoned");
        Ok(st.observations.drain(..).collect())
    }

    /// Returns a snapshot of pending `can_use_tool` callbacks waiting for host resolution.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn pending_callbacks(&self) -> Vec<CallbackRequest> {
        let _ = self.pump_frames_until(Duration::ZERO, |_, _| false);
        let st = self.state.lock().expect("state lock poisoned");
        st.pending_callbacks.values().cloned().collect()
    }

    /// Resolves a pending `can_use_tool` callback (`SEM-C07..SEM-C09`).
    ///
    /// # Errors
    ///
    /// Returns [`CallbackResolutionError`] if `callback_id` is unknown, the grant is invalid/replayed,
    /// or writing the `control_response` frame fails.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    #[allow(clippy::too_many_lines)]
    pub fn resolve_callback(
        &self,
        callback_id: &str,
        decision: Option<GrantDecision>,
        grant: Option<CallbackAuthorizationGrant>,
    ) -> Result<CallbackAnswer, CallbackResolutionError> {
        let _guard = self.dispatch_lock.lock().expect("dispatch lock poisoned");
        let _ = self.pump_frames_until(Duration::ZERO, |_, _| false);
        let (tracked, current_gen, unknown_latched) = {
            let st = self.state.lock().expect("state lock poisoned");
            (
                st.tracked_callbacks.get(callback_id).cloned(),
                st.current_attachment_generation,
                st.unreconciled_unknown_present || st.safety_capacity_exhausted,
            )
        };
        let Some(tracked) = tracked else {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: String::new(),
                attempted_decision: decision,
                grant,
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown callback_id: {callback_id}"),
                ),
            });
        };
        if tracked.resolved {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: tracked.request.native_request_id,
                attempted_decision: decision,
                grant,
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("already-resolved callback_id: {callback_id}"),
                ),
            });
        }

        let cb = tracked.request;
        let req_id = cb.native_request_id.clone();

        // Enforce `SEM-C08` lateness/staleness checks BEFORE any native wire write on both branches.
        let late_reason = if current_gen != cb.attachment_generation {
            LateReason::GenerationStale
        } else if tracked.cancelled {
            LateReason::RequestCancelled
        } else if tracked.turn_completed {
            LateReason::TurnAlreadyCompleted
        } else if Instant::now() >= tracked.deadline_instant
            || OffsetDateTime::now_utc() > tracked.deadline_utc
        {
            LateReason::DeadlineExpired
        } else {
            LateReason::None
        };

        if late_reason != LateReason::None {
            let validated_grant = if self.config.callback_handler_registered {
                let (Some(dec), Some(g)) = (decision, grant.clone()) else {
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: decision,
                        grant,
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "registered callback handler requires both decision and authorization_grant",
                        ),
                    });
                };
                if g.policy_handle != self.attachment.policy_handle || g.decision != dec {
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "callback authorization grant does not match policy_handle or decision",
                        ),
                    });
                }
                Some(g)
            } else {
                None
            };
            let mut st = self.state.lock().expect("state lock poisoned");
            if let Some(ref g) = validated_grant {
                if st.consumed_callback_grants.contains(&g.grant_id) {
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: decision,
                        grant: validated_grant,
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "replayed callback authorization grant_id",
                        ),
                    });
                }
                if st.consumed_callback_grants.len() >= MAX_TRACKED_HISTORY {
                    st.latch_capacity_exhausted();
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: decision,
                        grant: validated_grant,
                        native_io_performed: false,
                        source: io::Error::other("callback grant tracking capacity exhausted"),
                    });
                }
                st.consumed_callback_grants.insert(g.grant_id.clone());
            }
            if let Some(t) = st.tracked_callbacks.get_mut(callback_id) {
                t.resolved = true;
                t.original_tool_input = Value::Null;
            }
            st.pending_callbacks.remove(callback_id);
            st.push_exported_callback(ExportedCallbackRecord {
                callback_id: callback_id.to_string(),
                turn_id: cb.turn_id.clone(),
                native_request_id: req_id.clone(),
                resolution: CallbackResolution::LateAnswerRejected,
                native_io_performed: false,
                refusal_ack_status: ExportedRefusalAckStatus::NotApplicable,
            });
            return Ok(CallbackAnswer {
                contract: "crowprims/controllers/callback-answer/v0".to_string(),
                callback_id: callback_id.to_string(),
                attachment_id: self.attachment.attachment_id.clone(),
                attachment_generation: self.attachment.owner_generation,
                turn_id: cb.turn_id,
                native_request_id: req_id,
                resolution: CallbackResolution::LateAnswerRejected,
                presented_at: now_rfc3339(),
                grant: validated_grant,
                late_reason,
                native_io_performed: false,
                refusal_receipt: None,
            });
        }

        if !self.config.callback_handler_registered {
            let refusal_frame = serde_json::json!({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": req_id,
                    "response": {
                        "behavior": "deny",
                        "message": "Refused by controller policy"
                    }
                }
            });
            #[cfg(test)]
            self.run_pre_writer_acquire_hook();
            let (echo_tracked, write_res) = {
                let mut writer_guard = self.writer.lock().expect("writer lock poisoned");
                let echo_tracked = {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    if st
                        .tracked_callbacks
                        .get(callback_id)
                        .is_some_and(|t| t.resolved)
                    {
                        return Err(CallbackResolutionError {
                            callback_id: callback_id.to_string(),
                            native_request_id: req_id,
                            attempted_decision: None,
                            grant: None,
                            native_io_performed: false,
                            source: io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("already-resolved callback_id: {callback_id}"),
                            ),
                        });
                    }
                    let late_now = if st.current_attachment_generation != cb.attachment_generation
                        || writer_guard.active_generation != cb.attachment_generation
                    {
                        LateReason::GenerationStale
                    } else if st
                        .tracked_callbacks
                        .get(callback_id)
                        .is_none_or(|t| t.cancelled)
                        || writer_guard.cancelled_callback_ids.contains(callback_id)
                    {
                        LateReason::RequestCancelled
                    } else if st
                        .tracked_callbacks
                        .get(callback_id)
                        .is_some_and(|t| t.turn_completed)
                        || tracked.turn_completed_atomic.load(Ordering::SeqCst)
                    {
                        LateReason::TurnAlreadyCompleted
                    } else if Instant::now() >= tracked.deadline_instant
                        || OffsetDateTime::now_utc() > tracked.deadline_utc
                    {
                        LateReason::DeadlineExpired
                    } else {
                        LateReason::None
                    };
                    if late_now != LateReason::None {
                        if let Some(t) = st.tracked_callbacks.get_mut(callback_id) {
                            t.resolved = true;
                            t.original_tool_input = Value::Null;
                        }
                        st.pending_callbacks.remove(callback_id);
                        st.push_exported_callback(ExportedCallbackRecord {
                            callback_id: callback_id.to_string(),
                            turn_id: cb.turn_id.clone(),
                            native_request_id: req_id.clone(),
                            resolution: CallbackResolution::LateAnswerRejected,
                            native_io_performed: false,
                            refusal_ack_status: ExportedRefusalAckStatus::NotApplicable,
                        });
                        return Ok(CallbackAnswer {
                            contract: "crowprims/controllers/callback-answer/v0".to_string(),
                            callback_id: callback_id.to_string(),
                            attachment_id: self.attachment.attachment_id.clone(),
                            attachment_generation: self.attachment.owner_generation,
                            turn_id: cb.turn_id,
                            native_request_id: req_id,
                            resolution: CallbackResolution::LateAnswerRejected,
                            presented_at: now_rfc3339(),
                            grant: None,
                            late_reason: late_now,
                            native_io_performed: false,
                            refusal_receipt: None,
                        });
                    }
                    if let Some(t) = st.tracked_callbacks.get_mut(callback_id) {
                        t.resolved = true;
                        t.original_tool_input = Value::Null;
                    }
                    st.pending_callbacks.remove(callback_id);
                    st.confirmed_denial_callbacks.remove(callback_id);
                    if (!st.pending_callback_response_echoes.contains(&req_id)
                        && st.pending_callback_response_echoes.len() >= MAX_TRACKED_HISTORY)
                        || (!st
                            .pending_absent_refusal_by_tool_use_id
                            .contains_key(&tracked.tool_use_id)
                            && st.pending_absent_refusal_by_tool_use_id.len()
                                >= MAX_TRACKED_HISTORY)
                    {
                        st.latch_capacity_exhausted();
                        st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                        false
                    } else {
                        st.pending_absent_refusal_by_tool_use_id
                            .insert(tracked.tool_use_id.clone(), callback_id.to_string());
                        st.pending_callback_response_echoes.insert(req_id.clone());
                        true
                    }
                };
                let res = writer_guard.write_json_line_fenced(
                    &refusal_frame,
                    cb.attachment_generation,
                    Some(CallbackWriteFence {
                        callback_id,
                        deadline: (tracked.deadline_instant, tracked.deadline_utc),
                        turn_completed: &tracked.turn_completed_atomic,
                        forbid_when_unknown: false,
                    }),
                );
                (echo_tracked, res)
            };
            let presented_at = match write_res {
                Ok(ts) => ts,
                Err(
                    WriteReject::GenerationStale
                    | WriteReject::CallbackCancelled
                    | WriteReject::TurnCompleted
                    | WriteReject::CallbackExpired(_),
                ) => {
                    let (late_fence, late_ts) = match write_res {
                        Err(WriteReject::GenerationStale) => {
                            (LateReason::GenerationStale, now_rfc3339())
                        }
                        Err(WriteReject::TurnCompleted) => {
                            (LateReason::TurnAlreadyCompleted, now_rfc3339())
                        }
                        Err(WriteReject::CallbackExpired(ts)) => (LateReason::DeadlineExpired, ts),
                        _ => (LateReason::RequestCancelled, now_rfc3339()),
                    };
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.pending_callback_response_echoes.remove(&req_id);
                    st.pending_absent_refusal_by_tool_use_id
                        .remove(&tracked.tool_use_id);
                    st.push_exported_callback(ExportedCallbackRecord {
                        callback_id: callback_id.to_string(),
                        turn_id: cb.turn_id.clone(),
                        native_request_id: req_id.clone(),
                        resolution: CallbackResolution::LateAnswerRejected,
                        native_io_performed: false,
                        refusal_ack_status: ExportedRefusalAckStatus::NotApplicable,
                    });
                    return Ok(CallbackAnswer {
                        contract: "crowprims/controllers/callback-answer/v0".to_string(),
                        callback_id: callback_id.to_string(),
                        attachment_id: self.attachment.attachment_id.clone(),
                        attachment_generation: self.attachment.owner_generation,
                        turn_id: cb.turn_id,
                        native_request_id: req_id,
                        resolution: CallbackResolution::LateAnswerRejected,
                        presented_at: late_ts,
                        grant: None,
                        late_reason: late_fence,
                        native_io_performed: false,
                        refusal_receipt: None,
                    });
                }
                Err(WriteReject::UnknownLatched) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.pending_callback_response_echoes.remove(&req_id);
                    st.pending_absent_refusal_by_tool_use_id
                        .remove(&tracked.tool_use_id);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: None,
                        grant: None,
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "cannot resolve callback while target state is Unknown",
                        ),
                    });
                }
                Err(WriteReject::Io(err, io_performed)) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.pending_callback_response_echoes.remove(&req_id);
                    st.pending_absent_refusal_by_tool_use_id
                        .remove(&tracked.tool_use_id);
                    st.latch_unknown();
                    st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: None,
                        grant: None,
                        native_io_performed: io_performed,
                        source: err,
                    });
                }
            };

            let expected_tool_use_id = tracked.tool_use_id.clone();
            let confirmed = if echo_tracked {
                self.pump_frames_until(self.config.rpc_timeout, |st, _| {
                    st.unreconciled_unknown_present
                        || st.confirmed_denial_callbacks.contains(callback_id)
                })
                .unwrap_or(false)
            } else {
                false
            };

            let mut st = self.state.lock().expect("state lock poisoned");
            st.pending_absent_refusal_by_tool_use_id
                .remove(&expected_tool_use_id);
            let denial_consumed = st.confirmed_denial_callbacks.remove(callback_id);
            let confirmed_ok =
                echo_tracked && confirmed && denial_consumed && !st.unreconciled_unknown_present;
            if !confirmed_ok {
                st.latch_unknown();
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
            }
            let ack_status = if confirmed_ok {
                ExportedRefusalAckStatus::ConfirmedDenial
            } else {
                ExportedRefusalAckStatus::Unknown
            };
            let native_ack = if confirmed_ok {
                NativeAckStatus::ConfirmedDenial
            } else {
                NativeAckStatus::Unknown
            };
            st.push_exported_callback(ExportedCallbackRecord {
                callback_id: callback_id.to_string(),
                turn_id: cb.turn_id.clone(),
                native_request_id: req_id.clone(),
                resolution: CallbackResolution::AbsentHandlerRefused,
                native_io_performed: true,
                refusal_ack_status: ack_status,
            });
            return Ok(CallbackAnswer {
                contract: "crowprims/controllers/callback-answer/v0".to_string(),
                callback_id: callback_id.to_string(),
                attachment_id: self.attachment.attachment_id.clone(),
                attachment_generation: self.attachment.owner_generation,
                turn_id: cb.turn_id,
                native_request_id: req_id,
                resolution: CallbackResolution::AbsentHandlerRefused,
                presented_at,
                grant: None,
                late_reason: LateReason::None,
                native_io_performed: true,
                refusal_receipt: Some(RefusalReceipt {
                    pinned_refusal_method: CLAUDE_STREAM_JSON_PINNED_REFUSAL_METHOD.to_string(),
                    pinned_refusal_emitted: true,
                    native_ack_status: native_ack,
                    failure_reason: if confirmed_ok {
                        RefusalFailureReason::None
                    } else {
                        RefusalFailureReason::Timeout
                    },
                }),
            });
        }

        let (Some(dec), Some(g)) = (decision, grant.clone()) else {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: req_id,
                attempted_decision: decision,
                grant,
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "registered callback handler requires both decision and authorization_grant",
                ),
            });
        };
        if g.policy_handle != self.attachment.policy_handle || g.decision != dec {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: req_id,
                attempted_decision: Some(dec),
                grant: Some(g),
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "callback authorization grant does not match policy_handle or decision",
                ),
            });
        }
        if dec == GrantDecision::Approve && unknown_latched {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: req_id,
                attempted_decision: Some(dec),
                grant: Some(g),
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cannot approve callback while target state is Unknown",
                ),
            });
        }
        let resp_payload = match dec {
            GrantDecision::Approve => serde_json::json!({
                "behavior": "allow",
                "updatedInput": tracked.original_tool_input
            }),
            GrantDecision::Deny => serde_json::json!({
                "behavior": "deny",
                "message": "Refused by controller policy"
            }),
        };
        let frame = serde_json::json!({
            "type": "control_response",
            "response": {
                "subtype": "success",
                "request_id": req_id,
                "response": resp_payload
            }
        });
        #[cfg(test)]
        self.run_pre_writer_acquire_hook();
        let write_res = {
            let mut writer_guard = self.writer.lock().expect("writer lock poisoned");
            {
                let mut st = self.state.lock().expect("state lock poisoned");
                if st.consumed_callback_grants.contains(&g.grant_id) {
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "replayed callback authorization grant_id",
                        ),
                    });
                }
                if st
                    .tracked_callbacks
                    .get(callback_id)
                    .is_some_and(|t| t.resolved)
                {
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("already-resolved callback_id: {callback_id}"),
                        ),
                    });
                }
                let late_now = if st.current_attachment_generation != cb.attachment_generation
                    || writer_guard.active_generation != cb.attachment_generation
                {
                    LateReason::GenerationStale
                } else if st
                    .tracked_callbacks
                    .get(callback_id)
                    .is_none_or(|t| t.cancelled)
                    || writer_guard.cancelled_callback_ids.contains(callback_id)
                {
                    LateReason::RequestCancelled
                } else if st
                    .tracked_callbacks
                    .get(callback_id)
                    .is_some_and(|t| t.turn_completed)
                    || tracked.turn_completed_atomic.load(Ordering::SeqCst)
                {
                    LateReason::TurnAlreadyCompleted
                } else if Instant::now() >= tracked.deadline_instant
                    || OffsetDateTime::now_utc() > tracked.deadline_utc
                {
                    LateReason::DeadlineExpired
                } else {
                    LateReason::None
                };
                if late_now == LateReason::None
                    && dec == GrantDecision::Approve
                    && (st.unreconciled_unknown_present
                        || st.safety_capacity_exhausted
                        || writer_guard.unknown_latched.load(Ordering::SeqCst))
                {
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "cannot approve callback while target state is Unknown",
                        ),
                    });
                }
                if st.consumed_callback_grants.len() >= MAX_TRACKED_HISTORY {
                    st.latch_capacity_exhausted();
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::other("callback grant tracking capacity exhausted"),
                    });
                }
                st.consumed_callback_grants.insert(g.grant_id.clone());
                if late_now != LateReason::None {
                    if let Some(t) = st.tracked_callbacks.get_mut(callback_id) {
                        t.resolved = true;
                        t.original_tool_input = Value::Null;
                    }
                    st.pending_callbacks.remove(callback_id);
                    st.push_exported_callback(ExportedCallbackRecord {
                        callback_id: callback_id.to_string(),
                        turn_id: cb.turn_id.clone(),
                        native_request_id: req_id.clone(),
                        resolution: CallbackResolution::LateAnswerRejected,
                        native_io_performed: false,
                        refusal_ack_status: ExportedRefusalAckStatus::NotApplicable,
                    });
                    return Ok(CallbackAnswer {
                        contract: "crowprims/controllers/callback-answer/v0".to_string(),
                        callback_id: callback_id.to_string(),
                        attachment_id: self.attachment.attachment_id.clone(),
                        attachment_generation: self.attachment.owner_generation,
                        turn_id: cb.turn_id,
                        native_request_id: req_id,
                        resolution: CallbackResolution::LateAnswerRejected,
                        presented_at: now_rfc3339(),
                        grant: Some(g),
                        late_reason: late_now,
                        native_io_performed: false,
                        refusal_receipt: None,
                    });
                }
                if (!st.pending_callback_response_echoes.contains(&req_id)
                    && st.pending_callback_response_echoes.len() >= MAX_TRACKED_HISTORY)
                    || (dec == GrantDecision::Deny
                        && !st
                            .pending_registered_denial_tool_use_ids
                            .contains(&tracked.tool_use_id)
                        && st.pending_registered_denial_tool_use_ids.len() >= MAX_TRACKED_HISTORY)
                {
                    st.latch_capacity_exhausted();
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::other("callback echo tracking capacity exhausted"),
                    });
                }
                if let Some(t) = st.tracked_callbacks.get_mut(callback_id) {
                    t.resolved = true;
                    t.original_tool_input = Value::Null;
                }
                st.pending_callbacks.remove(callback_id);
                st.pending_callback_response_echoes.insert(req_id.clone());
                if dec == GrantDecision::Deny {
                    st.pending_registered_denial_tool_use_ids
                        .insert(tracked.tool_use_id.clone());
                }
            }
            writer_guard.write_json_line_fenced(
                &frame,
                cb.attachment_generation,
                Some(CallbackWriteFence {
                    callback_id,
                    deadline: (tracked.deadline_instant, tracked.deadline_utc),
                    turn_completed: &tracked.turn_completed_atomic,
                    forbid_when_unknown: dec == GrantDecision::Approve,
                }),
            )
        };
        let presented_at = match write_res {
            Ok(ts) => ts,
            Err(
                WriteReject::GenerationStale
                | WriteReject::CallbackCancelled
                | WriteReject::TurnCompleted
                | WriteReject::CallbackExpired(_),
            ) => {
                let (late_fence, late_ts) = match write_res {
                    Err(WriteReject::GenerationStale) => {
                        (LateReason::GenerationStale, now_rfc3339())
                    }
                    Err(WriteReject::TurnCompleted) => {
                        (LateReason::TurnAlreadyCompleted, now_rfc3339())
                    }
                    Err(WriteReject::CallbackExpired(ts)) => (LateReason::DeadlineExpired, ts),
                    _ => (LateReason::RequestCancelled, now_rfc3339()),
                };
                let mut st = self.state.lock().expect("state lock poisoned");
                st.pending_callback_response_echoes.remove(&req_id);
                st.pending_registered_denial_tool_use_ids
                    .remove(&tracked.tool_use_id);
                st.push_exported_callback(ExportedCallbackRecord {
                    callback_id: callback_id.to_string(),
                    turn_id: cb.turn_id.clone(),
                    native_request_id: req_id.clone(),
                    resolution: CallbackResolution::LateAnswerRejected,
                    native_io_performed: false,
                    refusal_ack_status: ExportedRefusalAckStatus::NotApplicable,
                });
                return Ok(CallbackAnswer {
                    contract: "crowprims/controllers/callback-answer/v0".to_string(),
                    callback_id: callback_id.to_string(),
                    attachment_id: self.attachment.attachment_id.clone(),
                    attachment_generation: self.attachment.owner_generation,
                    turn_id: cb.turn_id,
                    native_request_id: req_id,
                    resolution: CallbackResolution::LateAnswerRejected,
                    presented_at: late_ts,
                    grant: Some(g),
                    late_reason: late_fence,
                    native_io_performed: false,
                    refusal_receipt: None,
                });
            }
            Err(WriteReject::UnknownLatched) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.pending_callback_response_echoes.remove(&req_id);
                st.pending_registered_denial_tool_use_ids
                    .remove(&tracked.tool_use_id);
                return Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: req_id,
                    attempted_decision: Some(dec),
                    grant: Some(g),
                    native_io_performed: false,
                    source: io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cannot approve callback while target state is Unknown",
                    ),
                });
            }
            Err(WriteReject::Io(err, io_performed)) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.pending_callback_response_echoes.remove(&req_id);
                st.pending_registered_denial_tool_use_ids
                    .remove(&tracked.tool_use_id);
                st.latch_unknown();
                st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                return Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: req_id,
                    attempted_decision: Some(dec),
                    grant: Some(g),
                    native_io_performed: io_performed,
                    source: err,
                });
            }
        };

        let resolution = match dec {
            GrantDecision::Approve => CallbackResolution::HostApproved,
            GrantDecision::Deny => CallbackResolution::HostDenied,
        };
        let mut st = self.state.lock().expect("state lock poisoned");
        st.push_exported_callback(ExportedCallbackRecord {
            callback_id: callback_id.to_string(),
            turn_id: cb.turn_id.clone(),
            native_request_id: req_id.clone(),
            resolution,
            native_io_performed: true,
            refusal_ack_status: ExportedRefusalAckStatus::NotApplicable,
        });
        Ok(CallbackAnswer {
            contract: "crowprims/controllers/callback-answer/v0".to_string(),
            callback_id: callback_id.to_string(),
            attachment_id: self.attachment.attachment_id.clone(),
            attachment_generation: self.attachment.owner_generation,
            turn_id: cb.turn_id,
            native_request_id: req_id,
            resolution,
            presented_at,
            grant: Some(g),
            late_reason: LateReason::None,
            native_io_performed: true,
            refusal_receipt: None,
        })
    }

    /// Dispatches a `controllers/v0` [`OperationRequest`] against the owned Claude Code `stream-json` child.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn dispatch(
        &self,
        request: &OperationRequest,
        prompt_text: Option<&str>,
    ) -> OperationOutcome {
        let _guard = self.dispatch_lock.lock().expect("dispatch lock poisoned");
        if let Some(refusal) = self.validate_request_pre_io(request, prompt_text) {
            return refusal;
        }

        match request.operation {
            ControllerOperation::StartTurn => {
                self.dispatch_start_turn(request, prompt_text.unwrap_or(""))
            }
            ControllerOperation::Interrupt => self.dispatch_interrupt(request),
            ControllerOperation::QueueTurn
            | ControllerOperation::ModifyInProgressTurn
            | ControllerOperation::ReconcileTargetState
            | ControllerOperation::RejoinOwnedAttachment => self.record_and_return_outcome(
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                false,
                true,
                None,
            ),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn validate_request_pre_io(
        &self,
        request: &OperationRequest,
        prompt_text: Option<&str>,
    ) -> Option<OperationOutcome> {
        let mut st = self.state.lock().expect("state lock poisoned");
        st.requests_issued += 1;

        if self.capability_report.adapter_confidence.blocks_dispatch() {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                false,
                false,
                None,
            ));
        }

        if request.attachment_id != self.attachment.attachment_id
            || request.target_id != self.attachment.target_identity.native_target_id
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::TargetMismatchPreIo,
                false,
                false,
                None,
            ));
        }

        if request.attachment_generation != self.attachment.owner_generation
            || st.current_attachment_generation != self.attachment.owner_generation
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::GenerationMismatchPreIo,
                false,
                false,
                None,
            ));
        }

        if !matches!(
            request.operation,
            ControllerOperation::StartTurn | ControllerOperation::Interrupt
        ) {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                false,
                true,
                None,
            ));
        }

        if request.origin == OperationOrigin::SignalWake
            && request.operation != ControllerOperation::StartTurn
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
            ));
        }
        if request.origin == OperationOrigin::Reconciliation {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
            ));
        }

        let Some(fence) = request.authorization.as_ref() else {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
            ));
        };

        if fence.attachment_generation != self.attachment.owner_generation
            || fence.attachment_generation != st.current_attachment_generation
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::GenerationMismatchPreIo,
                false,
                false,
                None,
            ));
        }

        if !fence.durable_fence_committed
            || fence.operation_grant != request.operation
            || fence.claim_id.trim().is_empty()
            || fence.claim_id.len() > 128
            || fence.delivery_id.trim().is_empty()
            || fence.delivery_id.len() > 128
            || !is_valid_sha256_hex(&fence.content_sha256)
            || st.consumed_claims.contains(&fence.claim_id)
            || st.consumed_deliveries.contains(&fence.delivery_id)
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
            ));
        }

        let Some(narrow) = request.input.as_ref() else {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
            ));
        };

        if narrow.client_correlation_id.trim().is_empty()
            || narrow.client_correlation_id.len() > 128
            || narrow.text_bytes > MAX_NARROW_INPUT_TEXT_BYTES
            || !is_valid_sha256_hex(&narrow.content_sha256)
            || fence.content_sha256 != narrow.content_sha256
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
            ));
        }

        if request.operation == ControllerOperation::StartTurn {
            let Some(txt) = prompt_text else {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                ));
            };
            if txt.is_empty()
                || txt.len() != narrow.text_bytes
                || sha256_hex(txt.as_bytes()) != narrow.content_sha256
                || st
                    .completed_turn_ids
                    .contains(&narrow.client_correlation_id)
            {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                ));
            }
        }

        if st.consumed_claims.len() >= MAX_TRACKED_HISTORY
            || st.consumed_deliveries.len() >= MAX_TRACKED_HISTORY
        {
            st.latch_capacity_exhausted();
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                false,
                false,
                None,
            ));
        }

        st.consumed_claims.insert(fence.claim_id.clone());
        st.consumed_deliveries.insert(fence.delivery_id.clone());
        None
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_start_turn(
        &self,
        request: &OperationRequest,
        prompt_text: &str,
    ) -> OperationOutcome {
        let _ = self.pump_frames_until(Duration::ZERO, |_, _| false);
        let (caller_uuid, content_sha) = {
            let mut st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation != self.attachment.owner_generation {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            if st.unreconciled_unknown_present || st.safety_capacity_exhausted {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                );
            }
            if !request.precondition.requires_verified_idle
                || request.precondition.observed_target_state != ObservedTargetState::Idle
                || st.local_target_state != ObservedTargetState::Idle
            {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::TargetNotIdlePreIo,
                    false,
                    false,
                    None,
                );
            }
            let narrow = request.input.as_ref().expect("validated in pre_io");
            let uuid = narrow.client_correlation_id.clone();
            let sha = narrow.content_sha256.clone();
            st.clear_active_turn();
            st.active_turn_id = Some(uuid.clone());
            st.active_prompt_content_sha256 = Some(sha.clone());
            (uuid, sha)
        };
        let _ = content_sha;

        let sid = self.attachment.target_identity.native_target_id.clone();
        let user_frame = serde_json::json!({
            "type": "user",
            "uuid": caller_uuid,
            "message": {
                "role": "user",
                "content": prompt_text
            }
        });

        let write_res = {
            let mut st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation != self.attachment.owner_generation {
                st.clear_active_turn();
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            drop(st);
            #[cfg(test)]
            self.run_pre_writer_acquire_hook();
            self.writer
                .lock()
                .expect("writer lock poisoned")
                .write_json_line_fenced(&user_frame, self.attachment.owner_generation, None)
        };
        match write_res {
            Ok(_) => {}
            Err(
                WriteReject::GenerationStale
                | WriteReject::CallbackCancelled
                | WriteReject::TurnCompleted
                | WriteReject::CallbackExpired(_)
                | WriteReject::UnknownLatched,
            ) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.clear_active_turn();
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            Err(WriteReject::Io(_, io_performed)) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.clear_active_turn();
                st.latch_unknown();
                st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                self.emit_coverage_gap_observation(&mut st, "stream-json:user");
                let corr = io_performed.then(|| NativeCorrelation {
                    native_method: "stream-json:user".to_string(),
                    native_request_id: request.request_id.clone(),
                    thread_id: sid,
                    turn_id: Some(caller_uuid.clone()),
                    queue_item_id: None,
                    client_correlation_id: Some(caller_uuid),
                });
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    io_performed,
                    false,
                    corr,
                );
            }
        }

        // Wait until `TurnStarted` is emitted (`command_lifecycle:started` + `user[isReplay: true]` echo).
        let expected_uuid = caller_uuid.clone();
        let pump_res = self.pump_frames_until(self.config.rpc_timeout, |st, _| {
            st.unreconciled_unknown_present
                || st.turn_started_emitted
                || st.completed_turn_ids.contains(&expected_uuid)
        });

        let mut st = self.state.lock().expect("state lock poisoned");
        let corr = NativeCorrelation {
            native_method: "stream-json:user".to_string(),
            native_request_id: request.request_id.clone(),
            thread_id: sid,
            turn_id: Some(caller_uuid.clone()),
            queue_item_id: None,
            client_correlation_id: Some(caller_uuid),
        };
        match pump_res {
            Ok(true) if !st.unreconciled_unknown_present => self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::Accepted,
                OutcomeReasonCode::None,
                true,
                false,
                Some(corr),
            ),
            Ok(_) => {
                st.latch_unknown();
                st.clear_active_turn();
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                self.emit_coverage_gap_observation(&mut st, "stream-json:user");
                self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::TransportTimeout,
                    true,
                    false,
                    Some(corr),
                )
            }
            Err(_) => {
                st.latch_unknown();
                st.clear_active_turn();
                self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    true,
                    false,
                    Some(corr),
                )
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_interrupt(&self, request: &OperationRequest) -> OperationOutcome {
        let _ = self.pump_frames_until(Duration::ZERO, |_, _| false);
        let expected_turn = {
            let mut st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation != self.attachment.owner_generation {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            if st.unreconciled_unknown_present || st.safety_capacity_exhausted {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                );
            }
            if st.local_target_state != ObservedTargetState::InProgress || !st.turn_started_emitted
            {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::TargetNotIdlePreIo,
                    false,
                    false,
                    None,
                );
            }
            let Some(active) = st.active_turn_id.clone() else {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                );
            };
            let Some(req_turn) = request
                .input
                .as_ref()
                .and_then(|i| i.interrupt_turn_id.as_deref())
            else {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::TargetMismatchPreIo,
                    false,
                    false,
                    None,
                );
            };
            if req_turn != active {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::TargetMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            active
        };

        let client_corr_id = request
            .input
            .as_ref()
            .map(|i| i.client_correlation_id.clone());
        let sid = self.attachment.target_identity.native_target_id.clone();
        let ctrl_frame = serde_json::json!({
            "type": "control_request",
            "request_id": request.request_id,
            "request": {
                "subtype": "interrupt"
            }
        });

        let write_res = {
            let mut st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation != self.attachment.owner_generation {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            if st.pending_control_requests.contains(&request.request_id)
                || st.consumed_control_requests.contains(&request.request_id)
                || st.seen_callback_ids.contains(&request.request_id)
            {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            if st.pending_control_requests.len() >= MAX_TRACKED_HISTORY
                || st.consumed_control_requests.len() >= MAX_TRACKED_HISTORY
            {
                st.latch_capacity_exhausted();
                st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                );
            }
            st.acknowledged_control_requests.remove(&request.request_id);
            st.consumed_control_requests
                .insert(request.request_id.clone());
            st.pending_control_requests
                .insert(request.request_id.clone());
            drop(st);
            #[cfg(test)]
            self.run_pre_writer_acquire_hook();
            self.writer
                .lock()
                .expect("writer lock poisoned")
                .write_json_line_fenced(&ctrl_frame, self.attachment.owner_generation, None)
        };
        match write_res {
            Ok(_) => {}
            Err(
                WriteReject::GenerationStale
                | WriteReject::CallbackCancelled
                | WriteReject::TurnCompleted
                | WriteReject::CallbackExpired(_)
                | WriteReject::UnknownLatched,
            ) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.pending_control_requests.remove(&request.request_id);
                st.acknowledged_control_requests.remove(&request.request_id);
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                );
            }
            Err(WriteReject::Io(_, io_performed)) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.pending_control_requests.remove(&request.request_id);
                st.acknowledged_control_requests.remove(&request.request_id);
                st.latch_unknown();
                st.clear_active_turn();
                let corr = io_performed.then(|| NativeCorrelation {
                    native_method: "control_request:interrupt".to_string(),
                    native_request_id: request.request_id.clone(),
                    thread_id: sid,
                    turn_id: Some(expected_turn),
                    queue_item_id: None,
                    client_correlation_id: client_corr_id,
                });
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    io_performed,
                    false,
                    corr,
                );
            }
        }

        let req_id_expected = request.request_id.clone();
        let turn_expected = expected_turn.clone();
        let pump_res = self.pump_frames_until(self.config.rpc_timeout, |st, _| {
            st.unreconciled_unknown_present
                || (st.acknowledged_control_requests.contains(&req_id_expected)
                    && st.completed_turn_ids.contains(&turn_expected))
        });

        let mut st = self.state.lock().expect("state lock poisoned");
        st.pending_control_requests.remove(&req_id_expected);
        let ack_consumed = st.acknowledged_control_requests.remove(&req_id_expected);
        let corr = NativeCorrelation {
            native_method: "control_request:interrupt".to_string(),
            native_request_id: request.request_id.clone(),
            thread_id: sid,
            turn_id: Some(expected_turn),
            queue_item_id: None,
            client_correlation_id: client_corr_id,
        };
        match pump_res {
            Ok(true)
                if ack_consumed
                    && st.completed_turn_ids.contains(&turn_expected)
                    && !st.unreconciled_unknown_present =>
            {
                self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Accepted,
                    OutcomeReasonCode::None,
                    true,
                    false,
                    Some(corr),
                )
            }
            Ok(_) => {
                st.latch_unknown();
                st.clear_active_turn();
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::TransportTimeout,
                    true,
                    false,
                    Some(corr),
                )
            }
            Err(_) => {
                st.latch_unknown();
                st.clear_active_turn();
                self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    true,
                    false,
                    Some(corr),
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_and_return_outcome(
        &self,
        request: &OperationRequest,
        outcome: OutcomeStatus,
        reason_code: OutcomeReasonCode,
        native_io_performed: bool,
        retry_permitted_without_reconcile: bool,
        native_correlation: Option<NativeCorrelation>,
    ) -> OperationOutcome {
        let mut st = self.state.lock().expect("state lock poisoned");
        self.record_outcome_locked(
            &mut st,
            request,
            outcome,
            reason_code,
            native_io_performed,
            retry_permitted_without_reconcile,
            native_correlation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome_locked(
        &self,
        st: &mut ClientState,
        request: &OperationRequest,
        outcome: OutcomeStatus,
        reason_code: OutcomeReasonCode,
        native_io_performed: bool,
        retry_permitted_without_reconcile: bool,
        native_correlation: Option<NativeCorrelation>,
    ) -> OperationOutcome {
        let native_method = native_correlation.as_ref().map(|c| c.native_method.clone());
        let client_corr = request
            .input
            .as_ref()
            .map(|i| i.client_correlation_id.clone());
        let res = OperationOutcome {
            contract: "crowprims/controllers/operation-outcome/v0".to_string(),
            request_id: request.request_id.clone(),
            attachment_id: self.attachment.attachment_id.clone(),
            attachment_generation: self.attachment.owner_generation,
            operation: request.operation,
            outcome,
            native_io_performed,
            retry_permitted_without_reconcile,
            reason_code,
            native_correlation,
            reconciliation_snapshot: None,
        };
        st.push_exported_outcome(ExportedOutcomeRecord {
            request_id: res.request_id.clone(),
            operation: res.operation,
            outcome: res.outcome,
            native_io_performed: res.native_io_performed,
            reason_code: res.reason_code,
            native_method,
            target_id: request.target_id.clone(),
            client_correlation_id: client_corr,
        });
        res
    }

    /// Exports the content-free [`EvidenceExport`] bundle for this attachment (`evidence-export.schema.json`).
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn export_evidence(&self, scenario_id: &str) -> EvidenceExport {
        let st = self.state.lock().expect("state lock poisoned");
        EvidenceExport {
            contract: "crowprims/controllers/evidence-export/v0".to_string(),
            scenario_id: scenario_id.to_string(),
            adapter_id: self.capability_report.adapter_id.clone(),
            dialect_pin: self.capability_report.protocol_pin.clone(),
            attachment: ExportedAttachmentSummary {
                attachment_id: self.attachment.attachment_id.clone(),
                attachment_generation: self.attachment.owner_generation,
                transport: self.attachment.transport,
                exclusive_writer: self.attachment.exclusive_writer,
                target_id: self.attachment.target_identity.native_target_id.clone(),
            },
            requests_issued: st.requests_issued,
            outcomes_recorded: st.exported_outcomes.iter().cloned().collect(),
            callbacks_recorded: st.exported_callbacks.iter().cloned().collect(),
            observations_recorded: st.observations_recorded,
            observation_events: st.exported_observations.iter().cloned().collect(),
            coverage_gaps: st.coverage_gaps.clone(),
            content_retained: false,
            credentials_retained: false,
        }
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "2026-11-06T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{
        AgentControlSurface, AgentSeatClass, AgentTransport, AuthorizationFence,
        EndpointCoordinate, EndpointKind, NarrowInput, OperationOrigin, OperationPrecondition,
        TargetIdentity,
    };
    use std::io::BufReader;

    #[derive(Clone, Default)]
    struct VecWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("vec writer").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct PipeReader {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl io::Read for PipeReader {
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
            let n = out.len().min(self.buf.len() - self.pos);
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn test_attachment(sid: &str) -> AttachmentHandle {
        AttachmentHandle {
            contract: "crowprims/controllers/attachment-handle/v0".to_string(),
            attachment_id: "fixture-att-claude-interleave".to_string(),
            harness: HarnessKind::Claude,
            seat_class: AgentSeatClass::Headless,
            control_surface: AgentControlSurface::SessionApi,
            transport: AgentTransport::Stdio,
            owner_generation: 1,
            exclusive_writer: true,
            policy_handle: "policy:fixture-claude-interleave".to_string(),
            credentials_handle: "cred-handle:fixture-claude-interleave".to_string(),
            target_identity: TargetIdentity {
                target_kind: TargetKind::Session,
                native_target_id: sid.to_string(),
                single_target_pinned: true,
            },
            endpoint: EndpointCoordinate {
                kind: EndpointKind::OwnedChildStdio,
                locator_handle: "stdio:fixture-claude-interleave".to_string(),
                shared_daemon_opt_in: false,
            },
        }
    }

    fn send_frame(tx: &mpsc::Sender<Vec<u8>>, v: &Value) {
        let mut raw = serde_json::to_vec(v).expect("json");
        raw.push(b'\n');
        tx.send(raw).expect("send s2c");
    }

    fn start_req(
        sid: &str,
        req_id: &str,
        claim: &str,
        deliv: &str,
        uuid: &str,
        prompt: &str,
    ) -> OperationRequest {
        let sha = sha256_hex(prompt.as_bytes());
        OperationRequest {
            contract: "crowprims/controllers/operation-request/v0".to_string(),
            request_id: req_id.to_string(),
            attachment_id: "fixture-att-claude-interleave".to_string(),
            attachment_generation: 1,
            target_id: sid.to_string(),
            operation: ControllerOperation::StartTurn,
            origin: OperationOrigin::HostCommand,
            authorization: Some(AuthorizationFence {
                claim_id: claim.to_string(),
                delivery_id: deliv.to_string(),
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
                client_correlation_id: uuid.to_string(),
                content_sha256: sha,
                text_bytes: prompt.len(),
                interrupt_turn_id: None,
            }),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn forced_interleaving_generation_revocation_blocks_callback_start_and_interrupt_before_wire_write(
    ) {
        let sid = "sess-interleave-fence";
        let prompt = "interleaving test prompt";

        // 1. Callback approval: state checks pass -> generation advances to 2 -> writer acquired -> zero wire bytes written!
        {
            let (tx, rx) = mpsc::channel();
            let written = VecWriter::default();
            let client = Arc::new(
                ClaudeControllerClient::from_stdio_streams(
                    test_attachment(sid),
                    ClaudeClientConfig {
                        adapter_confidence: AgentAdapterConfidence::Qualified,
                        callback_handler_registered: true,
                        rpc_timeout: Duration::from_millis(300),
                        ..Default::default()
                    },
                    BufReader::new(PipeReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    }),
                    written.clone(),
                )
                .unwrap(),
            );

            let tx_start = tx.clone();
            let written_start = written.clone();
            let start_peer = std::thread::spawn(move || {
                while written_start.0.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "command_lifecycle",
                        "command_uuid": "turn-il-1",
                        "state": "started",
                        "session_id": sid
                    }),
                );
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "turn-il-1",
                        "session_id": sid,
                        "isReplay": true,
                        "message": { "role": "user", "content": prompt }
                    }),
                );
            });
            let r1 = start_req(
                sid,
                "req-il-1",
                "claim-il-1",
                "del-il-1",
                "turn-il-1",
                prompt,
            );
            assert_eq!(
                client.dispatch(&r1, Some(prompt)).outcome,
                OutcomeStatus::Accepted
            );
            start_peer.join().unwrap();
            written.0.lock().unwrap().clear();

            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-approve",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_1",
                        "input": { "command": "echo hi" }
                    }
                }),
            );
            let mut pending = Vec::new();
            for _ in 0..30 {
                pending = client.pending_callbacks();
                if !pending.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(pending.len(), 1);
            let cb_id = pending[0].callback_id.clone();

            let c_hook = Arc::clone(&client);
            *client.pre_writer_acquire_hook.lock().unwrap() = Some(Arc::new(move || {
                c_hook.set_current_attachment_generation(2);
            }));

            let ans = client
                .resolve_callback(
                    &cb_id,
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-il-1".to_string(),
                        policy_handle: "policy:fixture-claude-interleave".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
                .expect("stale generation returns LateAnswerRejected");
            assert_eq!(ans.resolution, CallbackResolution::LateAnswerRejected);
            assert_eq!(ans.late_reason, LateReason::GenerationStale);
            assert!(!ans.native_io_performed);
            assert!(
                written.0.lock().unwrap().is_empty(),
                "zero bytes may hit the wire when generation advances before writer acquisition"
            );
            drop(tx);
            client.join_reader_thread().unwrap();
        }

        // 2. Start-turn: state checks pass -> generation advances to 2 -> writer acquired -> NotSent + zero bytes written!
        {
            let (tx, rx) = mpsc::channel();
            let written = VecWriter::default();
            let client = Arc::new(
                ClaudeControllerClient::from_stdio_streams(
                    test_attachment(sid),
                    ClaudeClientConfig {
                        adapter_confidence: AgentAdapterConfidence::Qualified,
                        rpc_timeout: Duration::from_millis(200),
                        ..Default::default()
                    },
                    BufReader::new(PipeReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    }),
                    written.clone(),
                )
                .unwrap(),
            );
            let c_hook = Arc::clone(&client);
            *client.pre_writer_acquire_hook.lock().unwrap() = Some(Arc::new(move || {
                c_hook.set_current_attachment_generation(2);
            }));

            let r1 = start_req(
                sid,
                "req-il-st",
                "claim-il-st",
                "del-il-st",
                "turn-il-st",
                prompt,
            );
            let out = client.dispatch(&r1, Some(prompt));
            assert_eq!(out.outcome, OutcomeStatus::NotSent);
            assert_eq!(out.reason_code, OutcomeReasonCode::GenerationMismatchPreIo);
            assert!(!out.native_io_performed);
            assert!(written.0.lock().unwrap().is_empty());
            drop(tx);
            client.join_reader_thread().unwrap();
        }

        // 3. Interrupt: state checks pass -> generation advances to 2 -> writer acquired -> NotSent + zero bytes written!
        {
            let (tx, rx) = mpsc::channel();
            let written = VecWriter::default();
            let client = Arc::new(
                ClaudeControllerClient::from_stdio_streams(
                    test_attachment(sid),
                    ClaudeClientConfig {
                        adapter_confidence: AgentAdapterConfidence::Qualified,
                        rpc_timeout: Duration::from_millis(200),
                        ..Default::default()
                    },
                    BufReader::new(PipeReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    }),
                    written.clone(),
                )
                .unwrap(),
            );
            let tx_int = tx.clone();
            let written_int = written.clone();
            let int_peer = std::thread::spawn(move || {
                while written_int.0.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                send_frame(
                    &tx_int,
                    &serde_json::json!({
                        "type": "command_lifecycle",
                        "command_uuid": "turn-il-int",
                        "state": "started",
                        "session_id": sid
                    }),
                );
                send_frame(
                    &tx_int,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "turn-il-int",
                        "session_id": sid,
                        "isReplay": true,
                        "message": { "role": "user", "content": prompt }
                    }),
                );
            });
            let r1 = start_req(
                sid,
                "req-il-int-1",
                "claim-il-int-1",
                "del-il-int-1",
                "turn-il-int",
                prompt,
            );
            assert_eq!(
                client.dispatch(&r1, Some(prompt)).outcome,
                OutcomeStatus::Accepted
            );
            int_peer.join().unwrap();
            written.0.lock().unwrap().clear();

            let c_hook = Arc::clone(&client);
            *client.pre_writer_acquire_hook.lock().unwrap() = Some(Arc::new(move || {
                c_hook.set_current_attachment_generation(2);
            }));

            let int_sha = sha256_hex(b"interrupt");
            let int_req = OperationRequest {
                contract: "crowprims/controllers/operation-request/v0".to_string(),
                request_id: "req-il-int-2".to_string(),
                attachment_id: "fixture-att-claude-interleave".to_string(),
                attachment_generation: 1,
                target_id: sid.to_string(),
                operation: ControllerOperation::Interrupt,
                origin: OperationOrigin::HostCommand,
                authorization: Some(AuthorizationFence {
                    claim_id: "claim-il-int-2".to_string(),
                    delivery_id: "del-il-int-2".to_string(),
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
                    client_correlation_id: "corr-il-int-2".to_string(),
                    content_sha256: int_sha,
                    text_bytes: 0,
                    interrupt_turn_id: Some("turn-il-int".to_string()),
                }),
            };
            let out = client.dispatch(&int_req, None);
            assert_eq!(out.outcome, OutcomeStatus::NotSent);
            assert_eq!(out.reason_code, OutcomeReasonCode::GenerationMismatchPreIo);
            assert!(!out.native_io_performed);
            assert!(written.0.lock().unwrap().is_empty());
            drop(tx);
            client.join_reader_thread().unwrap();
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn forced_interleaving_cancellation_and_deadline_expiry_block_callback_before_wire_write() {
        let sid = "sess-interleave-cancel-ttl";
        let prompt = "interleaving cancel and ttl prompt";

        for registered in [true, false] {
            let (tx, rx) = mpsc::channel();
            let written = VecWriter::default();
            let client = Arc::new(
                ClaudeControllerClient::from_stdio_streams(
                    test_attachment(sid),
                    ClaudeClientConfig {
                        adapter_confidence: AgentAdapterConfidence::Qualified,
                        callback_handler_registered: registered,
                        rpc_timeout: Duration::from_millis(300),
                        callback_ttl: Duration::from_millis(100),
                        ..Default::default()
                    },
                    BufReader::new(PipeReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    }),
                    written.clone(),
                )
                .unwrap(),
            );

            let tx_start = tx.clone();
            let written_start = written.clone();
            let start_peer = std::thread::spawn(move || {
                while written_start.0.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "command_lifecycle",
                        "command_uuid": "turn-il-ct",
                        "state": "started",
                        "session_id": sid
                    }),
                );
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "turn-il-ct",
                        "session_id": sid,
                        "isReplay": true,
                        "message": { "role": "user", "content": prompt }
                    }),
                );
            });
            let r1 = start_req(
                sid,
                "req-il-ct",
                "claim-il-ct",
                "del-il-ct",
                "turn-il-ct",
                prompt,
            );
            assert_eq!(
                client.dispatch(&r1, Some(prompt)).outcome,
                OutcomeStatus::Accepted
            );
            start_peer.join().unwrap();
            written.0.lock().unwrap().clear();

            // Subcase A: Cancellation arriving in the pre-writer window succeeds (`returns true`)
            // and prevents any wire write (`LateReason::RequestCancelled`, 0 bytes).
            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-cancel",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_cancel",
                        "input": { "command": "echo cancel" }
                    }
                }),
            );
            let mut pending = Vec::new();
            for _ in 0..30 {
                pending = client.pending_callbacks();
                if !pending.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(pending.len(), 1);
            let cb1 = pending[0].clone();

            let c_hook = Arc::clone(&client);
            let cancel_tok = cb1.cancellation_token.clone();
            let cancel_returned_true = Arc::new(AtomicBool::new(false));
            let cancel_flag = Arc::clone(&cancel_returned_true);
            *client.pre_writer_acquire_hook.lock().unwrap() = Some(Arc::new(move || {
                let cancelled = c_hook.cancel_callback(&cancel_tok);
                cancel_flag.store(cancelled, Ordering::SeqCst);
            }));

            let (dec1, grant1) = if registered {
                (
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-il-cancel".to_string(),
                        policy_handle: "policy:fixture-claude-interleave".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
            } else {
                (None, None)
            };
            let ans1 = client
                .resolve_callback(&cb1.callback_id, dec1, grant1)
                .expect("in-flight cancellation returns LateAnswerRejected");
            assert!(
                cancel_returned_true.load(Ordering::SeqCst),
                "cancel_callback in pre-writer window must succeed (registered={registered})"
            );
            assert_eq!(ans1.resolution, CallbackResolution::LateAnswerRejected);
            assert_eq!(ans1.late_reason, LateReason::RequestCancelled);
            assert!(!ans1.native_io_performed);
            assert!(
                written.0.lock().unwrap().is_empty(),
                "zero wire bytes may be emitted when callback is cancelled before writer acquisition (registered={registered})"
            );

            // Subcase B: 100ms callback TTL followed by 150ms pause before writer acquisition
            // rejects at the write boundary (`LateReason::DeadlineExpired`, 0 bytes).
            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-ttl",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_ttl",
                        "input": { "command": "echo ttl" }
                    }
                }),
            );
            let mut pending2 = Vec::new();
            for _ in 0..30 {
                pending2 = client.pending_callbacks();
                if !pending2.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(pending2.len(), 1);
            let cb2 = pending2[0].clone();

            *client.pre_writer_acquire_hook.lock().unwrap() = Some(Arc::new(|| {
                std::thread::sleep(Duration::from_millis(150));
            }));

            let (dec2, grant2) = if registered {
                (
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-il-ttl".to_string(),
                        policy_handle: "policy:fixture-claude-interleave".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
            } else {
                (None, None)
            };
            let ans2 = client
                .resolve_callback(&cb2.callback_id, dec2, grant2)
                .expect("write-boundary TTL expiry returns LateAnswerRejected");
            assert_eq!(ans2.resolution, CallbackResolution::LateAnswerRejected);
            assert_eq!(ans2.late_reason, LateReason::DeadlineExpired);
            assert!(!ans2.native_io_performed);
            assert!(
                written.0.lock().unwrap().is_empty(),
                "zero wire bytes may be emitted when callback TTL expires before writer acquisition (registered={registered})"
            );

            // Subcase C: 900 KB callback payload whose JSON serialization finishes after the
            // 100ms callback TTL expires is blocked by the post-serialization / pre-write fence
            // (`LateReason::DeadlineExpired`, 0 wire bytes).
            let large_blob = "x".repeat(900_000);
            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-post-ser-ttl",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_post_ser_ttl",
                        "input": { "command": "echo post-ser", "blob": large_blob }
                    }
                }),
            );
            let mut pending3 = Vec::new();
            for _ in 0..50 {
                pending3 = client.pending_callbacks();
                if !pending3.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(pending3.len(), 1);
            let cb3 = pending3[0].clone();

            client.writer.lock().unwrap().post_serialize_pre_write_hook = Some(Arc::new(|| {
                std::thread::sleep(Duration::from_millis(120));
            }));

            let (dec3, grant3) = if registered {
                (
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-il-post-ser-ttl".to_string(),
                        policy_handle: "policy:fixture-claude-interleave".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
            } else {
                (None, None)
            };
            let ans3 = client
                .resolve_callback(&cb3.callback_id, dec3, grant3)
                .expect("post-serialization TTL expiry returns LateAnswerRejected");
            assert_eq!(ans3.resolution, CallbackResolution::LateAnswerRejected);
            assert_eq!(ans3.late_reason, LateReason::DeadlineExpired);
            assert!(!ans3.native_io_performed);
            assert!(
                written.0.lock().unwrap().is_empty(),
                "zero wire bytes may be emitted when callback TTL expires during JSON serialization (registered={registered})"
            );
            let ans3_dt = OffsetDateTime::parse(&ans3.presented_at, &Rfc3339).unwrap();
            let cb3_dl = OffsetDateTime::parse(&cb3.deadline_at, &Rfc3339).unwrap();
            assert!(
                ans3_dt > cb3_dl,
                "expired callback answer must record post-deadline presented_at ({ans3_dt} <= {cb3_dl})"
            );

            drop(tx);
            client.join_reader_thread().unwrap();
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn post_serialize_pre_write_fences_block_approve_on_concurrent_unknown_or_turn_completion() {
        let sid = "sess-interleave-unknown-complete";
        let prompt = "interleaving unknown and turn completion prompt";

        // Case 1: Concurrent `Unknown` latch after JSON serialization but before `write_raw_bytes`
        // blocks `Approve` with `CallbackResolutionError` and zero wire bytes.
        {
            let (tx, rx) = mpsc::channel();
            let written = VecWriter::default();
            let client = Arc::new(
                ClaudeControllerClient::from_stdio_streams(
                    test_attachment(sid),
                    ClaudeClientConfig {
                        adapter_confidence: AgentAdapterConfidence::Qualified,
                        callback_handler_registered: true,
                        rpc_timeout: Duration::from_millis(300),
                        callback_ttl: Duration::from_secs(5),
                        ..Default::default()
                    },
                    BufReader::new(PipeReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    }),
                    written.clone(),
                )
                .unwrap(),
            );

            let tx_start = tx.clone();
            let written_start = written.clone();
            let start_peer = std::thread::spawn(move || {
                while written_start.0.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "command_lifecycle",
                        "command_uuid": "turn-il-unk",
                        "state": "started",
                        "session_id": sid
                    }),
                );
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "turn-il-unk",
                        "session_id": sid,
                        "isReplay": true,
                        "message": { "role": "user", "content": prompt }
                    }),
                );
            });
            let r1 = start_req(
                sid,
                "req-il-unk",
                "claim-il-unk",
                "del-il-unk",
                "turn-il-unk",
                prompt,
            );
            assert_eq!(
                client.dispatch(&r1, Some(prompt)).outcome,
                OutcomeStatus::Accepted
            );
            start_peer.join().unwrap();
            written.0.lock().unwrap().clear();

            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-unk",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_unk",
                        "input": { "command": "echo unk" }
                    }
                }),
            );
            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-unk-scrub",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_unk_scrub",
                        "input": { "command": "echo unk_secret" }
                    }
                }),
            );
            let mut pending = Vec::new();
            for _ in 0..30 {
                pending = client.pending_callbacks();
                if pending.len() == 2 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(pending.len(), 2);
            let cb_unk = pending
                .iter()
                .find(|c| c.native_request_id == "cb-il-unk")
                .unwrap()
                .clone();

            let tx_hook = tx.clone();
            let client_hook = Arc::clone(&client);
            client.writer.lock().unwrap().post_serialize_pre_write_hook =
                Some(Arc::new(move || {
                    send_frame(
                        &tx_hook,
                        &serde_json::json!({
                            "type": "assistant",
                            "session_id": "foreign-session-id"
                        }),
                    );
                    let c = Arc::clone(&client_hook);
                    std::thread::spawn(move || {
                        for _ in 0..30 {
                            let _ = c.drain_observations();
                            if c.state.lock().unwrap().local_target_state
                                == ObservedTargetState::Unknown
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    })
                    .join()
                    .unwrap();
                }));

            let err = client
                .resolve_callback(
                    &cb_unk.callback_id,
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-il-unk".to_string(),
                        policy_handle: "policy:fixture-claude-interleave".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
                .expect_err("Approve must fail closed if Unknown latches before wire write");
            assert!(!err.native_io_performed);
            assert_eq!(err.source.kind(), io::ErrorKind::InvalidData);
            assert!(
                written.0.lock().unwrap().is_empty(),
                "zero wire bytes may be emitted when Unknown latches before callback write"
            );
            assert!(
                client
                    .state
                    .lock()
                    .unwrap()
                    .tracked_callbacks
                    .values()
                    .all(|t| t.original_tool_input == Value::Null),
                "clear_active_turn on Unknown latch must scrub retained original_tool_input across all tracked callbacks"
            );

            drop(tx);
            client.join_reader_thread().unwrap();
        }

        // Case 2: Concurrent `TurnCompleted` after JSON serialization but before `write_raw_bytes`
        // blocks callback answer with `LateReason::TurnAlreadyCompleted` and zero wire bytes.
        for registered in [true, false] {
            let (tx, rx) = mpsc::channel();
            let written = VecWriter::default();
            let client = Arc::new(
                ClaudeControllerClient::from_stdio_streams(
                    test_attachment(sid),
                    ClaudeClientConfig {
                        adapter_confidence: AgentAdapterConfidence::Qualified,
                        callback_handler_registered: registered,
                        rpc_timeout: Duration::from_millis(300),
                        callback_ttl: Duration::from_secs(5),
                        ..Default::default()
                    },
                    BufReader::new(PipeReader {
                        rx,
                        buf: Vec::new(),
                        pos: 0,
                    }),
                    written.clone(),
                )
                .unwrap(),
            );

            let tx_start = tx.clone();
            let written_start = written.clone();
            let start_peer = std::thread::spawn(move || {
                while written_start.0.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "command_lifecycle",
                        "command_uuid": "turn-il-done",
                        "state": "started",
                        "session_id": sid
                    }),
                );
                send_frame(
                    &tx_start,
                    &serde_json::json!({
                        "type": "user",
                        "uuid": "turn-il-done",
                        "session_id": sid,
                        "isReplay": true,
                        "message": { "role": "user", "content": prompt }
                    }),
                );
            });
            let r1 = start_req(
                sid,
                "req-il-done",
                "claim-il-done",
                "del-il-done",
                "turn-il-done",
                prompt,
            );
            assert_eq!(
                client.dispatch(&r1, Some(prompt)).outcome,
                OutcomeStatus::Accepted
            );
            start_peer.join().unwrap();
            written.0.lock().unwrap().clear();

            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-done",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_done",
                        "input": { "command": "echo done" }
                    }
                }),
            );
            send_frame(
                &tx,
                &serde_json::json!({
                    "type": "control_request",
                    "request_id": "cb-il-scrub",
                    "request": {
                        "subtype": "can_use_tool",
                        "tool_name": "Bash",
                        "tool_use_id": "toolu_il_scrub",
                        "input": { "command": "echo sensitive_arg" }
                    }
                }),
            );
            let mut pending = Vec::new();
            for _ in 0..30 {
                pending = client.pending_callbacks();
                if pending.len() == 2 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(pending.len(), 2);
            let cb_done = pending
                .iter()
                .find(|c| c.native_request_id == "cb-il-done")
                .unwrap()
                .clone();
            let cb_scrub = pending
                .iter()
                .find(|c| c.native_request_id == "cb-il-scrub")
                .unwrap()
                .clone();
            assert_ne!(
                client.state.lock().unwrap().tracked_callbacks[&cb_scrub.callback_id]
                    .original_tool_input,
                Value::Null
            );

            let tx_hook = tx.clone();
            let client_hook = Arc::clone(&client);
            client.writer.lock().unwrap().post_serialize_pre_write_hook =
                Some(Arc::new(move || {
                    send_frame(
                        &tx_hook,
                        &serde_json::json!({
                            "type": "result",
                            "subtype": "success",
                            "is_error": false,
                            "terminal_reason": "completed",
                            "session_id": sid,
                            "user_message_uuid": "turn-il-done"
                        }),
                    );
                    let c = Arc::clone(&client_hook);
                    std::thread::spawn(move || {
                        for _ in 0..30 {
                            let _ = c.drain_observations();
                            if c.state.lock().unwrap().local_target_state
                                == ObservedTargetState::Idle
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    })
                    .join()
                    .unwrap();
                }));

            let (dec, grant) = if registered {
                (
                    Some(GrantDecision::Approve),
                    Some(CallbackAuthorizationGrant {
                        grant_id: "grant-il-done".to_string(),
                        policy_handle: "policy:fixture-claude-interleave".to_string(),
                        decision: GrantDecision::Approve,
                    }),
                )
            } else {
                (None, None)
            };
            let ans = client
                .resolve_callback(&cb_done.callback_id, dec, grant)
                .expect("post-serialization turn completion returns LateAnswerRejected");
            assert_eq!(ans.resolution, CallbackResolution::LateAnswerRejected);
            assert_eq!(ans.late_reason, LateReason::TurnAlreadyCompleted);
            assert!(!ans.native_io_performed);
            assert!(
                written.0.lock().unwrap().is_empty(),
                "zero wire bytes may be emitted when turn completes before callback write (registered={registered})"
            );
            assert!(
                client
                    .state
                    .lock()
                    .unwrap()
                    .tracked_callbacks
                    .values()
                    .all(|t| t.original_tool_input == Value::Null),
                "clear_active_turn must scrub retained original_tool_input across all tracked callbacks"
            );

            drop(tx);
            client.join_reader_thread().unwrap();
        }
    }
}
