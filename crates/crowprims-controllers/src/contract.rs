//! Strongly-typed `controllers/v0` contract data structures.
//!
//! All structures carry `#[serde(deny_unknown_fields)]` to enforce the closed
//! JSON Schema 2020-12 definitions in `schemas/crowprims/controllers/v0/`.

use serde::{Deserialize, Serialize};

/// Supported coding-harness families under `controllers/v0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessKind {
    /// `OpenAI` Codex CLI / app-server.
    Codex,
    /// xAI Grok Build ACP.
    Grok,
    /// Anthropic Claude Code.
    #[serde(rename = "claude-code")]
    Claude,
    /// `OpenCode` v2.
    Opencode,
}

/// Pinned `agent_seat_class` dimension (`3leaps/crucible` `v0.2.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentSeatClass {
    /// Interactive foreground operator seat.
    Live,
    /// Owned headless seat.
    Headless,
    /// Hosted remote seat.
    Hosted,
}

/// Pinned `agent_control_surface` dimension (`3leaps/crucible` `v0.2.7`),
/// excluding `interactive-ui` and `unknown` per `ADR-0001`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentControlSurface {
    /// Bounded CLI invocation surface.
    Invocation,
    /// Structured session/daemon API (`stdio` or `unix-socket`).
    SessionApi,
    /// In-process embedded API.
    EmbeddedApi,
}

/// Pinned `agent_transport` dimension (`3leaps/crucible` `v0.2.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentTransport {
    /// Child process standard I/O pipes.
    Stdio,
    /// Local Unix domain socket (`AF_UNIX`).
    UnixSocket,
    /// Windows named pipe.
    NamedPipe,
    /// Loopback / network TCP socket.
    Tcp,
    /// In-process memory channel.
    InProcess,
}

/// Pinned `agent_adapter_confidence` dimension (`3leaps/crucible` `v0.2.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentAdapterConfidence {
    /// Unassessed confidence (blocks dispatch).
    Unknown,
    /// Contract-checked against fixtures, not yet qualified on host build.
    NeverQualified,
    /// Known broken against target runtime build (blocks dispatch).
    KnownBroken,
    /// Runtime build or schema drifted from pin (blocks dispatch).
    DriftOrStale,
    /// Pin matches without observed drift, not yet qualified.
    UntestedNoDrift,
    /// Qualified against exact runtime binary and dialect pin.
    Qualified,
}

impl AgentAdapterConfidence {
    /// Returns `true` when this confidence level blocks runtime dispatch under `SEM-C10`.
    #[must_use]
    pub const fn blocks_dispatch(self) -> bool {
        matches!(self, Self::Unknown | Self::KnownBroken | Self::DriftOrStale)
    }
}

/// Target identity kind bound to an attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetKind {
    /// Thread-scoped target (e.g., Codex `threadId`).
    Thread,
    /// Session-scoped target (e.g., ACP `sessionId`).
    Session,
    /// Invocation-cell target.
    InvocationCell,
}

/// Pinned target identity inside an [`AttachmentHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetIdentity {
    /// Target kind (`thread` or `session`).
    pub target_kind: TargetKind,
    /// Native harness thread or session identifier.
    pub native_target_id: String,
    /// Must be `true` on every valid controller attachment.
    pub single_target_pinned: bool,
}

/// Sanctioned endpoint coordinate kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointKind {
    /// Owned child process stdio pipes (`stdio://`).
    OwnedChildStdio,
    /// RFC 6455 WebSocket over a Unix domain socket (`unix://`).
    UnixSocketWebsocket,
    /// Line-delimited JSON over a Unix domain socket.
    UnixSocketNdjson,
    /// Loopback HTTP endpoint.
    LoopbackHttp,
}

/// Opaque endpoint coordinate supplied by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointCoordinate {
    /// Endpoint framing and transport kind.
    pub kind: EndpointKind,
    /// Opaque host locator handle (no raw filesystem paths in exported records).
    pub locator_handle: String,
    /// Explicit host opt-in when attaching to a shared user-level daemon socket.
    pub shared_daemon_opt_in: bool,
}

/// Host-supplied opaque attachment handle (`crowprims/controllers/attachment-handle/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentHandle {
    /// Contract identifier (`"crowprims/controllers/attachment-handle/v0"`).
    pub contract: String,
    /// Opaque attachment identifier.
    pub attachment_id: String,
    /// Target harness family.
    pub harness: HarnessKind,
    /// Seat class (`live`, `headless`, or `hosted`).
    pub seat_class: AgentSeatClass,
    /// Control surface (`invocation`, `session-api`, or `embedded-api`).
    pub control_surface: AgentControlSurface,
    /// Transport (`stdio`, `unix-socket`, etc.).
    pub transport: AgentTransport,
    /// Monotonic owner generation (`>= 1`).
    pub owner_generation: u64,
    /// Whether this controller holds sole write access to the target session.
    pub exclusive_writer: bool,
    /// Host policy handle bound to this attachment.
    pub policy_handle: String,
    /// Opaque host credentials handle (never raw secret material).
    pub credentials_handle: String,
    /// Single-target identity bound to this attachment.
    pub target_identity: TargetIdentity,
    /// Opaque endpoint coordinate.
    pub endpoint: EndpointCoordinate,
}

/// Class 3 controller operations (`crowprims/controllers/operation-request/v0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControllerOperation {
    /// Start a new turn on a verified-idle exclusive attachment.
    StartTurn,
    /// Queue a turn without steering an active turn (`thread/queue/add`).
    QueueTurn,
    /// Modify an in-progress turn (unsupported on Codex; `turn/steer` is forbidden).
    ModifyInProgressTurn,
    /// Interrupt an active turn (`turn/interrupt`).
    Interrupt,
    /// Reconcile target turn and queue state (`thread/turns/list`, `thread/queue/list`).
    ReconcileTargetState,
    /// Rejoin an already-live session on an owned attachment (`thread/resume`).
    RejoinOwnedAttachment,
}

/// Request origin (`host-command`, `signal-wake`, or `reconciliation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationOrigin {
    /// Direct host command (seat-manager host or operator).
    HostCommand,
    /// Signal wake (signal-wake host); restricted to `start-turn` and `queue-turn` (`SEM-C04`).
    SignalWake,
    /// Reconciliation origin (`reconcile-target-state`).
    Reconciliation,
}

/// Single-use durable host authorization fence (`SEM-C02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationFence {
    /// Unique claim identifier.
    pub claim_id: String,
    /// Unique delivery identifier.
    pub delivery_id: String,
    /// Lowercase hex SHA-256 of the authorized payload (`64` hex chars).
    pub content_sha256: String,
    /// Owner generation for which this fence was committed.
    pub attachment_generation: u64,
    /// Must be `true` before any state-changing dispatch.
    pub durable_fence_committed: bool,
    /// Operation granted by this fence.
    pub operation_grant: ControllerOperation,
}

/// Target state observed prior to dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservedTargetState {
    /// Target has no active turn.
    Idle,
    /// Target has an active turn in flight.
    InProgress,
    /// Target state is unknown / unreconciled.
    Unknown,
    /// Precondition state is not applicable to this operation.
    NotApplicable,
}

/// Precondition record carried by an [`OperationRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationPrecondition {
    /// Whether `start-turn` requires verified idle state.
    pub requires_verified_idle: bool,
    /// Observed target state at request construction.
    pub observed_target_state: ObservedTargetState,
}

/// Narrow, posture-free input metadata (`crowprims/controllers/operation-request/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrowInput {
    /// Client correlation identifier (`clientUserMessageId`).
    pub client_correlation_id: String,
    /// Lowercase hex SHA-256 of the text payload (`64` hex chars).
    pub content_sha256: String,
    /// UTF-8 byte length of the text payload.
    pub text_bytes: usize,
    /// Active turn ID to interrupt (required when `operation == Interrupt`).
    pub interrupt_turn_id: Option<String>,
}

/// Class 3 controller operation request (`crowprims/controllers/operation-request/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRequest {
    /// Contract identifier (`"crowprims/controllers/operation-request/v0"`).
    pub contract: String,
    /// Unique request identifier.
    pub request_id: String,
    /// Target attachment identifier.
    pub attachment_id: String,
    /// Target attachment generation.
    pub attachment_generation: u64,
    /// Target native thread/session ID.
    pub target_id: String,
    /// Requested Class 3 operation.
    pub operation: ControllerOperation,
    /// Origin (`host-command` or `signal-wake`).
    pub origin: OperationOrigin,
    /// Single-use durable authorization fence (`None` only for `reconcile-target-state`).
    pub authorization: Option<AuthorizationFence>,
    /// Target state precondition.
    pub precondition: OperationPrecondition,
    /// Narrow input metadata (`None` for `reconcile-target-state` and `rejoin-owned-attachment`).
    pub input: Option<NarrowInput>,
}

/// Four-state operation outcome (`ADR-0001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeStatus {
    /// Rejected before any native I/O occurred.
    NotSent,
    /// Sent to the peer and explicitly rejected by the native protocol.
    NativeRejected,
    /// Sent to the peer and accepted by the native protocol.
    Accepted,
    /// Ambiguous outcome (timeout, disconnect, or unreconciled state); never blind-retry.
    Unknown,
}

/// Outcome reason code (`crowprims/controllers/operation-outcome/v0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeReasonCode {
    /// No error (`accepted` outcome).
    None,
    /// `target_id` or `attachment_id` mismatched attachment (`SEM-C01`).
    TargetMismatchPreIo,
    /// Authorization fence digest or grant mismatched (`SEM-C02`).
    DigestMismatchPreIo,
    /// `attachment_generation` mismatched `owner_generation` (`SEM-C02`).
    GenerationMismatchPreIo,
    /// `start-turn` refused because target is not verified idle (`SEM-C03`).
    TargetNotIdlePreIo,
    /// UDS `remoteControl/status/read` was missing or not `"disabled"` (`SEM-C02`).
    RemoteControlActivePreIo,
    /// Experimental surface, unsupported op, or confidence gate refused pre-I/O (`SEM-C10`).
    ExperimentalSurfaceDisabledPreIo,
    /// Blind retry refused before target-state reconciliation (`SEM-C06`).
    UnreconciledPriorUnknownPreIo,
    /// Peer returned a JSON-RPC error object.
    NativeProtocolError,
    /// Transport timed out after send (`SEM-C05`).
    TransportTimeout,
    /// Peer disconnected after send (`SEM-C05`).
    DisconnectAfterSend,
    /// Peer acknowledgement was lost (`SEM-C05`).
    LostAcknowledgement,
    /// Host Class 1/2 acknowledgement was lost (`SEM-C05`).
    LostHostClass12Ack,
    /// `start-turn` encountered `unknown` target state without native I/O (`SEM-C03`).
    UnreconciledInProgressState,
}

/// Native wire correlation metadata recorded when `native_io_performed == true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCorrelation {
    /// Native RPC method invoked (e.g., `"turn/start"`, `"thread/queue/add"`).
    pub native_method: String,
    /// Native JSON-RPC request ID string.
    pub native_request_id: String,
    /// Pinned native thread/session ID.
    pub thread_id: String,
    /// Native turn ID (when assigned or targeted).
    pub turn_id: Option<String>,
    /// Native queue item ID (when assigned by `thread/queue/add`).
    pub queue_item_id: Option<String>,
    /// Echoed caller correlation ID (`clientUserMessageId`).
    pub client_correlation_id: Option<String>,
}

/// Target state reported by `reconcile-target-state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReconciledTargetState {
    /// No turn is currently active on the target thread.
    Idle,
    /// A turn is currently `inProgress` on the target thread.
    InProgress,
    /// State could not be determined.
    Unknown,
}

/// Content-free reconciliation snapshot returned by `reconcile-target-state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationSnapshot {
    /// Reconciled thread status (`idle`, `in-progress`, or `unknown`).
    pub thread_status: ReconciledTargetState,
    /// Client correlation IDs currently waiting in `thread/queue/list`.
    pub queued_client_correlation_ids: Vec<String>,
    /// Client correlation IDs already materialized in `thread/turns/list`.
    pub observed_turn_client_ids: Vec<String>,
}

/// Class 3 operation outcome (`crowprims/controllers/operation-outcome/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationOutcome {
    /// Contract identifier (`"crowprims/controllers/operation-outcome/v0"`).
    pub contract: String,
    /// Bound request identifier.
    pub request_id: String,
    /// Bound attachment identifier.
    pub attachment_id: String,
    /// Bound attachment generation.
    pub attachment_generation: u64,
    /// Bound operation.
    pub operation: ControllerOperation,
    /// Four-state outcome (`not-sent`, `native-rejected`, `accepted`, `unknown`).
    pub outcome: OutcomeStatus,
    /// Whether bytes were written to the native transport.
    pub native_io_performed: bool,
    /// Whether caller may retry without first running `reconcile-target-state`.
    pub retry_permitted_without_reconcile: bool,
    /// Reason code explaining refusal, rejection, or ambiguity.
    pub reason_code: OutcomeReasonCode,
    /// Native correlation metadata (`Some` whenever `native_io_performed == true`).
    pub native_correlation: Option<NativeCorrelation>,
    /// Reconciliation snapshot (`Some` when `operation == ReconcileTargetState` and `outcome == Accepted`).
    pub reconciliation_snapshot: Option<ReconciliationSnapshot>,
}

/// Attribution classification for an [`ObservationRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventAttribution {
    /// Carries an explicit `threadId` matching the pinned target.
    Attributed,
    /// Session-wide notification without `threadId` (never proves a new turn).
    SessionScopedUnattributed,
}

/// Normalized Class 4 observation event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservationEventKind {
    /// `thread/started`
    ThreadStarted,
    /// `thread/status/changed`
    ThreadStatusChanged,
    /// `turn/started`
    TurnStarted,
    /// `turn/completed`
    TurnCompleted,
    /// `turn/interrupted`
    TurnInterrupted,
    /// `thread/queue/itemAdded`
    QueueItemAdded,
    /// `thread/queue/itemDrained`
    QueueItemDrained,
    /// `item/started` or `item/completed`
    ItemLifecycle,
    /// `mcpServer/startupStatus/updated`
    McpStartupStatus,
    /// Other session-scoped notification (e.g. `account/rateLimits/updated`).
    SessionUnsolicited,
    /// Explicit coverage gap marker.
    CoverageGap,
}

/// Coverage gap reason on an [`ObservationRecord`] or [`EvidenceExport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageGapReason {
    /// Frames were dropped due to buffer limits.
    DroppedFrames,
    /// A wire frame failed JSON parsing.
    UnparsedFrame,
    /// Notification lacked target attribution.
    UnattributedNotification,
    /// Transport reached EOF while a turn was in progress.
    EofMidTurn,
    /// Reconnection window gap.
    ReconnectWindow,
}

/// Correlation metadata nested inside an [`ObservationRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationCorrelation {
    /// Native request ID if present.
    pub request_id: Option<String>,
    /// Native thread ID (`Some` when `attribution == Attributed`).
    pub thread_id: Option<String>,
    /// Native turn ID if present on the frame.
    pub turn_id: Option<String>,
    /// Native item ID if present on the frame.
    pub item_id: Option<String>,
    /// Client correlation ID if present on the frame.
    pub client_correlation_id: Option<String>,
}

/// Turn status reported on an [`ObservationRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservedTurnStatus {
    /// Turn is in progress.
    InProgress,
    /// Turn completed.
    Completed,
    /// Turn was interrupted.
    Interrupted,
    /// Turn failed.
    Failed,
    /// Turn status is not applicable to this notification.
    NotApplicable,
}

/// Content-free Class 4 observation record (`crowprims/controllers/observation-record/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationRecord {
    /// Contract identifier (`"crowprims/controllers/observation-record/v0"`).
    pub contract: String,
    /// Unique observation identifier.
    pub observation_id: String,
    /// Bound attachment identifier.
    pub attachment_id: String,
    /// Bound attachment generation.
    pub attachment_generation: u64,
    /// Monotonic sequence number (`>= 1`).
    pub sequence: u64,
    /// RFC 3339 UTC timestamp.
    pub observed_at: String,
    /// Attribution (`attributed` vs `session-scoped-unattributed`).
    pub attribution: EventAttribution,
    /// Normalized event kind.
    pub event_kind: ObservationEventKind,
    /// Native notification method name.
    pub native_method: String,
    /// Correlation identifiers.
    pub correlation: ObservationCorrelation,
    /// Observed turn status.
    pub turn_status: ObservedTurnStatus,
    /// Whether this event proves a new turn started (`false` when unattributed).
    pub proves_new_turn: bool,
    /// Always `false` (no transcript or prompt content retained).
    pub content_retained: bool,
    /// Coverage gaps recorded on this observation.
    pub coverage_gaps: Vec<CoverageGapReason>,
}

/// Harness-originated permission callback kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallbackKind {
    /// `item/commandExecution/requestApproval`
    CommandApproval,
    /// `item/fileChange/requestApproval`
    FilePermission,
    /// MCP tool execution approval callback.
    McpToolApproval,
    /// Clarification callback.
    Clarification,
    /// Unknown server-originated request.
    UnknownRequest,
}

/// Harness-originated permission callback request (`crowprims/controllers/callback-request/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackRequest {
    /// Contract identifier (`"crowprims/controllers/callback-request/v0"`).
    pub contract: String,
    /// Unique callback identifier.
    pub callback_id: String,
    /// Bound attachment identifier.
    pub attachment_id: String,
    /// Bound attachment generation.
    pub attachment_generation: u64,
    /// Bound native turn ID.
    pub turn_id: String,
    /// Native JSON-RPC server request ID.
    pub native_request_id: String,
    /// Callback category.
    pub callback_kind: CallbackKind,
    /// Native request method name.
    pub native_method: String,
    /// RFC 3339 timestamp when received.
    pub received_at: String,
    /// RFC 3339 deadline timestamp.
    pub deadline_at: String,
    /// Opaque cancellation token.
    pub cancellation_token: String,
    /// Whether a host callback handler is registered on this attachment.
    pub handler_registered: bool,
    /// Pinned native refusal method/token when `handler_registered == false`.
    pub pinned_refusal_method: String,
}

/// Resolution of a [`CallbackRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallbackResolution {
    /// Host policy explicitly approved the request within deadline.
    HostApproved,
    /// Host policy explicitly denied the request within deadline.
    HostDenied,
    /// No handler was registered; controller emitted pinned refusal (`SEM-C09`).
    AbsentHandlerRefused,
    /// Answer arrived after deadline, cancellation, turn completion, or generation change (`SEM-C08`).
    LateAnswerRejected,
}

/// Host callback decision (`approve` or `deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GrantDecision {
    /// Approve the single native request.
    Approve,
    /// Deny the single native request.
    Deny,
}

/// Host authorization grant serialized on a [`CallbackAnswer`] (`$defs/host_grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackAuthorizationGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Policy handle (must match `attachment.policy_handle`).
    pub policy_handle: String,
    /// Decision (`approve` or `deny`).
    pub decision: GrantDecision,
}

/// Reason why a callback answer was rejected as late (`SEM-C08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LateReason {
    /// Answer was on time (`resolution != LateAnswerRejected`).
    None,
    /// `presented_at > deadline_at`.
    DeadlineExpired,
    /// Request was cancelled before presentation (`"cancelled"`).
    #[serde(rename = "cancelled")]
    RequestCancelled,
    /// Turn already completed before presentation (`"request-already-completed"`).
    #[serde(rename = "request-already-completed")]
    TurnAlreadyCompleted,
    /// `current_attachment_generation != request.attachment_generation` (`"generation-changed"`).
    #[serde(rename = "generation-changed")]
    GenerationStale,
}

/// Native acknowledgement status for an absent-handler refusal (`SEM-C09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeAckStatus {
    /// Peer explicitly confirmed the denial outcome.
    ConfirmedDenial,
    /// Peer provides no ack for client responses, or transport failed before confirmation.
    Unknown,
}

/// Failure reason when `native_ack_status == Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalFailureReason {
    /// No failure (`native_ack_status == ConfirmedDenial`).
    None,
    /// Refusal response timed out.
    Timeout,
    /// Transport disconnected during/after refusal write.
    Disconnect,
    /// Peer protocol provides no confirmation of client refusal receipt.
    LostAcknowledgement,
}

/// Receipt recorded when `resolution == AbsentHandlerRefused` (`SEM-C09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalReceipt {
    /// Pinned refusal method emitted (must match `request.pinned_refusal_method`).
    pub pinned_refusal_method: String,
    /// Whether the refusal frame write was attempted.
    pub pinned_refusal_emitted: bool,
    /// Honest acknowledgement status (`confirmed-denial` vs `unknown`).
    pub native_ack_status: NativeAckStatus,
    /// Failure reason when `native_ack_status == Unknown`.
    pub failure_reason: RefusalFailureReason,
}

/// Callback answer record (`crowprims/controllers/callback-answer/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackAnswer {
    /// Contract identifier (`"crowprims/controllers/callback-answer/v0"`).
    pub contract: String,
    /// Bound callback identifier.
    pub callback_id: String,
    /// Bound attachment identifier.
    pub attachment_id: String,
    /// Bound attachment generation.
    pub attachment_generation: u64,
    /// Bound turn ID.
    pub turn_id: String,
    /// Bound native request ID.
    pub native_request_id: String,
    /// Resolution (`host-approved`, `host-denied`, `absent-handler-refused`, `late-answer-rejected`).
    pub resolution: CallbackResolution,
    /// RFC 3339 timestamp when the answer was presented.
    pub presented_at: String,
    /// Host authorization grant (`Some` for `host-approved` / `host-denied`).
    pub grant: Option<CallbackAuthorizationGrant>,
    /// Late rejection reason (`None` unless `resolution == LateAnswerRejected`).
    pub late_reason: LateReason,
    /// Whether native I/O was performed (`false` whenever `resolution == LateAnswerRejected`).
    pub native_io_performed: bool,
    /// Refusal receipt (`Some` when `resolution == AbsentHandlerRefused`).
    pub refusal_receipt: Option<RefusalReceipt>,
}

/// Surface stability classification (`capability-report/v0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurfaceStability {
    /// Stable protocol surface.
    Stable,
    /// Experimental surface requiring explicit host opt-in (`allow_experimental == true`).
    Experimental,
    /// Operation is not supported on this dialect/transport.
    NotSupported,
}

/// Wire envelope family (`capability-report/v0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnvelopeKind {
    /// Line-delimited JSON-RPC-shaped frames without `"jsonrpc"` (`codex app-server` stdio).
    CodexAppServerNdjson,
    /// RFC 6455 WebSocket text frames over `AF_UNIX` (`codex app-server --listen unix://`).
    CodexAppServerUdsWebsocket,
    /// JSON-RPC 2.0 over NDJSON (`grok` ACP).
    #[serde(rename = "acp-jsonrpc-2.0")]
    AcpJsonrpc2_0,
    /// `OpenCode` v2 HTTP API.
    OpencodeHttpV2,
    /// Claude Code stream-json.
    ClaudeStreamJson,
}

/// Correlation semantics declared by a [`CapabilityReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelationSemantics {
    /// Wire envelope family.
    pub envelope_kind: EnvelopeKind,
    /// Whether the native server deduplicates repeated `client_correlation_id` values.
    pub server_side_deduplication: bool,
    /// Whether list reconciliation is required after an `unknown` outcome.
    pub requires_list_reconciliation: bool,
    /// Native notification method signaling turn completion.
    pub turn_completion_signal: String,
}

/// Per-operation capability descriptor (`capability-report/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationDescriptor {
    /// Whether this operation is supported by the dialect pin.
    pub supported: bool,
    /// Native RPC method name (`None` when `supported == false`).
    pub native_method: Option<String>,
    /// Surface stability (`stable`, `experimental`, or `not-supported`).
    pub surface_stability: SurfaceStability,
    /// Categorical confidence for this operation.
    pub confidence: AgentAdapterConfidence,
}

/// Full operation capability table (`capability-report/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityOperations {
    /// `start-turn` descriptor.
    pub start_turn: OperationDescriptor,
    /// `queue-turn` descriptor.
    pub queue_turn: OperationDescriptor,
    /// `modify-in-progress-turn` descriptor.
    pub modify_in_progress_turn: OperationDescriptor,
    /// `interrupt` descriptor.
    pub interrupt: OperationDescriptor,
    /// `reconcile-target-state` descriptor.
    pub reconcile_target_state: OperationDescriptor,
    /// `rejoin-owned-attachment` descriptor.
    pub rejoin_owned_attachment: OperationDescriptor,
}

/// Categorical capability report (`crowprims/controllers/capability-report/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityReport {
    /// Contract identifier (`"crowprims/controllers/capability-report/v0"`).
    pub contract: String,
    /// Adapter identifier (`"codex-app-server-stdio"` or `"codex-app-server-uds"`).
    pub adapter_id: String,
    /// Adapter crate revision.
    pub adapter_revision: String,
    /// Target harness family.
    pub harness: HarnessKind,
    /// Dialect pin identifier (`"codex-app-server-0.163.0-stdio-ndjson"` or `"codex-app-server-0.166.0-uds-websocket"`).
    pub protocol_pin: String,
    /// Pinned runtime version string.
    pub runtime_version_pin: String,
    /// Pinned runtime executable SHA-256 (`64` lowercase hex chars).
    pub runtime_executable_sha256: String,
    /// Seat class.
    pub seat_class: AgentSeatClass,
    /// Control surface.
    pub control_surface: AgentControlSurface,
    /// Transport.
    pub transport: AgentTransport,
    /// Categorical adapter confidence.
    pub adapter_confidence: AgentAdapterConfidence,
    /// Adapter-level surface stability (`stable` or `experimental`).
    pub surface_stability: SurfaceStability,
    /// Exposed action classes (always `[3, 4]`).
    pub exposed_action_classes: Vec<u8>,
    /// Correlation and deduplication semantics.
    pub correlation_semantics: CorrelationSemantics,
    /// Per-operation descriptors.
    pub operations: CapabilityOperations,
}

/// Attachment summary in [`EvidenceExport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedAttachmentSummary {
    /// Attachment ID.
    pub attachment_id: String,
    /// Attachment generation.
    pub attachment_generation: u64,
    /// Transport.
    pub transport: AgentTransport,
    /// Whether attachment has exclusive writer access.
    pub exclusive_writer: bool,
    /// Pinned target ID.
    pub target_id: String,
}

/// Recorded outcome entry in [`EvidenceExport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedOutcomeRecord {
    /// Request ID.
    pub request_id: String,
    /// Operation.
    pub operation: ControllerOperation,
    /// Outcome status.
    pub outcome: OutcomeStatus,
    /// Whether native I/O was performed.
    pub native_io_performed: bool,
    /// Reason code.
    pub reason_code: OutcomeReasonCode,
    /// Native method invoked (`None` if `native_io_performed == false`).
    pub native_method: Option<String>,
    /// Target ID.
    pub target_id: String,
    /// Client correlation ID.
    pub client_correlation_id: Option<String>,
}

/// Refusal acknowledgement status in [`EvidenceExport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExportedRefusalAckStatus {
    /// Peer confirmed denial.
    ConfirmedDenial,
    /// Acknowledgement status unknown.
    Unknown,
    /// Not applicable (`resolution != AbsentHandlerRefused`).
    NotApplicable,
}

/// Recorded callback entry in [`EvidenceExport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedCallbackRecord {
    /// Callback ID.
    pub callback_id: String,
    /// Turn ID.
    pub turn_id: String,
    /// Native request ID.
    pub native_request_id: String,
    /// Callback resolution.
    pub resolution: CallbackResolution,
    /// Whether native I/O was performed.
    pub native_io_performed: bool,
    /// Refusal acknowledgement status.
    pub refusal_ack_status: ExportedRefusalAckStatus,
}

/// Recorded observation event entry in [`EvidenceExport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedObservationEvent {
    /// Monotonic sequence number.
    pub sequence: u64,
    /// Attribution classification.
    pub attribution: EventAttribution,
    /// Normalized event kind.
    pub event_kind: ObservationEventKind,
    /// Native method name.
    pub native_method: String,
    /// Native thread ID.
    pub thread_id: Option<String>,
    /// Native turn ID.
    pub turn_id: Option<String>,
    /// Whether this event proves a new turn started.
    pub proves_new_turn: bool,
}

/// Bounded, content-free test-driver seam evidence export (`crowprims/controllers/evidence-export/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceExport {
    /// Contract identifier (`"crowprims/controllers/evidence-export/v0"`).
    pub contract: String,
    /// Scenario identifier (`^fixture-[a-z0-9-]+$`).
    pub scenario_id: String,
    /// Adapter identifier.
    pub adapter_id: String,
    /// Dialect pin identifier.
    pub dialect_pin: String,
    /// Attachment summary.
    pub attachment: ExportedAttachmentSummary,
    /// Count of requests issued.
    pub requests_issued: usize,
    /// Recorded outcomes.
    pub outcomes_recorded: Vec<ExportedOutcomeRecord>,
    /// Recorded callbacks.
    pub callbacks_recorded: Vec<ExportedCallbackRecord>,
    /// Count of observations recorded.
    pub observations_recorded: usize,
    /// Recorded observation events.
    pub observation_events: Vec<ExportedObservationEvent>,
    /// Coverage gaps encountered (`dropped-frames`, `unparsed-frame`, etc.).
    pub coverage_gaps: Vec<CoverageGapReason>,
    /// Always `false` (no prompt or transcript content retained).
    pub content_retained: bool,
    /// Always `false` (no raw credentials retained).
    pub credentials_retained: bool,
}
