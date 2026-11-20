//! Feature-gated `OpenCode` v2 HTTP `/api/*` + SSE `/api/event` controller adapter (`feature = "opencode-http"`).
//!
//! Implements the `controllers/v0` contract for owned loopback HTTP server attachments
//! (`opencode-http-v2-2.2.5`, targeting `opencode serve --hostname 127.0.0.1 --port 0`),
//! verified against `opencode v2.2.5` (`abe4d88594bffb12b364375b8a6732d2d1f7a977195ed1a35c5c76f8e89c9e0e`).
//!
//! ## Loopback Ownership & Post-Connect / Pre-Write Credential Gate
//!
//! 1. **Pre-I/O attachment admission:** Refuses any shared daemon (`shared_daemon_opt_in == true`),
//!    non-exclusive writer (`exclusive_writer == false`), non-headless seat (`seat_class != Headless`),
//!    non-TCP transport (`transport != Tcp`), non-loopback endpoint (`endpoint.kind != LoopbackHttp`),
//!    or locator that is not strictly `loopback-http:127.0.0.1:<port>` (`port` in `1..=65535`).
//! 2. **Connection-bound peer ownership check before any credential write:**
//!    Every HTTP request and `/api/event` SSE subscription opens its `TcpStream` to `127.0.0.1:<port>`
//!    first and, **after `TcpStream::connect_timeout` completes in the kernel but before a single
//!    HTTP or `Authorization: Basic ...` byte is written to that stream**, invokes
//!    [`EstablishedConnectionVerifier::verify_established_connection`]. Because an already-established
//!    kernel TCP socket cannot be rerouted to a later listener that binds the port after `connect()`,
//!    verifying listener/child ownership post-connect and pre-write on every connection closes both
//!    initial port-selection races and post-verification listener-replacement (`check/use`) races.
//!    This gate is an OS socket-ownership + unreaped child-incarnation fence on `127.0.0.1`, not
//!    cryptographic TLS server authentication.
//! 3. **Turn Correlation Chain:**
//!    `POST /api/session/{id}/prompt` sends caller `metadata.client_correlation` (`client_correlation_id`)
//!    and returns `data.id` (`msg_...`) echoing `data.payload.metadata.client_correlation` and
//!    `data.payload.text`; `/api/event` then emits `session.inbox.enqueued` and
//!    `session.inbox.delivered` (`data.inboxID == data.id` + `data.item.payload.metadata.client_correlation`),
//!    followed by `session.step.started` (`data.assistantMessageID`) and `session.execution.succeeded`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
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
    ReconciledTargetState, ReconciliationSnapshot, RefusalFailureReason, RefusalReceipt,
    SurfaceStability, TargetKind,
};
use crate::ws_uds::sha256_hex;

/// Pinned adapter ID for `OpenCode` v2 HTTP `/api/*` + SSE `/api/event`.
pub const OPENCODE_HTTP_V2_ADAPTER_ID: &str = "opencode-http-v2-serve";
/// Pinned dialect ID for `OpenCode` v2 HTTP `/api/*` + SSE (`opencode v2.2.5`).
pub const OPENCODE_HTTP_V2_DIALECT_PIN: &str = "opencode-http-v2-2.2.5";
/// Pinned runtime version for `OpenCode` v2.
pub const OPENCODE_HTTP_V2_RUNTIME_VERSION: &str = "opencode v2.2.5";
/// Pinned binary SHA-256 for `opencode v2.2.5` (`darwin-arm64`).
pub const OPENCODE_HTTP_V2_BINARY_SHA256: &str =
    "abe4d88594bffb12b364375b8a6732d2d1f7a977195ed1a35c5c76f8e89c9e0e";
/// Pinned `/openapi.json` SHA-256 for `opencode v2.2.5`.
pub const OPENCODE_HTTP_V2_OPENAPI_SHA256: &str =
    "f5c4571bf7e9afc22a440875a746f593f988c4c31bf824f602601c04b20e6c8e";
/// Pinned refusal method token for `OpenCode` v2 `permission.asked`.
pub const OPENCODE_HTTP_V2_PINNED_REFUSAL_METHOD: &str =
    "POST /api/session/{sessionID}/permission/{requestID}/reply:reject";

/// Maximum content-free observations buffered in memory waiting for caller drainage.
pub const MAX_BUFFERED_OBSERVATIONS: usize = 256;
/// Maximum pending callbacks buffered in memory waiting for host resolution.
pub const MAX_PENDING_CALLBACKS: usize = 64;
/// Maximum non-matching SSE events pumped while waiting for a turn lifecycle or callback event.
pub const MAX_SSE_WAIT_EVENTS: usize = 256;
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
/// Qualified default page size for `GET /api/session/{sessionID}/message` in `opencode v2.2.5`.
pub const OPENCODE_DEFAULT_PAGE_SIZE: usize = 50;
/// Maximum paginated message pages fetched during `reconcile-target-state` (`21 * 50 = 1050 > MAX_TRACKED_HISTORY`).
pub const MAX_RECONCILE_PAGES: usize = 21;

const MAX_BOUNDED_TIMEOUT: Duration = Duration::from_secs(86_400);

fn clamp_timeout(d: Duration) -> Duration {
    d.min(MAX_BOUNDED_TIMEOUT)
}

fn deadline_after(d: Duration) -> Instant {
    let clamped = clamp_timeout(d);
    Instant::now()
        .checked_add(clamped)
        .unwrap_or_else(|| Instant::now() + MAX_BOUNDED_TIMEOUT)
}

/// Errors returned when constructing or verifying an [`OpencodeControllerClient`].
#[derive(Debug, Error)]
pub enum OpencodeAdapterError {
    /// Attachment violates structural `attachment-handle/v0` or `OpenCode` loopback HTTP constraints.
    #[error("invalid attachment handle: {0}")]
    InvalidAttachment(String),
    /// Connection-bound listener PID / child-incarnation verification failed before credential release.
    #[error("listener ownership verification failed before credential release: {0}")]
    ListenerOwnershipFailed(String),
    /// Transport I/O failed during setup or verification.
    #[error("transport setup failed: {0}")]
    TransportSetup(#[from] io::Error),
    /// Session ownership verification or SSE subscription failed.
    #[error("handshake or session ownership verification failed: {0}")]
    HandshakeFailed(String),
}

/// Typed transport failure when emitting a callback answer over the wire (`SEM-C07..SEM-C09`).
#[derive(Debug, Error)]
#[error(
    "callback resolution transport failure (native_io_performed={native_io_performed}): {source}"
)]
pub struct CallbackResolutionError {
    /// Identifier of the callback request that failed to transmit.
    pub callback_id: String,
    /// Native permission request ID (`per_...`) of the callback.
    pub native_request_id: String,
    /// Attempted host grant decision (`Some(Approve | Deny)` for registered handler, `None` for absent handler).
    pub attempted_decision: Option<GrantDecision>,
    /// Validated host authorization grant (if `handler_registered == true`).
    pub grant: Option<CallbackAuthorizationGrant>,
    /// `true` if one or more bytes reached the socket before the write/response failed;
    /// `false` if zero bytes were written (e.g. post-connect listener PID gate refused pre-write).
    pub native_io_performed: bool,
    /// Underlying transport I/O error.
    #[source]
    pub source: io::Error,
}

/// Verifies on every established `TcpStream` — after `TcpStream::connect` completes in the kernel
/// and **before** any HTTP or `Authorization` bytes are written — that the peer listener on
/// `127.0.0.1:<port>` is still exclusively owned by the supervised child (`expected_listener_pid`).
pub trait EstablishedConnectionVerifier: Send + Sync {
    /// Returns `Ok(())` only if `peer_addr` is on `127.0.0.1` and the listening socket on
    /// `peer_addr` is currently owned exclusively by `expected_listener_pid`.
    ///
    /// # Errors
    ///
    /// Returns an `Err` reason string if the connection is not loopback or the listener is not
    /// exclusively owned by `expected_listener_pid`.
    fn verify_established_connection(
        &self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        expected_listener_pid: u32,
    ) -> Result<(), String>;
}

/// Default OS `lsof` + `sysprims-proc` verifier for macOS/Linux that inspects the listening
/// socket on `127.0.0.1:<port>`, the child PID's accepted reverse four-tuple TCP socket
/// (`127.0.0.1:<peer_port>->127.0.0.1:<local_port>` in `ESTABLISHED` state), and the supervised
/// child's process-incarnation start timestamp (`sysprims_proc::get_process`) after
/// `TcpStream::connect()` completes and before a single byte is written.
#[derive(Debug, Default)]
pub struct OsLsofConnectionVerifier {
    incarnation: Mutex<Option<(u32, String)>>,
}

impl OsLsofConnectionVerifier {
    /// Creates a new `OsLsofConnectionVerifier` that latches and enforces process-incarnation
    /// consistency across all connections for `expected_listener_pid`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Verifies process-incarnation consistency before and after socket tuple checks,
/// latching the initial `(pid, incarnation_token)` on first success and failing closed if `pid`
/// or `incarnation_token` ever changes.
///
/// # Errors
///
/// Returns an `Err` reason string if `probe_lstart` fails, returns an empty token, or reports a
/// different token across probes, or if `check_between` returns an error.
///
/// # Panics
///
/// Panics only if `recorded` mutex is poisoned.
pub fn verify_process_incarnation_with<F>(
    recorded: &Mutex<Option<(u32, String)>>,
    expected_pid: u32,
    mut probe_lstart: F,
    check_between: impl FnOnce() -> Result<(), String>,
) -> Result<(), String>
where
    F: FnMut(u32) -> Result<String, String>,
{
    let lstart_before = probe_lstart(expected_pid)?;
    if lstart_before.is_empty() {
        return Err(format!(
            "empty process lstart incarnation token for PID {expected_pid}"
        ));
    }
    {
        let guard = recorded.lock().expect("incarnation mutex poisoned");
        if let Some((pinned_pid, ref pinned_lstart)) = *guard {
            if pinned_pid != expected_pid || pinned_lstart != &lstart_before {
                return Err(format!(
                    "process incarnation changed for expected PID {expected_pid}: pinned ({pinned_pid}, {pinned_lstart:?}) vs observed {lstart_before:?}"
                ));
            }
        }
    }
    check_between()?;
    let lstart_after = probe_lstart(expected_pid)?;
    if lstart_after != lstart_before {
        return Err(format!(
            "process incarnation changed mid-verification for PID {expected_pid}: before={lstart_before:?}, after={lstart_after:?}"
        ));
    }
    let mut guard = recorded.lock().expect("incarnation mutex poisoned");
    if let Some((pinned_pid, ref pinned_lstart)) = *guard {
        if pinned_pid != expected_pid || pinned_lstart != &lstart_after {
            return Err(format!(
                "process incarnation changed concurrently for PID {expected_pid}"
            ));
        }
    } else {
        *guard = Some((expected_pid, lstart_after));
    }
    Ok(())
}

impl EstablishedConnectionVerifier for OsLsofConnectionVerifier {
    #[allow(clippy::too_many_lines)]
    fn verify_established_connection(
        &self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        expected_listener_pid: u32,
    ) -> Result<(), String> {
        if expected_listener_pid == 0 {
            return Err("expected_listener_pid must be non-zero".to_string());
        }
        if local_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
            || peer_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
            || local_addr.port() == 0
            || peer_addr.port() == 0
            || local_addr.port() == peer_addr.port()
        {
            return Err(format!(
                "invalid or non-loopback socket endpoints local={local_addr} peer={peer_addr}"
            ));
        }
        let peer_port = peer_addr.port();
        let local_port = local_addr.port();
        let expected_reverse = format!("127.0.0.1:{peer_port}->127.0.0.1:{local_port}");
        let expected_listen_suffix = format!("127.0.0.1:{peer_port}");
        let addr_arg = format!("-iTCP@127.0.0.1:{peer_port}");

        verify_process_incarnation_with(
            &self.incarnation,
            expected_listener_pid,
            probe_process_incarnation_sysprims,
            || {
                // Poll briefly (up to 15 x 10ms = 150ms) in case the server's accept() thread is
                // waking up right after the kernel TCP 3-way handshake completed, but fail immediately
                // if any other PID owns either the listener or the established reverse four-tuple.
                for attempt in 0..15 {
                    let stdout =
                        run_lsof_bounded(&["-nP", &addr_arg, "-F", "pnT"], Duration::from_secs(2))?;
                    let mut listener_pids = BTreeSet::new();
                    let mut reverse_tuple_pids = BTreeSet::new();
                    let mut current_pid: Option<u32> = None;
                    let mut fd_name: Option<&str> = None;
                    let mut fd_state: Option<&str> = None;

                    let flush_fd =
                        |pid: Option<u32>,
                         name: Option<&str>,
                         state: Option<&str>,
                         listeners: &mut BTreeSet<u32>,
                         rev_owners: &mut BTreeSet<u32>| {
                            if let (Some(p), Some(n), Some(st)) = (pid, name, state) {
                                if st == "LISTEN" && n == expected_listen_suffix {
                                    listeners.insert(p);
                                } else if st == "ESTABLISHED" && n == expected_reverse {
                                    rev_owners.insert(p);
                                }
                            }
                        };

                    for line in stdout.lines() {
                        if let Some(rest) = line.strip_prefix('p') {
                            flush_fd(
                                current_pid,
                                fd_name,
                                fd_state,
                                &mut listener_pids,
                                &mut reverse_tuple_pids,
                            );
                            current_pid = rest.parse::<u32>().ok();
                            fd_name = None;
                            fd_state = None;
                        } else if line.starts_with('f') {
                            flush_fd(
                                current_pid,
                                fd_name,
                                fd_state,
                                &mut listener_pids,
                                &mut reverse_tuple_pids,
                            );
                            fd_name = None;
                            fd_state = None;
                        } else if let Some(rest) = line.strip_prefix('n') {
                            fd_name = Some(rest.trim());
                        } else if let Some(rest) = line.strip_prefix("TST=") {
                            fd_state = Some(rest.trim());
                        }
                    }
                    flush_fd(
                        current_pid,
                        fd_name,
                        fd_state,
                        &mut listener_pids,
                        &mut reverse_tuple_pids,
                    );

                    if listener_pids.iter().any(|&p| p != expected_listener_pid) {
                        return Err(format!(
                            "listener PID mismatch on 127.0.0.1:{peer_port}: expected [{expected_listener_pid}], found {listener_pids:?}"
                        ));
                    }
                    if reverse_tuple_pids
                        .iter()
                        .any(|&p| p != expected_listener_pid)
                    {
                        return Err(format!(
                            "established reverse tuple {expected_reverse} is owned by unexpected PID(s) {reverse_tuple_pids:?}, expected [{expected_listener_pid}]"
                        ));
                    }
                    if listener_pids.len() == 1
                        && listener_pids.contains(&expected_listener_pid)
                        && reverse_tuple_pids.len() == 1
                        && reverse_tuple_pids.contains(&expected_listener_pid)
                    {
                        return Ok(());
                    }
                    if attempt + 1 < 15 {
                        std::thread::sleep(Duration::from_millis(10));
                    } else {
                        return Err(format!(
                            "established reverse tuple {expected_reverse} not owned by expected PID {expected_listener_pid} (listeners={listener_pids:?}, reverse_owners={reverse_tuple_pids:?})"
                        ));
                    }
                }
                Err("unreachable lsof verification loop exit".to_string())
            },
        )
    }
}

fn probe_process_incarnation_sysprims(pid: u32) -> Result<String, String> {
    let info = sysprims_proc::get_process(pid)
        .map_err(|e| format!("sysprims_proc::get_process({pid}) failed: {e}"))?;
    if info.pid != pid {
        return Err(format!(
            "sysprims_proc::get_process({pid}) returned mismatched PID {}",
            info.pid
        ));
    }
    if info.state == sysprims_proc::ProcessState::Zombie {
        return Err(format!("process {pid} is a zombie"));
    }
    let Some(start_ms) = info.start_time_unix_ms else {
        return Err(format!(
            "sysprims_proc::get_process({pid}) omitted start_time_unix_ms"
        ));
    };
    Ok(format!("{pid}:{start_ms}"))
}

fn run_lsof_bounded(args: &[&str], timeout: Duration) -> Result<String, String> {
    use std::process::Stdio;
    let lsof_bin = if Path::new("/usr/sbin/lsof").is_file() {
        "/usr/sbin/lsof"
    } else if Path::new("/usr/bin/lsof").is_file() {
        "/usr/bin/lsof"
    } else {
        return Err("system lsof binary not found at /usr/sbin/lsof or /usr/bin/lsof".to_string());
    };
    let mut child = Command::new(lsof_bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {lsof_bin}: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err("lsof exited with non-zero status".to_string());
                }
                let mut raw = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    stdout
                        .take(65_537)
                        .read_to_end(&mut raw)
                        .map_err(|e| format!("failed reading lsof stdout: {e}"))?;
                }
                if raw.len() > 65_536 {
                    return Err("lsof output exceeded 64 KiB cap".to_string());
                }
                let out = String::from_utf8(raw)
                    .map_err(|e| format!("lsof output was not valid UTF-8: {e}"))?;
                return Ok(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("lsof timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on lsof: {e}"));
            }
        }
    }
}

/// Host-supplied configuration for [`OpencodeControllerClient`].
#[derive(Clone)]
pub struct OpencodeClientConfig {
    /// Explicit host opt-in to experimental protocol surfaces (`reconcile-target-state`).
    pub allow_experimental: bool,
    /// Categorical adapter confidence assessed by the host (`NeverQualified` by default).
    pub adapter_confidence: AgentAdapterConfidence,
    /// Current attachment owner generation known to the host.
    pub current_attachment_generation: u64,
    /// Per-RPC / per-connection timeout for HTTP requests and SSE turn progression.
    pub rpc_timeout: Duration,
    /// Host-policy lifetime window for incoming wire callback requests (`30s` by default).
    pub callback_ttl: Duration,
    /// Whether the supervising host has registered an interactive callback handler (`SEM-C08`/`SEM-C09`).
    pub callback_handler_registered: bool,
    /// Per-spawn HTTP Basic Auth password (`OPENCODE_SERVER_PASSWORD`).
    pub server_password: String,
    /// Owned child PID that must own the `127.0.0.1:<port>` listener before any credential is written.
    pub expected_listener_pid: u32,
    /// Optional runtime-measured SHA-256 digest of the `opencode` executable (runtime drift check).
    pub measured_runtime_executable_sha256: Option<String>,
    /// Connection-bound listener ownership verifier invoked after `TcpStream::connect` and before any write.
    pub connection_verifier: Arc<dyn EstablishedConnectionVerifier>,
}

impl fmt::Debug for OpencodeClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpencodeClientConfig")
            .field("allow_experimental", &self.allow_experimental)
            .field("adapter_confidence", &self.adapter_confidence)
            .field(
                "current_attachment_generation",
                &self.current_attachment_generation,
            )
            .field("rpc_timeout", &self.rpc_timeout)
            .field("callback_ttl", &self.callback_ttl)
            .field(
                "callback_handler_registered",
                &self.callback_handler_registered,
            )
            .field("server_password", &"<REDACTED>")
            .field("expected_listener_pid", &self.expected_listener_pid)
            .field(
                "measured_runtime_executable_sha256",
                &self.measured_runtime_executable_sha256,
            )
            .finish_non_exhaustive()
    }
}

impl OpencodeClientConfig {
    /// Creates a new configuration with the default OS `lsof` connection verifier.
    pub fn new(server_password: impl Into<String>, expected_listener_pid: u32) -> Self {
        Self {
            allow_experimental: true,
            adapter_confidence: AgentAdapterConfidence::NeverQualified,
            current_attachment_generation: 1,
            rpc_timeout: Duration::from_secs(5),
            callback_ttl: Duration::from_secs(30),
            callback_handler_registered: false,
            server_password: server_password.into(),
            expected_listener_pid,
            measured_runtime_executable_sha256: None,
            connection_verifier: Arc::new(OsLsofConnectionVerifier::new()),
        }
    }

    /// Streams and records the SHA-256 digest of the canonical `opencode` executable at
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
/// for the `OpenCode` v2 loopback HTTP controller adapter (`opencode-http-v2-serve`), returning
/// the validated loopback port (`1..=65535`).
///
/// # Errors
///
/// Returns [`OpencodeAdapterError::InvalidAttachment`] if any structural or loopback constraint is violated.
pub fn validate_opencode_attachment(
    attachment: &AttachmentHandle,
) -> Result<u16, OpencodeAdapterError> {
    if attachment.contract != "crowprims/controllers/attachment-handle/v0" {
        return Err(OpencodeAdapterError::InvalidAttachment(format!(
            "unsupported attachment contract: {}",
            attachment.contract
        )));
    }
    if attachment.attachment_id.trim().is_empty() {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "attachment_id must not be empty".to_string(),
        ));
    }
    if attachment.owner_generation == 0 {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "owner_generation must be >= 1".to_string(),
        ));
    }
    if attachment.policy_handle.trim().is_empty() || attachment.credentials_handle.trim().is_empty()
    {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "policy_handle and credentials_handle must be non-empty".to_string(),
        ));
    }
    if attachment.harness != HarnessKind::Opencode {
        return Err(OpencodeAdapterError::InvalidAttachment(format!(
            "opencode adapter requires harness=opencode, got {:?}",
            attachment.harness
        )));
    }
    if attachment.seat_class != AgentSeatClass::Headless {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter only supports headless owned-child attachments (seat_class=headless)"
                .to_string(),
        ));
    }
    if attachment.control_surface != AgentControlSurface::SessionApi {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter requires control_surface=session-api".to_string(),
        ));
    }
    if attachment.transport != AgentTransport::Tcp {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter requires transport=tcp".to_string(),
        ));
    }
    if !attachment.exclusive_writer {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter requires exclusive_writer=true (owned single-session server only)"
                .to_string(),
        ));
    }
    if attachment.endpoint.kind != EndpointKind::LoopbackHttp {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter requires endpoint.kind=loopback-http".to_string(),
        ));
    }
    if attachment.endpoint.shared_daemon_opt_in {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter refuses shared_daemon_opt_in=true (shared opencode service is out of scope)"
                .to_string(),
        ));
    }
    if attachment.target_identity.target_kind != TargetKind::Session
        || !attachment.target_identity.single_target_pinned
    {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "opencode adapter requires target_identity.target_kind=session with single_target_pinned=true"
                .to_string(),
        ));
    }
    let session_id = &attachment.target_identity.native_target_id;
    if !is_safe_url_path_token(session_id) {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "target_identity.native_target_id must be a safe non-empty session identifier"
                .to_string(),
        ));
    }
    parse_loopback_http_port(&attachment.endpoint.locator_handle)
}

/// Strictly parses `loopback-http:127.0.0.1:<port>` (`port` in `1..=65535`).
///
/// # Errors
///
/// Returns [`OpencodeAdapterError::InvalidAttachment`] if `locator` is not `loopback-http:127.0.0.1:<port>`.
pub fn parse_loopback_http_port(locator: &str) -> Result<u16, OpencodeAdapterError> {
    let Some(port_str) = locator.strip_prefix("loopback-http:127.0.0.1:") else {
        return Err(OpencodeAdapterError::InvalidAttachment(format!(
            "endpoint.locator_handle must start with 'loopback-http:127.0.0.1:<port>', got {locator:?}"
        )));
    };
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(OpencodeAdapterError::InvalidAttachment(format!(
            "endpoint.locator_handle must end with canonical port 1..=65535, got {locator:?}"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        OpencodeAdapterError::InvalidAttachment(format!(
            "endpoint.locator_handle port out of u16 range: {locator:?}"
        ))
    })?;
    if port == 0 {
        return Err(OpencodeAdapterError::InvalidAttachment(
            "endpoint.locator_handle port must be non-zero".to_string(),
        ));
    }
    Ok(port)
}

/// Builds the `crowprims/controllers/capability-report/v0` descriptor for an `OpenCode` v2 HTTP attachment.
///
/// # Errors
///
/// Returns [`OpencodeAdapterError::InvalidAttachment`] if `attachment` fails validation.
pub fn build_capability_report(
    attachment: &AttachmentHandle,
    adapter_confidence: AgentAdapterConfidence,
    measured_runtime_sha256: Option<&str>,
) -> Result<CapabilityReport, OpencodeAdapterError> {
    let _port = validate_opencode_attachment(attachment)?;
    if let Some(sha) = measured_runtime_sha256 {
        if !is_valid_sha256_hex(sha) {
            return Err(OpencodeAdapterError::InvalidAttachment(
                "measured_runtime_executable_sha256 must be 64 lowercase hex characters"
                    .to_string(),
            ));
        }
    }
    let runtime_sha = measured_runtime_sha256.unwrap_or(OPENCODE_HTTP_V2_BINARY_SHA256);
    let confidence = if runtime_sha == OPENCODE_HTTP_V2_BINARY_SHA256 {
        adapter_confidence
    } else {
        AgentAdapterConfidence::DriftOrStale
    };
    Ok(CapabilityReport {
        contract: "crowprims/controllers/capability-report/v0".to_string(),
        adapter_id: OPENCODE_HTTP_V2_ADAPTER_ID.to_string(),
        adapter_revision: env!("CARGO_PKG_VERSION").to_string(),
        harness: HarnessKind::Opencode,
        protocol_pin: OPENCODE_HTTP_V2_DIALECT_PIN.to_string(),
        runtime_version_pin: OPENCODE_HTTP_V2_RUNTIME_VERSION.to_string(),
        runtime_executable_sha256: runtime_sha.to_string(),
        seat_class: attachment.seat_class,
        control_surface: attachment.control_surface,
        transport: attachment.transport,
        adapter_confidence: confidence,
        surface_stability: SurfaceStability::Stable,
        exposed_action_classes: vec![3, 4],
        correlation_semantics: CorrelationSemantics {
            envelope_kind: EnvelopeKind::OpencodeHttpV2,
            server_side_deduplication: false,
            requires_list_reconciliation: true,
            turn_completion_signal: "session.execution.succeeded".to_string(),
        },
        operations: CapabilityOperations {
            start_turn: OperationDescriptor {
                supported: true,
                native_method: Some("POST /api/session/{sessionID}/prompt".to_string()),
                surface_stability: SurfaceStability::Stable,
                confidence,
            },
            queue_turn: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::NeverQualified,
            },
            modify_in_progress_turn: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::NeverQualified,
            },
            interrupt: OperationDescriptor {
                supported: true,
                native_method: Some("POST /api/session/{sessionID}/interrupt".to_string()),
                surface_stability: SurfaceStability::Stable,
                confidence,
            },
            reconcile_target_state: OperationDescriptor {
                supported: true,
                native_method: Some(
                    "GET /api/session/active + GET /api/session/{sessionID}/message?order=asc"
                        .to_string(),
                ),
                surface_stability: SurfaceStability::Experimental,
                confidence,
            },
            rejoin_owned_attachment: OperationDescriptor {
                supported: false,
                native_method: None,
                surface_stability: SurfaceStability::NotSupported,
                confidence: AgentAdapterConfidence::NeverQualified,
            },
        },
    })
}

/// Raw HTTP response returned from the owned `opencode serve` loopback server.
#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

/// Base64 encoder (RFC 4648 standard alphabet) for `Authorization: Basic <base64(opencode:<pw>)>`
/// without pulling external HTTP/base64 dependencies into `crowprims-controllers`.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Debug)]
enum SseItem {
    Event(Value),
    Eof,
    Error(io::Error),
}

const MAX_HTTP_HEADER_LINE_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_LINE_BYTES: usize = 1024 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `data:` lines permitted in a single multi-line SSE event frame.
pub const MAX_SSE_DATA_LINES: usize = 1024;

#[derive(Debug, Clone, Copy)]
enum PreWriteCallbackAbort {
    Late(LateReason),
    UnknownLatched,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct TrackedOpencodeCallback {
    request: CallbackRequest,
    deadline_instant: Instant,
    deadline_utc: OffsetDateTime,
    cancelled: bool,
    turn_completed: bool,
    resolved: bool,
    native_settled: bool,
}

/// Mutable state protected by [`OpencodeControllerClient`]'s interior mutex.
#[allow(clippy::struct_excessive_bools)]
struct ClientState {
    session_verified: bool,
    local_target_state: ObservedTargetState,
    current_attachment_generation: u64,
    /// Server-assigned user `msg_...` ID returned by `POST /api/session/{id}/prompt`,
    /// waiting for `session.inbox.enqueued` + `session.inbox.delivered` confirmation.
    expected_post_msg_id: Option<String>,
    /// Whether `session.inbox.enqueued` with matching `inboxID`, correlation, and digest was observed.
    enqueued_verified: bool,
    /// Whether `session.inbox.delivered` with matching `inboxID` was observed after `session.inbox.enqueued`.
    delivered_verified: bool,
    /// Whether `TurnStarted` (`proves_new_turn: true`) has been emitted for the active turn.
    turn_started_emitted: bool,
    /// Active verified `inboxID` / user `msg_...` ID for the in-flight turn.
    active_turn_id: Option<String>,
    /// Active caller-supplied `metadata.client_correlation` token for the in-flight turn.
    active_client_correlation: Option<String>,
    /// Active `NarrowInput.content_sha256` for the in-flight turn (prompt digest cross-check).
    active_prompt_content_sha256: Option<String>,
    /// Dispatched prompt digests (`client_correlation_id -> content_sha256`) for reconciliation checks.
    dispatched_prompt_digests: BTreeMap<String, String>,
    /// Dispatched prompt server message IDs (`client_correlation_id -> msg_id`) for reconciliation checks.
    dispatched_prompt_message_ids: BTreeMap<String, String>,
    /// Verified `inboxID`s for the current dispatch.
    verified_inbox_ids: BTreeSet<String>,
    /// Verified `assistantMessageID`s for the current dispatch.
    verified_assistant_message_ids: BTreeSet<String>,
    /// Historical completed turn/inbox/assistant message IDs retained across turns.
    completed_turn_ids: BTreeSet<String>,
    /// Latched true when any unattributed/foreign event, SSE drop, or listener replacement occurs.
    unreconciled_unknown_present: bool,
    /// Latched true when any bounded tracking set or buffer hits capacity (`SEM-C03`).
    safety_capacity_exhausted: bool,
    /// Latched true when an unsolicited `permission.replied` (`once`/`always` or live `reject`)
    /// proves a second writer interacted with the session.
    second_writer_latched: bool,
    next_seq: u64,
    requests_issued: usize,
    observations_recorded: usize,
    consumed_claims: BTreeSet<String>,
    consumed_deliveries: BTreeSet<String>,
    consumed_callback_grants: BTreeSet<String>,
    seen_callback_ids: BTreeSet<String>,
    cancelled_callback_tokens: BTreeSet<String>,
    sent_approval_ids: BTreeSet<String>,
    sent_denial_ids: BTreeSet<String>,
    pending_absent_refusal_ids: BTreeSet<String>,
    confirmed_refusal_ids: BTreeSet<String>,
    tracked_callbacks: BTreeMap<String, TrackedOpencodeCallback>,
    pending_callbacks: BTreeMap<String, CallbackRequest>,
    observations: VecDeque<ObservationRecord>,
    coverage_gaps: Vec<CoverageGapReason>,
    exported_outcomes: VecDeque<ExportedOutcomeRecord>,
    exported_callbacks: VecDeque<ExportedCallbackRecord>,
    exported_observations: VecDeque<ExportedObservationEvent>,
    sse_rx: Option<mpsc::Receiver<SseItem>>,
    sse_stream: Option<TcpStream>,
    sse_join: Option<std::thread::JoinHandle<()>>,
}

impl ClientState {
    fn new(current_attachment_generation: u64) -> Self {
        Self {
            session_verified: false,
            local_target_state: ObservedTargetState::Unknown,
            current_attachment_generation,
            expected_post_msg_id: None,
            enqueued_verified: false,
            delivered_verified: false,
            turn_started_emitted: false,
            active_turn_id: None,
            active_client_correlation: None,
            active_prompt_content_sha256: None,
            dispatched_prompt_digests: BTreeMap::new(),
            dispatched_prompt_message_ids: BTreeMap::new(),
            verified_inbox_ids: BTreeSet::new(),
            verified_assistant_message_ids: BTreeSet::new(),
            completed_turn_ids: BTreeSet::new(),
            unreconciled_unknown_present: false,
            safety_capacity_exhausted: false,
            second_writer_latched: false,
            next_seq: 0,
            requests_issued: 0,
            observations_recorded: 0,
            consumed_claims: BTreeSet::new(),
            consumed_deliveries: BTreeSet::new(),
            consumed_callback_grants: BTreeSet::new(),
            seen_callback_ids: BTreeSet::new(),
            cancelled_callback_tokens: BTreeSet::new(),
            sent_approval_ids: BTreeSet::new(),
            sent_denial_ids: BTreeSet::new(),
            pending_absent_refusal_ids: BTreeSet::new(),
            confirmed_refusal_ids: BTreeSet::new(),
            tracked_callbacks: BTreeMap::new(),
            pending_callbacks: BTreeMap::new(),
            observations: VecDeque::new(),
            coverage_gaps: Vec::new(),
            exported_outcomes: VecDeque::new(),
            exported_callbacks: VecDeque::new(),
            exported_observations: VecDeque::new(),
            sse_rx: None,
            sse_stream: None,
            sse_join: None,
        }
    }

    fn retire_historical_id(&mut self, id: String) {
        if id.is_empty() || self.completed_turn_ids.contains(&id) {
            return;
        }
        if self.completed_turn_ids.len() >= MAX_TRACKED_HISTORY {
            self.safety_capacity_exhausted = true;
            self.unreconciled_unknown_present = true;
            self.local_target_state = ObservedTargetState::Unknown;
            self.record_coverage_gap(CoverageGapReason::DroppedFrames);
        } else {
            self.completed_turn_ids.insert(id);
        }
    }

    fn reset_active_turn_tracking(&mut self) {
        if let Some(active_id) = self.active_turn_id.take() {
            for entry in self.tracked_callbacks.values_mut() {
                if entry.request.turn_id == active_id {
                    entry.turn_completed = true;
                }
            }
            self.retire_historical_id(active_id);
        }
        for iid in std::mem::take(&mut self.verified_inbox_ids) {
            self.retire_historical_id(iid);
        }
        for aid in std::mem::take(&mut self.verified_assistant_message_ids) {
            self.retire_historical_id(aid);
        }
        self.expected_post_msg_id = None;
        self.enqueued_verified = false;
        self.delivered_verified = false;
        self.turn_started_emitted = false;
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
            self.safety_capacity_exhausted = true;
            self.unreconciled_unknown_present = true;
            self.local_target_state = ObservedTargetState::Unknown;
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

/// `OpenCode` v2 HTTP `/api/*` + SSE `/api/event` controller client (`opencode-http-v2-serve`).
pub struct OpencodeControllerClient {
    attachment: AttachmentHandle,
    port: u16,
    capability_report: CapabilityReport,
    config: OpencodeClientConfig,
    auth_header_value: String,
    sse_stop: Arc<AtomicBool>,
    dispatch_lock: Mutex<()>,
    sse_pump_lock: Mutex<()>,
    io_gate: Mutex<()>,
    state: Mutex<ClientState>,
}

impl Drop for OpencodeControllerClient {
    fn drop(&mut self) {
        let _ = self.shutdown_sse_reader();
    }
}

impl OpencodeControllerClient {
    /// Returns whether the background `/api/event` SSE reader thread has exited
    /// (or was never started).
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    #[must_use]
    pub fn is_sse_reader_finished(&self) -> bool {
        let st = self.state.lock().expect("controller state mutex");
        st.sse_join
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
    }

    /// Signals the background `/api/event` SSE reader thread to stop, shuts down its
    /// TCP socket, and joins the thread cleanly.
    ///
    /// # Errors
    ///
    /// Returns `Err(...)` only if the background SSE reader thread panicked.
    ///
    /// # Panics
    ///
    /// Panics only if the internal state mutex was poisoned.
    pub fn shutdown_sse_reader(&self) -> std::thread::Result<()> {
        self.sse_stop.store(true, Ordering::SeqCst);
        let (stream, rx, join) = {
            let mut st = self.state.lock().expect("controller state mutex");
            (st.sse_stream.take(), st.sse_rx.take(), st.sse_join.take())
        };
        drop(rx);
        if let Some(s) = stream {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(handle) = join {
            handle.join()?;
        }
        Ok(())
    }
    /// Creates a new [`OpencodeControllerClient`] after validating `attachment` and `config`.
    ///
    /// Performs zero network I/O during construction; call [`Self::verify_owned_session`]
    /// to verify listener ownership, check `GET /api/session`, and subscribe to `/api/event`.
    ///
    /// # Errors
    ///
    /// Returns [`OpencodeAdapterError::InvalidAttachment`] if `attachment` or `config` is invalid.
    pub fn new(
        attachment: AttachmentHandle,
        config: OpencodeClientConfig,
    ) -> Result<Self, OpencodeAdapterError> {
        let port = validate_opencode_attachment(&attachment)?;
        if config.server_password.trim().is_empty() {
            return Err(OpencodeAdapterError::InvalidAttachment(
                "config.server_password must be non-empty".to_string(),
            ));
        }
        if config.expected_listener_pid == 0 {
            return Err(OpencodeAdapterError::InvalidAttachment(
                "config.expected_listener_pid must be non-zero".to_string(),
            ));
        }
        if config.current_attachment_generation != attachment.owner_generation {
            return Err(OpencodeAdapterError::InvalidAttachment(format!(
                "config.current_attachment_generation ({}) does not match attachment.owner_generation ({})",
                config.current_attachment_generation, attachment.owner_generation
            )));
        }
        let capability_report = build_capability_report(
            &attachment,
            config.adapter_confidence,
            config.measured_runtime_executable_sha256.as_deref(),
        )?;
        let gen = config.current_attachment_generation;
        let token = base64_encode(format!("opencode:{}", config.server_password).as_bytes());
        let auth_header_value = format!("Basic {token}");
        Ok(Self {
            attachment,
            port,
            capability_report,
            config,
            auth_header_value,
            sse_stop: Arc::new(AtomicBool::new(false)),
            dispatch_lock: Mutex::new(()),
            sse_pump_lock: Mutex::new(()),
            io_gate: Mutex::new(()),
            state: Mutex::new(ClientState::new(gen)),
        })
    }

    /// Returns the validated [`AttachmentHandle`].
    pub fn attachment(&self) -> &AttachmentHandle {
        &self.attachment
    }

    /// Returns the [`CapabilityReport`] for this attachment.
    pub fn capability_report(&self) -> &CapabilityReport {
        &self.capability_report
    }

    /// Marks `cancellation_token` as cancelled so any subsequent [`Self::resolve_callback`]
    /// rejects the callback as late (`LateReason::RequestCancelled`) with zero native I/O.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn cancel_callback(&self, cancellation_token: &str) {
        let mut st = self.state.lock().expect("state lock poisoned");
        if st.cancelled_callback_tokens.len() >= MAX_TRACKED_HISTORY {
            st.safety_capacity_exhausted = true;
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            return;
        }
        st.cancelled_callback_tokens
            .insert(cancellation_token.to_string());
        for entry in st.tracked_callbacks.values_mut() {
            if entry.request.cancellation_token == cancellation_token {
                entry.cancelled = true;
            }
        }
    }

    /// Updates the current attachment owner generation known to the host (`SEM-C08`).
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn set_current_attachment_generation(&self, generation: u64) {
        let _io = self.io_gate.lock().expect("io_gate lock poisoned");
        let mut st = self.state.lock().expect("state lock poisoned");
        st.current_attachment_generation = generation;
    }

    /// Opens a loopback TCP connection to `127.0.0.1:<port>` within `op_deadline` and verifies
    /// **after `connect()` completes and before a single byte is written** that
    /// `expected_listener_pid` still owns the listener on `127.0.0.1:<port>` and the established
    /// reverse four-tuple.
    fn connect_verified_stream_until(
        &self,
        op_deadline: Instant,
    ) -> Result<TcpStream, OpencodeAdapterError> {
        {
            let st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation != self.attachment.owner_generation {
                return Err(OpencodeAdapterError::HandshakeFailed(
                    "attachment owner generation revoked".to_string(),
                ));
            }
        }
        let connect_budget = op_deadline.saturating_duration_since(Instant::now());
        if connect_budget.is_zero() {
            return Err(OpencodeAdapterError::TransportSetup(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP operation exceeded total deadline before connect",
            )));
        }
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let stream = TcpStream::connect_timeout(&addr, connect_budget)?;
        let local_addr = stream.local_addr()?;
        let peer_addr = stream.peer_addr()?;
        if let Err(reason) = self
            .config
            .connection_verifier
            .verify_established_connection(local_addr, peer_addr, self.config.expected_listener_pid)
        {
            drop(stream);
            return Err(OpencodeAdapterError::ListenerOwnershipFailed(reason));
        }
        let remaining = op_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            drop(stream);
            return Err(OpencodeAdapterError::TransportSetup(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP operation exceeded total deadline before write",
            )));
        }
        stream.set_read_timeout(Some(remaining))?;
        stream.set_write_timeout(Some(remaining))?;
        Ok(stream)
    }

    /// Sends a single HTTP/1.1 request over a newly verified loopback connection.
    ///
    /// Returns `(Result<HttpResponse, OpencodeAdapterError>, native_io_performed)`.
    /// If owner generation has been revoked or the post-connect / pre-write listener PID check fails,
    /// `stream` is dropped immediately and `native_io_performed` is guaranteed to be `false` (zero bytes written).
    fn send_http_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> (Result<HttpResponse, OpencodeAdapterError>, bool) {
        if let Ok(pair) = self.send_dispatch_http_request(method, path, body) {
            pair
        } else {
            (
                Err(OpencodeAdapterError::HandshakeFailed(
                    "attachment owner generation revoked".to_string(),
                )),
                false,
            )
        }
    }

    /// Sends a dispatch HTTP/1.1 request over a newly verified loopback connection, re-checking
    /// `current_attachment_generation == owner_generation` **after** `connect_verified_stream_until()`
    /// completes and **before** any HTTP or `Authorization` byte is written.
    fn send_dispatch_http_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(Result<HttpResponse, OpencodeAdapterError>, bool), ()> {
        self.send_dispatch_http_request_until(
            method,
            path,
            body,
            deadline_after(self.config.rpc_timeout),
        )
    }

    fn send_dispatch_http_request_until(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        op_deadline: Instant,
    ) -> Result<(Result<HttpResponse, OpencodeAdapterError>, bool), ()> {
        self.send_http_request_gated_until(method, path, body, op_deadline, || {
            let st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation == self.attachment.owner_generation {
                Ok(())
            } else {
                Err(())
            }
        })
    }

    fn send_http_request_gated<G, E>(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        pre_write_gate: G,
    ) -> Result<(Result<HttpResponse, OpencodeAdapterError>, bool), E>
    where
        G: FnMut() -> Result<(), E>,
    {
        self.send_http_request_gated_until(
            method,
            path,
            body,
            deadline_after(self.config.rpc_timeout),
            pre_write_gate,
        )
    }

    fn send_http_request_gated_until<G, E>(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        op_deadline: Instant,
        mut pre_write_gate: G,
    ) -> Result<(Result<HttpResponse, OpencodeAdapterError>, bool), E>
    where
        G: FnMut() -> Result<(), E>,
    {
        if !path.starts_with("/api/") {
            return Ok((
                Err(OpencodeAdapterError::HandshakeFailed(format!(
                    "refusing non-/api request path: {path}"
                ))),
                false,
            ));
        }
        pre_write_gate()?;
        let stream = match self.connect_verified_stream_until(op_deadline) {
            Ok(s) => s,
            Err(e) => return Ok((Err(e), false)),
        };
        let mut dstream = DeadlineStream::new(stream, op_deadline);

        let content_length = body.map_or(0, <[u8]>::len);
        let content_type_header = if body.is_some() {
            "Content-Type: application/json\r\n"
        } else {
            ""
        };
        let req_head = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {}\r\nAccept: application/json\r\n{content_type_header}Content-Length: {content_length}\r\nConnection: close\r\n\r\n",
            self.port, self.auth_header_value
        );

        let mut io_performed = false;
        {
            let _io = self.io_gate.lock().expect("io_gate lock poisoned");
            if let Err(abort) = pre_write_gate() {
                drop(dstream);
                return Err(abort);
            }
            {
                let st = self.state.lock().expect("state lock poisoned");
                if st.current_attachment_generation != self.attachment.owner_generation {
                    drop(dstream);
                    return Ok((
                        Err(OpencodeAdapterError::HandshakeFailed(
                            "attachment owner generation revoked".to_string(),
                        )),
                        false,
                    ));
                }
            }
            if let Err(e) = write_all_tracking(&mut dstream, req_head.as_bytes(), &mut io_performed)
            {
                return Ok((Err(OpencodeAdapterError::TransportSetup(e)), io_performed));
            }
            if let Some(b) = body {
                if let Err(e) = write_all_tracking(&mut dstream, b, &mut io_performed) {
                    return Ok((Err(OpencodeAdapterError::TransportSetup(e)), io_performed));
                }
            }
            if let Err(e) = dstream.flush() {
                return Ok((Err(OpencodeAdapterError::TransportSetup(e)), io_performed));
            }
        }

        Ok(match read_http_response(dstream, op_deadline) {
            Ok(resp) => (Ok(resp), true),
            Err(e) => (Err(OpencodeAdapterError::TransportSetup(e)), true),
        })
    }

    /// Opens the `/api/event` SSE stream over a verified loopback connection and waits for
    /// the initial `server.connected` event within `rpc_timeout`.
    #[allow(clippy::too_many_lines)]
    fn ensure_sse_subscribed(&self) -> Result<(), OpencodeAdapterError> {
        {
            let st = self.state.lock().expect("state lock poisoned");
            if st.current_attachment_generation != self.attachment.owner_generation {
                return Err(OpencodeAdapterError::HandshakeFailed(
                    "attachment owner generation revoked".to_string(),
                ));
            }
            if st.sse_rx.is_some() {
                return Ok(());
            }
        }
        let op_deadline = deadline_after(self.config.rpc_timeout);
        let stream = self.connect_verified_stream_until(op_deadline)?;
        let mut dstream = DeadlineStream::new(stream, op_deadline);
        let req_head = format!(
            "GET /api/event HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n",
            self.port, self.auth_header_value
        );
        {
            let _io = self.io_gate.lock().expect("io_gate lock poisoned");
            {
                let st = self.state.lock().expect("state lock poisoned");
                if st.current_attachment_generation != self.attachment.owner_generation {
                    drop(dstream);
                    return Err(OpencodeAdapterError::HandshakeFailed(
                        "attachment owner generation revoked".to_string(),
                    ));
                }
            }
            dstream.write_all(req_head.as_bytes())?;
            dstream.flush()?;
        }

        let stream_clone = dstream
            .inner
            .try_clone()
            .map_err(OpencodeAdapterError::TransportSetup)?;
        let mut reader = BufReader::new(dstream);
        let status_line = read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES)?;
        let status_code = parse_http_status(&status_line)?;
        if status_code != 200 {
            return Err(OpencodeAdapterError::HandshakeFailed(format!(
                "GET /api/event returned status {status_code}"
            )));
        }
        let mut content_type = String::new();
        let mut chunked = false;
        let mut header_count = 0usize;
        loop {
            let line = read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES)?;
            if line.is_empty() || line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_HTTP_HEADERS {
                return Err(OpencodeAdapterError::HandshakeFailed(
                    "GET /api/event returned too many HTTP headers".to_string(),
                ));
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-type") {
                    content_type = val.to_ascii_lowercase();
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }
        if !content_type.starts_with("text/event-stream") {
            return Err(OpencodeAdapterError::HandshakeFailed(format!(
                "GET /api/event returned unexpected Content-Type: {content_type:?}"
            )));
        }

        let prefix: VecDeque<u8> = reader.buffer().iter().copied().collect();
        let raw_stream = reader.into_inner().into_inner();
        let _ = raw_stream.set_read_timeout(Some(Duration::from_millis(100)));
        let stop_flag = Arc::clone(&self.sse_stop);
        stop_flag.store(false, Ordering::SeqCst);
        let mut body_reader = BufReader::new(ChunkedOrRawStream::from_parts(
            prefix, raw_stream, chunked, stop_flag,
        ));
        let (tx, rx) = mpsc::sync_channel(64);
        let join = std::thread::Builder::new()
            .name("crowprims-opencode-sse-reader".to_string())
            .spawn(move || {
                let mut data_lines: Vec<String> = Vec::new();
                let mut data_bytes: usize = 0;
                loop {
                    match read_line_bounded(&mut body_reader, MAX_HTTP_LINE_BYTES) {
                        Ok(line) if line.is_empty() => {
                            let _ = tx.send(SseItem::Eof);
                            break;
                        }
                        Ok(line) => {
                            let trimmed = line.trim_end_matches(['\r', '\n']);
                            if trimmed.is_empty() {
                                if !data_lines.is_empty() {
                                    let joined = data_lines.join("\n");
                                    data_lines.clear();
                                    data_bytes = 0;
                                    match serde_json::from_str::<Value>(&joined) {
                                        Ok(v) => {
                                            if tx.send(SseItem::Event(v)).is_err() {
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            let _ = tx.send(SseItem::Error(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                format!("invalid JSON in SSE data frame: {e}"),
                                            )));
                                            break;
                                        }
                                    }
                                }
                            } else if let Some(rest) = trimmed.strip_prefix("data:") {
                                let part = rest.trim_start();
                                let line_cost = part.len().saturating_add(1);
                                if data_lines.len() >= MAX_SSE_DATA_LINES
                                    || data_bytes.saturating_add(line_cost) > MAX_HTTP_LINE_BYTES
                                {
                                    let _ = tx.send(SseItem::Error(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "SSE data payload exceeded MAX_SSE_DATA_LINES or MAX_HTTP_LINE_BYTES",
                                    )));
                                    break;
                                }
                                data_bytes += line_cost;
                                data_lines.push(part.to_string());
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(SseItem::Error(e));
                            break;
                        }
                    }
                }
            })
            .map_err(OpencodeAdapterError::TransportSetup)?;

        let wait_connected = op_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait_connected) {
            Ok(SseItem::Event(ev)) => {
                let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                if ev_type != "server.connected" {
                    let _ = stream_clone.shutdown(Shutdown::Both);
                    return Err(OpencodeAdapterError::HandshakeFailed(format!(
                        "expected initial SSE event 'server.connected', got {ev_type:?}"
                    )));
                }
            }
            Ok(SseItem::Eof) => {
                let _ = stream_clone.shutdown(Shutdown::Both);
                return Err(OpencodeAdapterError::HandshakeFailed(
                    "SSE stream closed before 'server.connected'".to_string(),
                ));
            }
            Ok(SseItem::Error(e)) => {
                let _ = stream_clone.shutdown(Shutdown::Both);
                return Err(OpencodeAdapterError::TransportSetup(e));
            }
            Err(_) => {
                let _ = stream_clone.shutdown(Shutdown::Both);
                return Err(OpencodeAdapterError::HandshakeFailed(
                    "timed out waiting for initial SSE 'server.connected'".to_string(),
                ));
            }
        }

        let mut st = self.state.lock().expect("state lock poisoned");
        st.sse_rx = Some(rx);
        st.sse_stream = Some(stream_clone);
        st.sse_join = Some(join);
        Ok(())
    }

    /// Verifies that the owned `opencode serve` instance is listening under `expected_listener_pid`,
    /// hosts **only** the single pinned `native_target_id` (`session_id`) on `GET /api/session`,
    /// and establishes the `/api/event` SSE subscription.
    ///
    /// # Errors
    ///
    /// Returns [`OpencodeAdapterError`] if listener verification, `GET /api/session`, or `/api/event` fails.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    #[allow(clippy::too_many_lines)]
    pub fn verify_owned_session(&self) -> Result<(), OpencodeAdapterError> {
        let _guard = self.dispatch_lock.lock().expect("dispatch lock poisoned");
        let (resp_res, _) = self.send_http_request("GET", "/api/session", None);
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                return Err(e);
            }
        };
        if resp.status != 200 || !resp.content_type.starts_with("application/json") {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            return Err(OpencodeAdapterError::HandshakeFailed(format!(
                "GET /api/session returned status={} content_type={:?}",
                resp.status, resp.content_type
            )));
        }
        let body_json: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            OpencodeAdapterError::HandshakeFailed(format!(
                "invalid JSON from GET /api/session: {e}"
            ))
        })?;
        let Some(sessions) = body_json.get("data").and_then(Value::as_array) else {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            return Err(OpencodeAdapterError::HandshakeFailed(
                "GET /api/session missing 'data' array".to_string(),
            ));
        };
        let pinned_sid = &self.attachment.target_identity.native_target_id;
        if sessions.len() != 1
            || sessions[0].get("id").and_then(Value::as_str) != Some(pinned_sid.as_str())
        {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
            self.emit_coverage_gap_observation(&mut st, "GET /api/session");
            return Err(OpencodeAdapterError::HandshakeFailed(format!(
                "GET /api/session did not match single owned session {pinned_sid:?} (count={})",
                sessions.len()
            )));
        }
        let mut reported_busy = sessions[0]
            .get("active")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || sessions[0]
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.eq_ignore_ascii_case("idle"));

        // Native idle verification (`SEM-C03`): session list items in `opencode v2.2.5` omit
        // `active`/`status`, so explicitly query `GET /api/session/active` before establishing `Idle`.
        let (active_res, _) = self.send_http_request("GET", "/api/session/active", None);
        let active_resp = match active_res {
            Ok(r) => r,
            Err(e) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                return Err(e);
            }
        };
        if active_resp.status != 200 || !active_resp.content_type.starts_with("application/json") {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            return Err(OpencodeAdapterError::HandshakeFailed(format!(
                "GET /api/session/active returned status={} content_type={:?}",
                active_resp.status, active_resp.content_type
            )));
        }
        let active_json: Value = serde_json::from_slice(&active_resp.body).map_err(|e| {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            OpencodeAdapterError::HandshakeFailed(format!(
                "invalid JSON from GET /api/session/active: {e}"
            ))
        })?;
        match active_json.get("data") {
            Some(Value::Object(map)) => {
                for (k, v) in map {
                    let entry_sid = v
                        .get("id")
                        .or_else(|| v.get("sessionID"))
                        .and_then(Value::as_str)
                        .unwrap_or(k.as_str());
                    if entry_sid != pinned_sid.as_str() {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                        self.emit_coverage_gap_observation(&mut st, "GET /api/session/active");
                        return Err(OpencodeAdapterError::HandshakeFailed(format!(
                            "GET /api/session/active reported foreign session {entry_sid:?}"
                        )));
                    }
                }
                if !map.is_empty() {
                    reported_busy = true;
                }
            }
            Some(Value::Array(arr)) => {
                for item in arr {
                    let entry_sid = item
                        .get("id")
                        .or_else(|| item.get("sessionID"))
                        .and_then(Value::as_str);
                    if entry_sid != Some(pinned_sid.as_str()) {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                        self.emit_coverage_gap_observation(&mut st, "GET /api/session/active");
                        return Err(OpencodeAdapterError::HandshakeFailed(format!(
                            "GET /api/session/active reported foreign session {entry_sid:?}"
                        )));
                    }
                }
                if !arr.is_empty() {
                    reported_busy = true;
                }
            }
            _ => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
                return Err(OpencodeAdapterError::HandshakeFailed(
                    "GET /api/session/active missing 'data' object/array".to_string(),
                ));
            }
        }

        if let Err(e) = self.ensure_sse_subscribed() {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::ReconnectWindow);
            return Err(e);
        }

        let mut st = self.state.lock().expect("state lock poisoned");
        if reported_busy {
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
            self.emit_coverage_gap_observation(&mut st, "GET /api/session/active");
        } else if !st.session_verified
            && !st.unreconciled_unknown_present
            && !st.safety_capacity_exhausted
            && st.active_turn_id.is_none()
            && st.expected_post_msg_id.is_none()
        {
            st.local_target_state = ObservedTargetState::Idle;
        }
        st.session_verified = true;
        Ok(())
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

    fn latch_unattributed_sse(&self, st: &mut ClientState, ev_type: &str) {
        st.unreconciled_unknown_present = true;
        st.local_target_state = ObservedTargetState::Unknown;
        st.reset_active_turn_tracking();
        st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
        self.emit_coverage_gap_observation(st, ev_type);
    }

    /// Processes a single SSE event from `/api/event` under strict turn and message correlation rules.
    #[allow(clippy::too_many_lines)]
    fn handle_sse_event(&self, st: &mut ClientState, ev: &Value) {
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
        if ev_type == "server.connected" || ev_type.is_empty() {
            return;
        }
        let data = ev.get("data").and_then(Value::as_object);
        let pinned_sid = self.attachment.target_identity.native_target_id.as_str();
        let ev_sid = data
            .and_then(|d| d.get("sessionID"))
            .and_then(Value::as_str);

        let is_session_or_permission_event =
            ev_type.starts_with("session.") || ev_type.starts_with("permission.");
        if !is_session_or_permission_event && ev_sid.is_none() {
            // Server-wide non-session notification (`project.updated`, `provider.updated`, etc.):
            // never proves a turn and never alters session/turn state.
            return;
        }
        if ev_sid != Some(pinned_sid) {
            self.latch_unattributed_sse(st, ev_type);
            return;
        }

        match ev_type {
            "session.inbox.enqueued" => {
                let inbox_id = data
                    .and_then(|d| d.get("inboxID").or_else(|| d.get("id")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let item_corr = data
                    .and_then(|d| d.get("item"))
                    .and_then(|i| i.get("payload"))
                    .and_then(|p| p.get("metadata"))
                    .and_then(|m| m.get("client_correlation"))
                    .and_then(Value::as_str);
                let item_text = data
                    .and_then(|d| d.get("item"))
                    .and_then(|i| i.get("payload"))
                    .and_then(|p| p.get("text"))
                    .and_then(Value::as_str);

                let corr_matches = match (st.active_client_correlation.as_deref(), item_corr) {
                    (Some(expected), Some(actual)) => !expected.is_empty() && expected == actual,
                    _ => false,
                };
                let digest_matches = match (st.active_prompt_content_sha256.as_deref(), item_text) {
                    (Some(expected_sha), Some(txt)) => sha256_hex(txt.as_bytes()) == expected_sha,
                    _ => false,
                };
                let post_id_conflicts = st
                    .expected_post_msg_id
                    .as_deref()
                    .is_some_and(|exp| exp != inbox_id);
                let active_id_conflicts = st
                    .active_turn_id
                    .as_deref()
                    .is_some_and(|active| active != inbox_id);

                if inbox_id.is_empty()
                    || st.enqueued_verified
                    || st.completed_turn_ids.contains(inbox_id)
                    || post_id_conflicts
                    || active_id_conflicts
                    || !corr_matches
                    || !digest_matches
                {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }

                st.active_turn_id = Some(inbox_id.to_string());
                st.enqueued_verified = true;
            }
            "session.inbox.delivered" => {
                let inbox_id = data
                    .and_then(|d| d.get("inboxID").or_else(|| d.get("id")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let item_corr = data
                    .and_then(|d| d.get("item"))
                    .and_then(|i| i.get("payload"))
                    .and_then(|p| p.get("metadata"))
                    .and_then(|m| m.get("client_correlation"))
                    .and_then(Value::as_str);
                let item_text = data
                    .and_then(|d| d.get("item"))
                    .and_then(|i| i.get("payload"))
                    .and_then(|p| p.get("text"))
                    .and_then(Value::as_str);

                let corr_ok = match (st.active_client_correlation.as_deref(), item_corr) {
                    (Some(expected), Some(actual)) => !expected.is_empty() && expected == actual,
                    (Some(expected), None) => !expected.is_empty() && st.enqueued_verified,
                    _ => false,
                };
                let digest_ok = match (st.active_prompt_content_sha256.as_deref(), item_text) {
                    (Some(expected_sha), Some(txt)) => sha256_hex(txt.as_bytes()) == expected_sha,
                    (Some(_), None) => st.enqueued_verified,
                    _ => false,
                };

                if inbox_id.is_empty()
                    || !st.enqueued_verified
                    || st.delivered_verified
                    || st.active_turn_id.as_deref() != Some(inbox_id)
                    || st.completed_turn_ids.contains(inbox_id)
                    || !corr_ok
                    || !digest_ok
                {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }

                st.delivered_verified = true;
                st.turn_started_emitted = true;
                st.verified_inbox_ids.insert(inbox_id.to_string());
                st.local_target_state = ObservedTargetState::InProgress;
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
                    event_kind: ObservationEventKind::TurnStarted,
                    native_method: ev_type.to_string(),
                    correlation: ObservationCorrelation {
                        request_id: None,
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: Some(inbox_id.to_string()),
                        item_id: Some(inbox_id.to_string()),
                        client_correlation_id: st.active_client_correlation.clone(),
                    },
                    turn_status: ObservedTurnStatus::InProgress,
                    proves_new_turn: true,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            "session.step.started" => {
                let assistant_id = data
                    .and_then(|d| d.get("assistantMessageID"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let Some(turn_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                };
                if assistant_id.is_empty()
                    || !st.delivered_verified
                    || !st.turn_started_emitted
                    || st.completed_turn_ids.contains(assistant_id)
                    || !st.verified_inbox_ids.contains(&turn_id)
                {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }
                if !st.verified_assistant_message_ids.contains(assistant_id)
                    && st
                        .completed_turn_ids
                        .len()
                        .saturating_add(st.verified_assistant_message_ids.len())
                        .saturating_add(2)
                        > MAX_TRACKED_HISTORY
                {
                    st.safety_capacity_exhausted = true;
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    self.emit_coverage_gap_observation(st, ev_type);
                    return;
                }
                st.verified_assistant_message_ids
                    .insert(assistant_id.to_string());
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
                    native_method: ev_type.to_string(),
                    correlation: ObservationCorrelation {
                        request_id: None,
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: Some(turn_id),
                        item_id: Some(assistant_id.to_string()),
                        client_correlation_id: st.active_client_correlation.clone(),
                    },
                    turn_status: ObservedTurnStatus::InProgress,
                    proves_new_turn: false,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            "session.text.started"
            | "session.text.delta"
            | "session.text.ended"
            | "session.step.streamed"
            | "session.step.ended"
            | "session.step.failed"
            | "session.tool.input.started"
            | "session.tool.input.ended"
            | "session.tool.called"
            | "session.tool.started"
            | "session.tool.succeeded"
            | "session.tool.failed" => {
                if st.active_turn_id.is_none() || !st.delivered_verified {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }
                let assistant_id = data
                    .and_then(|d| d.get("assistantMessageID").or_else(|| d.get("messageID")))
                    .and_then(Value::as_str);
                if !assistant_id.is_some_and(|aid| st.verified_assistant_message_ids.contains(aid))
                {
                    self.latch_unattributed_sse(st, ev_type);
                }
            }
            "session.execution.succeeded" | "session.execution.interrupted" => {
                let Some(turn_id) = st.active_turn_id.take() else {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                };
                if !st.verified_inbox_ids.contains(&turn_id) {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }
                let client_corr = st.active_client_correlation.take();
                st.active_prompt_content_sha256 = None;
                for entry in st.tracked_callbacks.values_mut() {
                    if entry.request.turn_id == turn_id {
                        entry.turn_completed = true;
                    }
                }
                if st.completed_turn_ids.len() + 1 + st.verified_assistant_message_ids.len()
                    > MAX_TRACKED_HISTORY
                {
                    st.safety_capacity_exhausted = true;
                    st.unreconciled_unknown_present = true;
                } else {
                    st.completed_turn_ids.insert(turn_id.clone());
                    for aid in std::mem::take(&mut st.verified_assistant_message_ids) {
                        st.completed_turn_ids.insert(aid);
                    }
                }
                st.reset_active_turn_tracking();
                if !st.unreconciled_unknown_present && !st.safety_capacity_exhausted {
                    st.local_target_state = ObservedTargetState::Idle;
                } else {
                    st.local_target_state = ObservedTargetState::Unknown;
                }
                let (event_kind, status) = if ev_type == "session.execution.interrupted" {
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
                    native_method: ev_type.to_string(),
                    correlation: ObservationCorrelation {
                        request_id: None,
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: Some(turn_id),
                        item_id: None,
                        client_correlation_id: client_corr,
                    },
                    turn_status: status,
                    proves_new_turn: false,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            "permission.asked" => {
                let req_id = data
                    .and_then(|d| d.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !is_safe_url_path_token(req_id) || st.seen_callback_ids.contains(req_id) {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }
                let Some(turn_id) = st.active_turn_id.clone() else {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                };
                let source_msg_id = data
                    .and_then(|d| d.get("source"))
                    .and_then(|s| s.get("messageID"))
                    .and_then(Value::as_str)
                    .filter(|mid| !mid.is_empty());
                let source_verified = source_msg_id
                    .is_some_and(|mid| st.verified_assistant_message_ids.contains(mid));
                if !st.delivered_verified
                    || !st.turn_started_emitted
                    || st.unreconciled_unknown_present
                    || !source_verified
                {
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }
                if st.seen_callback_ids.len() >= MAX_TRACKED_HISTORY
                    || st.tracked_callbacks.len() >= MAX_TRACKED_HISTORY
                    || st.pending_callbacks.len() >= MAX_PENDING_CALLBACKS
                {
                    st.safety_capacity_exhausted = true;
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                    self.emit_coverage_gap_observation(st, ev_type);
                    return;
                }
                st.seen_callback_ids.insert(req_id.to_string());
                let action = data
                    .and_then(|d| d.get("action"))
                    .and_then(Value::as_str)
                    .unwrap_or("bash");
                let callback_kind = match action {
                    "edit" | "write" | "read" => CallbackKind::FilePermission,
                    _ => CallbackKind::CommandApproval,
                };
                // Callback requests never insert into `verified_inbox_ids`.
                let cb_id = format!("cb-{}-{req_id}", self.attachment.attachment_id);
                let clamped_ttl = clamp_timeout(self.config.callback_ttl);
                let now_dt = OffsetDateTime::now_utc();
                let deadline_utc = now_dt + clamped_ttl;
                let received_at = now_dt
                    .format(&Rfc3339)
                    .unwrap_or_else(|_| "2026-11-06T00:00:00Z".to_string());
                let deadline_at = deadline_utc
                    .format(&Rfc3339)
                    .unwrap_or_else(|_| "2026-11-06T00:00:30Z".to_string());
                let cancel_tok = format!("cancel-{cb_id}");
                let already_cancelled = st.cancelled_callback_tokens.contains(&cancel_tok);
                let cb = CallbackRequest {
                    contract: "crowprims/controllers/callback-request/v0".to_string(),
                    callback_id: cb_id.clone(),
                    attachment_id: self.attachment.attachment_id.clone(),
                    attachment_generation: self.attachment.owner_generation,
                    turn_id,
                    native_request_id: req_id.to_string(),
                    callback_kind,
                    native_method: "permission.asked".to_string(),
                    received_at,
                    deadline_at,
                    cancellation_token: cancel_tok,
                    handler_registered: self.config.callback_handler_registered,
                    pinned_refusal_method: OPENCODE_HTTP_V2_PINNED_REFUSAL_METHOD.to_string(),
                };
                st.tracked_callbacks.insert(
                    cb_id.clone(),
                    TrackedOpencodeCallback {
                        request: cb.clone(),
                        deadline_instant: deadline_after(clamped_ttl),
                        deadline_utc,
                        cancelled: already_cancelled,
                        turn_completed: false,
                        resolved: false,
                        native_settled: false,
                    },
                );
                st.pending_callbacks.insert(cb_id, cb);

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
                    native_method: "permission.asked".to_string(),
                    correlation: ObservationCorrelation {
                        request_id: Some(req_id.to_string()),
                        thread_id: Some(pinned_sid.to_string()),
                        turn_id: st.active_turn_id.clone(),
                        item_id: None,
                        client_correlation_id: st.active_client_correlation.clone(),
                    },
                    turn_status: ObservedTurnStatus::InProgress,
                    proves_new_turn: false,
                    content_retained: false,
                    coverage_gaps: Vec::new(),
                };
                st.push_observation(obs);
            }
            "permission.replied" => {
                let req_id = data
                    .and_then(|d| d.get("requestID").or_else(|| d.get("id")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let reply = data.and_then(|d| d.get("reply")).and_then(Value::as_str);
                if !is_safe_url_path_token(req_id) || !st.seen_callback_ids.contains(req_id) {
                    if matches!(reply, Some("once" | "always")) {
                        st.second_writer_latched = true;
                    }
                    self.latch_unattributed_sse(st, ev_type);
                    return;
                }
                let cb_id = format!("cb-{}-{req_id}", self.attachment.attachment_id);
                match reply {
                    Some("always") => {
                        st.second_writer_latched = true;
                        self.latch_unattributed_sse(st, ev_type);
                    }
                    Some("once") => {
                        if !st.sent_approval_ids.remove(req_id) {
                            st.second_writer_latched = true;
                            self.latch_unattributed_sse(st, ev_type);
                            return;
                        }
                        if let Some(entry) = st.tracked_callbacks.get_mut(&cb_id) {
                            entry.native_settled = true;
                        }
                    }
                    Some("reject") => {
                        let sent_by_us = st.sent_denial_ids.remove(req_id);
                        if st.sent_approval_ids.contains(req_id)
                            || (!sent_by_us && st.pending_callbacks.contains_key(&cb_id))
                        {
                            st.second_writer_latched = true;
                            self.latch_unattributed_sse(st, ev_type);
                            return;
                        }
                        if let Some(entry) = st.tracked_callbacks.get_mut(&cb_id) {
                            entry.native_settled = true;
                        }
                        if sent_by_us
                            && !st.unreconciled_unknown_present
                            && st.pending_absent_refusal_ids.remove(req_id)
                        {
                            if st.confirmed_refusal_ids.len() >= MAX_TRACKED_HISTORY {
                                st.safety_capacity_exhausted = true;
                                st.unreconciled_unknown_present = true;
                                st.local_target_state = ObservedTargetState::Unknown;
                            } else {
                                st.confirmed_refusal_ids.insert(req_id.to_string());
                            }
                        }
                    }
                    _ => {
                        self.latch_unattributed_sse(st, ev_type);
                    }
                }
            }
            _ => {}
        }
    }

    /// Pumps available SSE events without blocking, or up to `timeout` while `predicate` returns `false`.
    #[allow(clippy::too_many_lines)]
    fn pump_sse_until<F>(&self, timeout: Duration, mut predicate: F) -> Result<bool, io::Error>
    where
        F: FnMut(&ClientState, Option<&Value>) -> bool,
    {
        let deadline = deadline_after(timeout);
        let mut events_seen = 0usize;
        let mut raw_frames_seen = 0usize;
        loop {
            {
                let st = self.state.lock().expect("state lock poisoned");
                if predicate(&st, None) {
                    return Ok(true);
                }
            }
            if events_seen >= MAX_SSE_WAIT_EVENTS || raw_frames_seen >= MAX_SSE_WAIT_EVENTS * 64 {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                self.emit_coverage_gap_observation(&mut st, "GET /api/event");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "exceeded MAX_SSE_WAIT_EVENTS waiting for SSE progression",
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _pump = self.sse_pump_lock.lock().expect("sse_pump_lock poisoned");
            let item = {
                let st = self.state.lock().expect("state lock poisoned");
                let Some(rx) = st.sse_rx.as_ref() else {
                    if timeout.is_zero() {
                        return Ok(false);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "SSE subscription is not active",
                    ));
                };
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
            };
            match item {
                Ok(SseItem::Event(ev)) => {
                    raw_frames_seen += 1;
                    let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                    let is_streaming_delta = matches!(
                        ev_type,
                        "session.text.delta"
                            | "session.text.started"
                            | "session.text.ended"
                            | "session.step.streamed"
                            | "session.tool.input.started"
                            | "session.tool.input.ended"
                            | "session.usage.updated"
                    );
                    let mut st = self.state.lock().expect("state lock poisoned");
                    self.handle_sse_event(&mut st, &ev);
                    if !is_streaming_delta || st.unreconciled_unknown_present {
                        events_seen += 1;
                    }
                    if predicate(&st, Some(&ev)) {
                        return Ok(true);
                    }
                }
                Ok(SseItem::Eof) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.sse_rx = None;
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                    self.emit_coverage_gap_observation(&mut st, "GET /api/event");
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "SSE stream closed unexpectedly",
                    ));
                }
                Ok(SseItem::Error(e)) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.sse_rx = None;
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
                    self.emit_coverage_gap_observation(&mut st, "GET /api/event");
                    return Err(e);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if Instant::now() < deadline {
                        continue;
                    }
                    let st = self.state.lock().expect("state lock poisoned");
                    return Ok(predicate(&st, None));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.sse_rx = None;
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                    self.emit_coverage_gap_observation(&mut st, "GET /api/event");
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "SSE reader channel disconnected",
                    ));
                }
            }
        }
    }

    /// Drains any non-blocking SSE events currently waiting in the channel and returns buffered observations.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn drain_observations(&self) -> Vec<ObservationRecord> {
        let _guard = self.dispatch_lock.lock().expect("dispatch lock poisoned");
        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);
        let mut st = self.state.lock().expect("state lock poisoned");
        st.observations.drain(..).collect()
    }

    /// Returns a snapshot of pending callbacks waiting for resolution.
    ///
    /// # Panics
    ///
    /// Panics only if an internal mutex is poisoned.
    pub fn pending_callbacks(&self) -> Vec<CallbackRequest> {
        let _guard = self.dispatch_lock.lock().expect("dispatch lock poisoned");
        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);
        let st = self.state.lock().expect("state lock poisoned");
        st.pending_callbacks.values().cloned().collect()
    }

    /// Resolves a pending `permission.asked` callback (`SEM-C07..SEM-C09`).
    ///
    /// # Errors
    ///
    /// Returns [`CallbackResolutionError`] if the callback ID is unknown, the grant is invalid/replayed,
    /// or transmitting the permission reply fails.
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
        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);

        let (tracked, late_reason, unknown_latched) = {
            let st = self.state.lock().expect("state lock poisoned");
            let Some(t) = st.tracked_callbacks.get(callback_id).cloned() else {
                return Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: String::new(),
                    attempted_decision: decision,
                    grant,
                    native_io_performed: false,
                    source: io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("unknown or already-resolved callback_id: {callback_id}"),
                    ),
                });
            };
            if t.resolved {
                return Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: t.request.native_request_id,
                    attempted_decision: decision,
                    grant,
                    native_io_performed: false,
                    source: io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("callback_id {callback_id} was already resolved"),
                    ),
                });
            }
            let late = if st.current_attachment_generation != t.request.attachment_generation {
                Some(LateReason::GenerationStale)
            } else if t.cancelled
                || st
                    .cancelled_callback_tokens
                    .contains(&t.request.cancellation_token)
            {
                Some(LateReason::RequestCancelled)
            } else if t.turn_completed || st.completed_turn_ids.contains(&t.request.turn_id) {
                Some(LateReason::TurnAlreadyCompleted)
            } else if Instant::now() >= t.deadline_instant
                || OffsetDateTime::now_utc() > t.deadline_utc
            {
                Some(LateReason::DeadlineExpired)
            } else {
                None
            };
            (t, late, st.unreconciled_unknown_present)
        };

        let cb = tracked.request;
        let req_id = cb.native_request_id.clone();

        // SEM-C08: Generation, cancellation, terminal-turn, and deadline checks apply BEFORE
        // any wire write on both absent-handler and registered-handler branches.
        if let Some(reason) = late_reason {
            let mut st = self.state.lock().expect("state lock poisoned");
            if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                entry.resolved = true;
            }
            st.pending_callbacks.remove(callback_id);
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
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
                late_reason: reason,
                native_io_performed: false,
                refusal_receipt: None,
            });
        }

        let sid = self.attachment.target_identity.native_target_id.clone();
        if !is_safe_url_path_token(&sid) || !is_safe_url_path_token(&req_id) {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: req_id,
                attempted_decision: decision,
                grant,
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsafe native session or permission identifier",
                ),
            });
        }
        let path = format!("/api/session/{sid}/permission/{req_id}/reply");

        let check_callback_still_live =
            |require_not_unknown: bool| -> Result<String, PreWriteCallbackAbort> {
                let st = self.state.lock().expect("state lock poisoned");
                let Some(t) = st.tracked_callbacks.get(callback_id) else {
                    return Err(PreWriteCallbackAbort::Late(LateReason::RequestCancelled));
                };
                let now_inst = Instant::now();
                let now_dt = OffsetDateTime::now_utc();
                if st.current_attachment_generation != t.request.attachment_generation {
                    Err(PreWriteCallbackAbort::Late(LateReason::GenerationStale))
                } else if t.cancelled
                    || st
                        .cancelled_callback_tokens
                        .contains(&t.request.cancellation_token)
                {
                    Err(PreWriteCallbackAbort::Late(LateReason::RequestCancelled))
                } else if t.turn_completed || st.completed_turn_ids.contains(&t.request.turn_id) {
                    Err(PreWriteCallbackAbort::Late(
                        LateReason::TurnAlreadyCompleted,
                    ))
                } else if now_inst >= t.deadline_instant || now_dt > t.deadline_utc {
                    Err(PreWriteCallbackAbort::Late(LateReason::DeadlineExpired))
                } else if require_not_unknown && st.unreconciled_unknown_present {
                    Err(PreWriteCallbackAbort::UnknownLatched)
                } else {
                    Ok(now_dt
                        .format(&Rfc3339)
                        .unwrap_or_else(|_| "2026-11-06T00:00:00Z".to_string()))
                }
            };

        if !self.config.callback_handler_registered {
            // Absent-handler automatic refusal path (`SEM-C09`).
            let body = serde_json::json!({
                "decision": "reject",
                "message": "Rejected by controller policy"
            });
            let body_bytes = serde_json::to_vec(&body).expect("json serialize");
            let mut captured_presented_at = String::new();
            let (resp_res, io_performed) =
                match self.send_http_request_gated("POST", &path, Some(&body_bytes), || {
                    captured_presented_at = check_callback_still_live(false)?;
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.confirmed_refusal_ids.remove(&req_id);
                    if (!st.pending_absent_refusal_ids.contains(&req_id)
                        && st.pending_absent_refusal_ids.len() >= MAX_TRACKED_HISTORY)
                        || (!st.sent_denial_ids.contains(&req_id)
                            && st.sent_denial_ids.len() >= MAX_TRACKED_HISTORY)
                    {
                        st.safety_capacity_exhausted = true;
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                        return Err(PreWriteCallbackAbort::UnknownLatched);
                    }
                    st.pending_absent_refusal_ids.insert(req_id.clone());
                    st.sent_denial_ids.insert(req_id.clone());
                    Ok(())
                }) {
                    Ok(pair) => pair,
                    Err(PreWriteCallbackAbort::Late(reason)) => {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.pending_absent_refusal_ids.remove(&req_id);
                        st.sent_denial_ids.remove(&req_id);
                        if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                            entry.resolved = true;
                        }
                        st.pending_callbacks.remove(callback_id);
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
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
                            late_reason: reason,
                            native_io_performed: false,
                            refusal_receipt: None,
                        });
                    }
                    Err(PreWriteCallbackAbort::UnknownLatched) => {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.pending_absent_refusal_ids.remove(&req_id);
                        st.sent_denial_ids.remove(&req_id);
                        return Err(CallbackResolutionError {
                            callback_id: callback_id.to_string(),
                            native_request_id: req_id,
                            attempted_decision: None,
                            grant: None,
                            native_io_performed: false,
                            source: io::Error::other("refusal tracking capacity exhausted"),
                        });
                    }
                };
            match resp_res {
                Ok(resp) if resp.status == 204 => {
                    let _ = self.pump_sse_until(self.config.rpc_timeout, |st, _| {
                        st.unreconciled_unknown_present
                            || st.confirmed_refusal_ids.contains(&req_id)
                    });
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.pending_absent_refusal_ids.remove(&req_id);
                    let refusal_consumed = st.confirmed_refusal_ids.remove(&req_id);
                    let confirmed = refusal_consumed && !st.unreconciled_unknown_present;
                    let ack_status = if confirmed {
                        ExportedRefusalAckStatus::ConfirmedDenial
                    } else {
                        ExportedRefusalAckStatus::Unknown
                    };
                    let native_ack = if confirmed {
                        NativeAckStatus::ConfirmedDenial
                    } else {
                        NativeAckStatus::Unknown
                    };
                    if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                        entry.resolved = true;
                        if confirmed {
                            entry.native_settled = true;
                        }
                    }
                    st.pending_callbacks.remove(callback_id);
                    if !confirmed {
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                    }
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
                        presented_at: captured_presented_at,
                        grant: None,
                        late_reason: LateReason::None,
                        native_io_performed: true,
                        refusal_receipt: Some(RefusalReceipt {
                            pinned_refusal_method: OPENCODE_HTTP_V2_PINNED_REFUSAL_METHOD
                                .to_string(),
                            pinned_refusal_emitted: true,
                            native_ack_status: native_ack,
                            failure_reason: if confirmed {
                                RefusalFailureReason::None
                            } else {
                                RefusalFailureReason::Timeout
                            },
                        }),
                    });
                }
                Ok(resp) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.pending_absent_refusal_ids.remove(&req_id);
                    if !io_performed {
                        st.sent_denial_ids.remove(&req_id);
                    }
                    if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                        entry.resolved = true;
                    }
                    st.pending_callbacks.remove(callback_id);
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: None,
                        grant: None,
                        native_io_performed: io_performed,
                        source: io::Error::other(format!(
                            "permission reply returned unexpected HTTP status {}",
                            resp.status
                        )),
                    });
                }
                Err(e) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.pending_absent_refusal_ids.remove(&req_id);
                    if !io_performed {
                        st.sent_denial_ids.remove(&req_id);
                    }
                    if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                        entry.resolved = true;
                    }
                    st.pending_callbacks.remove(callback_id);
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: None,
                        grant: None,
                        native_io_performed: io_performed,
                        source: io::Error::other(e.to_string()),
                    });
                }
            }
        }

        // Registered-handler path (`SEM-C08`).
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
        if unknown_latched && dec == GrantDecision::Approve {
            return Err(CallbackResolutionError {
                callback_id: callback_id.to_string(),
                native_request_id: req_id,
                attempted_decision: Some(dec),
                grant: Some(g),
                native_io_performed: false,
                source: io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing host approval while unreconciled_unknown_present is latched",
                ),
            });
        }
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
            if st.consumed_callback_grants.len() >= MAX_TRACKED_HISTORY {
                st.safety_capacity_exhausted = true;
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: req_id,
                    attempted_decision: Some(dec),
                    grant: Some(g),
                    native_io_performed: false,
                    source: io::Error::other("consumed_callback_grants capacity exhausted"),
                });
            }
            st.consumed_callback_grants.insert(g.grant_id.clone());
        }

        let wire_decision = match dec {
            GrantDecision::Approve => "once",
            GrantDecision::Deny => "reject",
        };
        let body = serde_json::json!({
            "decision": wire_decision,
            "message": if dec == GrantDecision::Deny { "Rejected by controller policy" } else { "Approved by host handler" }
        });
        let body_bytes = serde_json::to_vec(&body).expect("json serialize");
        let mut captured_presented_at = String::new();
        let (resp_res, io_performed) =
            match self.send_http_request_gated("POST", &path, Some(&body_bytes), || {
                captured_presented_at = check_callback_still_live(dec == GrantDecision::Approve)?;
                let mut st = self.state.lock().expect("state lock poisoned");
                match dec {
                    GrantDecision::Approve => {
                        if !st.sent_approval_ids.contains(&req_id)
                            && st.sent_approval_ids.len() >= MAX_TRACKED_HISTORY
                        {
                            st.safety_capacity_exhausted = true;
                            st.unreconciled_unknown_present = true;
                            st.local_target_state = ObservedTargetState::Unknown;
                            st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                            return Err(PreWriteCallbackAbort::UnknownLatched);
                        }
                        st.sent_approval_ids.insert(req_id.clone());
                    }
                    GrantDecision::Deny => {
                        if !st.sent_denial_ids.contains(&req_id)
                            && st.sent_denial_ids.len() >= MAX_TRACKED_HISTORY
                        {
                            st.safety_capacity_exhausted = true;
                            st.unreconciled_unknown_present = true;
                            st.local_target_state = ObservedTargetState::Unknown;
                            st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                            return Err(PreWriteCallbackAbort::UnknownLatched);
                        }
                        st.sent_denial_ids.insert(req_id.clone());
                    }
                }
                Ok(())
            }) {
                Ok(pair) => pair,
                Err(PreWriteCallbackAbort::Late(reason)) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.sent_approval_ids.remove(&req_id);
                    st.sent_denial_ids.remove(&req_id);
                    if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                        entry.resolved = true;
                    }
                    st.pending_callbacks.remove(callback_id);
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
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
                        late_reason: reason,
                        native_io_performed: false,
                        refusal_receipt: None,
                    });
                }
                Err(PreWriteCallbackAbort::UnknownLatched) => {
                    let mut st = self.state.lock().expect("state lock poisoned");
                    st.sent_approval_ids.remove(&req_id);
                    st.sent_denial_ids.remove(&req_id);
                    return Err(CallbackResolutionError {
                        callback_id: callback_id.to_string(),
                        native_request_id: req_id,
                        attempted_decision: Some(dec),
                        grant: Some(g),
                        native_io_performed: false,
                        source: io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "refusing host approval while unreconciled_unknown_present is latched",
                        ),
                    });
                }
            };
        match resp_res {
            Ok(resp) if resp.status == 204 => {
                let resolution = match dec {
                    GrantDecision::Approve => CallbackResolution::HostApproved,
                    GrantDecision::Deny => CallbackResolution::HostDenied,
                };
                let mut st = self.state.lock().expect("state lock poisoned");
                if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                    entry.resolved = true;
                    entry.native_settled = true;
                }
                st.pending_callbacks.remove(callback_id);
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
                    presented_at: captured_presented_at,
                    grant: Some(g),
                    late_reason: LateReason::None,
                    native_io_performed: true,
                    refusal_receipt: None,
                })
            }
            Ok(resp) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                if !io_performed {
                    st.sent_approval_ids.remove(&req_id);
                    st.sent_denial_ids.remove(&req_id);
                }
                if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                    entry.resolved = true;
                }
                st.pending_callbacks.remove(callback_id);
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: req_id,
                    attempted_decision: Some(dec),
                    grant: Some(g),
                    native_io_performed: io_performed,
                    source: io::Error::other(format!(
                        "permission reply returned unexpected status {}",
                        resp.status
                    )),
                })
            }
            Err(e) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                if !io_performed {
                    st.sent_approval_ids.remove(&req_id);
                    st.sent_denial_ids.remove(&req_id);
                }
                if let Some(entry) = st.tracked_callbacks.get_mut(callback_id) {
                    entry.resolved = true;
                }
                st.pending_callbacks.remove(callback_id);
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                Err(CallbackResolutionError {
                    callback_id: callback_id.to_string(),
                    native_request_id: req_id,
                    attempted_decision: Some(dec),
                    grant: Some(g),
                    native_io_performed: io_performed,
                    source: io::Error::other(e.to_string()),
                })
            }
        }
    }

    /// Dispatches a `controllers/v0` [`OperationRequest`] against the owned `OpenCode` v2 server.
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
            ControllerOperation::ReconcileTargetState => self.dispatch_reconcile(request),
            ControllerOperation::QueueTurn
            | ControllerOperation::ModifyInProgressTurn
            | ControllerOperation::RejoinOwnedAttachment => self.record_and_return_outcome(
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                false,
                true,
                None,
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
                None,
            ));
        }

        if matches!(
            request.operation,
            ControllerOperation::QueueTurn
                | ControllerOperation::ModifyInProgressTurn
                | ControllerOperation::RejoinOwnedAttachment
        ) || (request.operation == ControllerOperation::ReconcileTargetState
            && !self.config.allow_experimental)
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::ExperimentalSurfaceDisabledPreIo,
                false,
                true,
                None,
                None,
            ));
        }

        if (request.operation == ControllerOperation::Interrupt
            && request.origin != OperationOrigin::HostCommand)
            || (request.origin == OperationOrigin::SignalWake
                && request.operation != ControllerOperation::StartTurn)
        {
            return Some(self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::DigestMismatchPreIo,
                false,
                false,
                None,
                None,
            ));
        }

        if request.operation == ControllerOperation::ReconcileTargetState {
            if request.input.is_some() || prompt_text.is_some() {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                    None,
                ));
            }
        } else {
            let Some(auth) = request.authorization.as_ref() else {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                    None,
                ));
            };
            if auth.attachment_generation != st.current_attachment_generation {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::GenerationMismatchPreIo,
                    false,
                    false,
                    None,
                    None,
                ));
            }
            if !auth.durable_fence_committed
                || auth.operation_grant != request.operation
                || auth.claim_id.trim().is_empty()
                || auth.claim_id.len() > 128
                || auth.delivery_id.trim().is_empty()
                || auth.delivery_id.len() > 128
                || !is_valid_sha256_hex(&auth.content_sha256)
            {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                    None,
                ));
            }
            if st.consumed_claims.contains(&auth.claim_id)
                || st.consumed_deliveries.contains(&auth.delivery_id)
            {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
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
                    None,
                ));
            };
            if narrow.client_correlation_id.trim().is_empty()
                || narrow.client_correlation_id.len() > 128
                || narrow.text_bytes > MAX_NARROW_INPUT_TEXT_BYTES
                || !is_valid_sha256_hex(&narrow.content_sha256)
                || auth.content_sha256 != narrow.content_sha256
            {
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::DigestMismatchPreIo,
                    false,
                    false,
                    None,
                    None,
                ));
            }

            if request.operation == ControllerOperation::Interrupt {
                let valid_turn_id = narrow
                    .interrupt_turn_id
                    .as_deref()
                    .is_some_and(|tid| !tid.trim().is_empty() && tid.len() <= 256);
                if !valid_turn_id {
                    return Some(self.record_outcome_locked(
                        &mut st,
                        request,
                        OutcomeStatus::NotSent,
                        OutcomeReasonCode::DigestMismatchPreIo,
                        false,
                        false,
                        None,
                        None,
                    ));
                }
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
                        None,
                    ));
                };
                let computed_sha = sha256_hex(txt.as_bytes());
                if txt.is_empty()
                    || txt.len() > MAX_NARROW_INPUT_TEXT_BYTES
                    || narrow.text_bytes != txt.len()
                    || narrow.content_sha256 != computed_sha
                    || auth.content_sha256 != computed_sha
                {
                    return Some(self.record_outcome_locked(
                        &mut st,
                        request,
                        OutcomeStatus::NotSent,
                        OutcomeReasonCode::DigestMismatchPreIo,
                        false,
                        false,
                        None,
                        None,
                    ));
                }
            }

            if st.consumed_claims.len() >= MAX_TRACKED_HISTORY
                || st.consumed_deliveries.len() >= MAX_TRACKED_HISTORY
            {
                st.safety_capacity_exhausted = true;
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return Some(self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                    None,
                ));
            }
            st.consumed_claims.insert(auth.claim_id.clone());
            st.consumed_deliveries.insert(auth.delivery_id.clone());
        }

        None
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_start_turn(
        &self,
        request: &OperationRequest,
        prompt_text: &str,
    ) -> OperationOutcome {
        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);

        let (client_corr_id, content_sha) = {
            let mut st = self.state.lock().expect("state lock poisoned");
            if !st.session_verified
                || st.unreconciled_unknown_present
                || st.safety_capacity_exhausted
                || st.sse_rx.is_none()
            {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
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
                    None,
                );
            }
            let narrow = request.input.as_ref().expect("validated in pre_io");
            let corr_id = narrow.client_correlation_id.clone();
            let sha = narrow.content_sha256.clone();
            if st.dispatched_prompt_digests.len() >= MAX_TRACKED_HISTORY {
                st.safety_capacity_exhausted = true;
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                    None,
                );
            }
            st.reset_active_turn_tracking();
            st.active_client_correlation = Some(corr_id.clone());
            st.active_prompt_content_sha256 = Some(sha.clone());
            st.dispatched_prompt_digests
                .insert(corr_id.clone(), sha.clone());
            (corr_id, sha)
        };

        let sid = &self.attachment.target_identity.native_target_id;
        let path = format!("/api/session/{sid}/prompt");
        let body = serde_json::json!({
            "text": prompt_text,
            "metadata": {
                "client_correlation": client_corr_id
            }
        });
        let body_bytes = serde_json::to_vec(&body).expect("json serialize");

        let Ok((resp_res, io_performed)) =
            self.send_dispatch_http_request("POST", &path, Some(&body_bytes))
        else {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.active_client_correlation = None;
            st.active_prompt_content_sha256 = None;
            st.dispatched_prompt_digests.remove(&client_corr_id);
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::GenerationMismatchPreIo,
                false,
                false,
                None,
                None,
            );
        };
        let resp = match resp_res {
            Ok(r) => r,
            Err(OpencodeAdapterError::ListenerOwnershipFailed(_)) if !io_performed => {
                // Post-connect / pre-write listener PID gate caught a listener replacement with ZERO bytes written!
                let mut st = self.state.lock().expect("state lock poisoned");
                st.active_client_correlation = None;
                st.active_prompt_content_sha256 = None;
                st.dispatched_prompt_digests.remove(&client_corr_id);
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                self.emit_coverage_gap_observation(&mut st, "POST /api/session/{sessionID}/prompt");
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                    None,
                );
            }
            Err(_) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.active_client_correlation = None;
                st.active_prompt_content_sha256 = None;
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                self.emit_coverage_gap_observation(&mut st, "POST /api/session/{sessionID}/prompt");
                let corr = io_performed.then(|| NativeCorrelation {
                    native_method: "POST /api/session/{sessionID}/prompt".to_string(),
                    native_request_id: request.request_id.clone(),
                    thread_id: sid.clone(),
                    turn_id: None,
                    queue_item_id: None,
                    client_correlation_id: Some(client_corr_id),
                });
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    io_performed,
                    false,
                    corr,
                    None,
                );
            }
        };

        if resp.status != 200 || !resp.content_type.starts_with("application/json") {
            let verified_reject = is_verified_native_http_rejection(&resp);
            let (status_out, reason_out) = if verified_reject {
                (
                    OutcomeStatus::NativeRejected,
                    OutcomeReasonCode::NativeProtocolError,
                )
            } else {
                (
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                )
            };
            let mut st = self.state.lock().expect("state lock poisoned");
            st.active_client_correlation = None;
            st.active_prompt_content_sha256 = None;
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            self.emit_coverage_gap_observation(&mut st, "POST /api/session/{sessionID}/prompt");
            return self.record_outcome_locked(
                &mut st,
                request,
                status_out,
                reason_out,
                true,
                false,
                Some(NativeCorrelation {
                    native_method: "POST /api/session/{sessionID}/prompt".to_string(),
                    native_request_id: request.request_id.clone(),
                    thread_id: sid.clone(),
                    turn_id: None,
                    queue_item_id: None,
                    client_correlation_id: Some(client_corr_id),
                }),
                None,
            );
        }

        let Ok(parsed) = serde_json::from_slice::<Value>(&resp.body) else {
            let mut st = self.state.lock().expect("state lock poisoned");
            st.active_client_correlation = None;
            st.active_prompt_content_sha256 = None;
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            self.emit_coverage_gap_observation(&mut st, "POST /api/session/{sessionID}/prompt");
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::Unknown,
                OutcomeReasonCode::LostAcknowledgement,
                true,
                false,
                Some(NativeCorrelation {
                    native_method: "POST /api/session/{sessionID}/prompt".to_string(),
                    native_request_id: request.request_id.clone(),
                    thread_id: sid.clone(),
                    turn_id: None,
                    queue_item_id: None,
                    client_correlation_id: Some(client_corr_id),
                }),
                None,
            );
        };

        let data = parsed.get("data").and_then(Value::as_object);
        let msg_id = data
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let resp_sid = data
            .and_then(|d| d.get("sessionID"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let echoed_corr = data
            .and_then(|d| d.get("payload"))
            .and_then(|p| p.get("metadata"))
            .and_then(|m| m.get("client_correlation"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let echoed_text = data
            .and_then(|d| d.get("payload"))
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("");

        {
            let mut st = self.state.lock().expect("state lock poisoned");
            let existing_turn_mismatch = st
                .active_turn_id
                .as_deref()
                .is_some_and(|act| act != msg_id);
            if msg_id.is_empty()
                || resp_sid != sid.as_str()
                || echoed_corr != client_corr_id
                || sha256_hex(echoed_text.as_bytes()) != content_sha
                || st.completed_turn_ids.contains(msg_id)
                || existing_turn_mismatch
            {
                st.active_client_correlation = None;
                st.active_prompt_content_sha256 = None;
                st.reset_active_turn_tracking();
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                self.emit_coverage_gap_observation(&mut st, "POST /api/session/{sessionID}/prompt");
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                    true,
                    false,
                    Some(NativeCorrelation {
                        native_method: "POST /api/session/{sessionID}/prompt".to_string(),
                        native_request_id: request.request_id.clone(),
                        thread_id: sid.clone(),
                        turn_id: None,
                        queue_item_id: None,
                        client_correlation_id: Some(client_corr_id),
                    }),
                    None,
                );
            }
            if st.dispatched_prompt_message_ids.len() >= MAX_TRACKED_HISTORY {
                st.safety_capacity_exhausted = true;
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
            } else {
                st.dispatched_prompt_message_ids
                    .insert(client_corr_id.clone(), msg_id.to_string());
            }
            st.expected_post_msg_id = Some(msg_id.to_string());
        }

        // Pump SSE until `session.inbox.enqueued` -> `session.inbox.delivered` -> `session.step.started`
        // (or turn completion after those steps) confirms that the turn started on the correlated
        // `inboxID -> assistantMessageID` chain.
        let expected_id = msg_id.to_string();
        let confirmed = self
            .pump_sse_until(self.config.rpc_timeout, |st, _| {
                if st.unreconciled_unknown_present {
                    return true;
                }
                let delivered_and_step = st.delivered_verified
                    && st.turn_started_emitted
                    && !st.verified_assistant_message_ids.is_empty()
                    && st.active_turn_id.as_deref() == Some(expected_id.as_str());
                let already_completed = st.completed_turn_ids.contains(&expected_id);
                delivered_and_step || already_completed
            })
            .unwrap_or(false);

        let mut st = self.state.lock().expect("state lock poisoned");
        let corr = NativeCorrelation {
            native_method: "POST /api/session/{sessionID}/prompt".to_string(),
            native_request_id: request.request_id.clone(),
            thread_id: sid.clone(),
            turn_id: Some(expected_id),
            queue_item_id: None,
            client_correlation_id: Some(client_corr_id),
        };
        if !confirmed || st.unreconciled_unknown_present {
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
            self.emit_coverage_gap_observation(&mut st, "POST /api/session/{sessionID}/prompt");
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::Unknown,
                OutcomeReasonCode::TransportTimeout,
                true,
                false,
                Some(corr),
                None,
            );
        }

        self.record_outcome_locked(
            &mut st,
            request,
            OutcomeStatus::Accepted,
            OutcomeReasonCode::None,
            true,
            false,
            Some(corr),
            None,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_interrupt(&self, request: &OperationRequest) -> OperationOutcome {
        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);
        let expected_turn = {
            let mut st = self.state.lock().expect("state lock poisoned");
            if !st.session_verified
                || st.unreconciled_unknown_present
                || st.safety_capacity_exhausted
            {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                    None,
                );
            }
            if st.local_target_state != ObservedTargetState::InProgress {
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::TargetNotIdlePreIo,
                    false,
                    false,
                    None,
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
                    None,
                );
            }
            active
        };

        let client_corr_id = request
            .input
            .as_ref()
            .map(|i| i.client_correlation_id.clone());
        let sid = &self.attachment.target_identity.native_target_id;
        let path = format!("/api/session/{sid}/interrupt");
        let Ok((resp_res, io_performed)) =
            self.send_dispatch_http_request("POST", &path, Some(b"{}"))
        else {
            let mut st = self.state.lock().expect("state lock poisoned");
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::GenerationMismatchPreIo,
                false,
                false,
                None,
                None,
            );
        };
        let resp = match resp_res {
            Ok(r) => r,
            Err(_) if !io_performed => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                    None,
                );
            }
            Err(_) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::EofMidTurn);
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    true,
                    false,
                    Some(NativeCorrelation {
                        native_method: "POST /api/session/{sessionID}/interrupt".to_string(),
                        native_request_id: request.request_id.clone(),
                        thread_id: sid.clone(),
                        turn_id: Some(expected_turn),
                        queue_item_id: None,
                        client_correlation_id: client_corr_id,
                    }),
                    None,
                );
            }
        };

        let parsed_interrupt_bool = (resp.status == 200
            && resp.content_type.starts_with("application/json"))
        .then(|| {
            serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| v.get("interrupted").and_then(Value::as_bool))
        })
        .flatten();
        let interrupted_ok = parsed_interrupt_bool == Some(true);
        let corr = NativeCorrelation {
            native_method: "POST /api/session/{sessionID}/interrupt".to_string(),
            native_request_id: request.request_id.clone(),
            thread_id: sid.clone(),
            turn_id: Some(expected_turn.clone()),
            queue_item_id: None,
            client_correlation_id: client_corr_id,
        };
        if !interrupted_ok {
            let verified_reject =
                parsed_interrupt_bool == Some(false) || is_verified_native_http_rejection(&resp);
            let (status_out, reason_out) = if verified_reject {
                (
                    OutcomeStatus::NativeRejected,
                    OutcomeReasonCode::NativeProtocolError,
                )
            } else {
                (
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                )
            };
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnparsedFrame);
            return self.record_outcome_locked(
                &mut st,
                request,
                status_out,
                reason_out,
                true,
                false,
                Some(corr),
                None,
            );
        }

        let confirmed = self
            .pump_sse_until(self.config.rpc_timeout, |st, _| {
                st.unreconciled_unknown_present || st.completed_turn_ids.contains(&expected_turn)
            })
            .unwrap_or(false);

        let mut st = self.state.lock().expect("state lock poisoned");
        if !confirmed || st.unreconciled_unknown_present {
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            st.record_coverage_gap(CoverageGapReason::UnattributedNotification);
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::Unknown,
                OutcomeReasonCode::TransportTimeout,
                true,
                false,
                Some(corr),
                None,
            );
        }

        self.record_outcome_locked(
            &mut st,
            request,
            OutcomeStatus::Accepted,
            OutcomeReasonCode::None,
            true,
            false,
            Some(corr),
            None,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_reconcile(&self, request: &OperationRequest) -> OperationOutcome {
        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);
        let op_deadline = deadline_after(self.config.rpc_timeout);
        let sid = &self.attachment.target_identity.native_target_id;
        let native_method =
            "GET /api/session/active + GET /api/session/{sessionID}/message?order=asc";
        let Ok((active_res, io1)) =
            self.send_dispatch_http_request_until("GET", "/api/session/active", None, op_deadline)
        else {
            let mut st = self.state.lock().expect("state lock poisoned");
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::NotSent,
                OutcomeReasonCode::GenerationMismatchPreIo,
                false,
                false,
                None,
                None,
            );
        };
        let active_resp = match active_res {
            Ok(r) => r,
            Err(_) if !io1 => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::NotSent,
                    OutcomeReasonCode::UnreconciledPriorUnknownPreIo,
                    false,
                    false,
                    None,
                    None,
                );
            }
            Err(_) => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    true,
                    false,
                    Some(NativeCorrelation {
                        native_method: native_method.to_string(),
                        native_request_id: request.request_id.clone(),
                        thread_id: sid.clone(),
                        turn_id: None,
                        queue_item_id: None,
                        client_correlation_id: None,
                    }),
                    None,
                );
            }
        };

        let corr = NativeCorrelation {
            native_method: native_method.to_string(),
            native_request_id: request.request_id.clone(),
            thread_id: sid.clone(),
            turn_id: None,
            queue_item_id: None,
            client_correlation_id: None,
        };
        if active_resp.status != 200 || !active_resp.content_type.starts_with("application/json") {
            let (status_out, reason_out) = if is_verified_native_http_rejection(&active_resp) {
                (
                    OutcomeStatus::NativeRejected,
                    OutcomeReasonCode::NativeProtocolError,
                )
            } else {
                (
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                )
            };
            let mut st = self.state.lock().expect("state lock poisoned");
            st.unreconciled_unknown_present = true;
            st.local_target_state = ObservedTargetState::Unknown;
            return self.record_outcome_locked(
                &mut st,
                request,
                status_out,
                reason_out,
                true,
                false,
                Some(corr),
                None,
            );
        }

        // Paginate `GET /api/session/{sessionID}/message` in ascending keyset order:
        // `opencode v2.2.5` uses a 50-item default page size and emits a non-null `cursor.next`
        // even on partial pages (`data.len() < 50`), while forbidding combining `cursor` with
        // `order`. Follow `?cursor=<encoded>` whenever a full 50-item page returns a non-empty
        // `cursor.next`, up to `MAX_RECONCILE_PAGES`.
        let mut messages: Vec<Value> = Vec::new();
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut next_path = format!("/api/session/{sid}/message?order=asc");
        let mut pages_fetched = 0usize;
        loop {
            pages_fetched += 1;
            let Ok((msg_res, _)) =
                self.send_dispatch_http_request_until("GET", &next_path, None, op_deadline)
            else {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            };
            let Ok(msg_resp) = msg_res else {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::DisconnectAfterSend,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            };
            if msg_resp.status != 200 || !msg_resp.content_type.starts_with("application/json") {
                let (status_out, reason_out) = if is_verified_native_http_rejection(&msg_resp) {
                    (
                        OutcomeStatus::NativeRejected,
                        OutcomeReasonCode::NativeProtocolError,
                    )
                } else {
                    (
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                    )
                };
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    status_out,
                    reason_out,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            }
            let msg_val: Value = serde_json::from_slice(&msg_resp.body).unwrap_or(Value::Null);
            let Some(page_items) = msg_val.get("data").and_then(Value::as_array) else {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            };
            if messages.len().saturating_add(page_items.len()) > MAX_TRACKED_HISTORY {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.safety_capacity_exhausted = true;
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            }
            let page_len = page_items.len();
            let next_cursor = msg_val
                .pointer("/cursor/next")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            messages.extend(page_items.iter().cloned());

            if page_len < OPENCODE_DEFAULT_PAGE_SIZE {
                break;
            }
            let Some(cur) = next_cursor else {
                break;
            };
            if pages_fetched >= MAX_RECONCILE_PAGES
                || cur.len() > 2048
                || !seen_cursors.insert(cur.clone())
            {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            }
            next_path = format!(
                "/api/session/{sid}/message?cursor={}",
                percent_encode_query_component(&cur)
            );
        }

        let active_val: Value = serde_json::from_slice(&active_resp.body).unwrap_or(Value::Null);

        // In `opencode v2.2.5`, `GET /api/session/active` returns `{"data": {}}` (object) when
        // idle; also accept `{"data": []}` (array) for synthetic test fixtures.
        let active_is_empty = match active_val.get("data") {
            Some(Value::Object(map)) => {
                for (k, v) in map {
                    let entry_sid = v
                        .get("id")
                        .or_else(|| v.get("sessionID"))
                        .and_then(Value::as_str)
                        .unwrap_or(k.as_str());
                    if entry_sid != sid.as_str() {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        return self.record_outcome_locked(
                            &mut st,
                            request,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                            true,
                            false,
                            Some(corr),
                            None,
                        );
                    }
                }
                map.is_empty()
            }
            Some(Value::Array(arr)) => {
                for item in arr {
                    let entry_sid = item
                        .get("id")
                        .or_else(|| item.get("sessionID"))
                        .and_then(Value::as_str);
                    if entry_sid != Some(sid.as_str()) {
                        let mut st = self.state.lock().expect("state lock poisoned");
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        return self.record_outcome_locked(
                            &mut st,
                            request,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                            true,
                            false,
                            Some(corr),
                            None,
                        );
                    }
                }
                arr.is_empty()
            }
            _ => {
                let mut st = self.state.lock().expect("state lock poisoned");
                st.unreconciled_unknown_present = true;
                st.local_target_state = ObservedTargetState::Unknown;
                return self.record_outcome_locked(
                    &mut st,
                    request,
                    OutcomeStatus::Unknown,
                    OutcomeReasonCode::LostAcknowledgement,
                    true,
                    false,
                    Some(corr),
                    None,
                );
            }
        };

        let _ = self.pump_sse_until(Duration::ZERO, |_, _| false);
        let mut st = self.state.lock().expect("state lock poisoned");
        if st.safety_capacity_exhausted || st.second_writer_latched {
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::Unknown,
                OutcomeReasonCode::LostAcknowledgement,
                true,
                false,
                Some(corr),
                None,
            );
        }

        let mut observed_turn_client_ids = Vec::new();
        for m in &messages {
            // In `opencode v2.2.5`, items returned by `/api/session/{sessionID}/message` do not
            // repeat `sessionID` on every item; if present, it must match `sid`.
            if let Some(item_sid) = m.get("sessionID").and_then(Value::as_str) {
                if item_sid != sid.as_str() {
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    return self.record_outcome_locked(
                        &mut st,
                        request,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                        true,
                        false,
                        Some(corr),
                        None,
                    );
                }
            }
            if m.get("type").and_then(Value::as_str) == Some("user") {
                let cid = m
                    .pointer("/metadata/client_correlation")
                    .or_else(|| m.pointer("/payload/metadata/client_correlation"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let text = m
                    .get("text")
                    .or_else(|| m.pointer("/payload/text"))
                    .and_then(Value::as_str);
                let msg_id = m.get("id").and_then(Value::as_str).unwrap_or("");

                if cid.is_empty() || msg_id.is_empty() {
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    return self.record_outcome_locked(
                        &mut st,
                        request,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                        true,
                        false,
                        Some(corr),
                        None,
                    );
                }
                let Some(expected_sha) = st.dispatched_prompt_digests.get(cid) else {
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    return self.record_outcome_locked(
                        &mut st,
                        request,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                        true,
                        false,
                        Some(corr),
                        None,
                    );
                };
                if text.is_none_or(|t| sha256_hex(t.as_bytes()) != *expected_sha) {
                    st.unreconciled_unknown_present = true;
                    st.local_target_state = ObservedTargetState::Unknown;
                    return self.record_outcome_locked(
                        &mut st,
                        request,
                        OutcomeStatus::Unknown,
                        OutcomeReasonCode::LostAcknowledgement,
                        true,
                        false,
                        Some(corr),
                        None,
                    );
                }
                if let Some(expected_mid) = st.dispatched_prompt_message_ids.get(cid) {
                    if msg_id != expected_mid {
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        return self.record_outcome_locked(
                            &mut st,
                            request,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                            true,
                            false,
                            Some(corr),
                            None,
                        );
                    }
                }
                observed_turn_client_ids.push(cid.to_string());
            }
        }

        let callbacks_all_settled = st.pending_callbacks.is_empty()
            && st.tracked_callbacks.values().all(|cb| cb.native_settled);

        let is_idle = active_is_empty
            && callbacks_all_settled
            && messages
                .last()
                .is_none_or(|last| last.get("type").and_then(Value::as_str) == Some("idle"));

        if is_idle {
            let mut ids_to_retain = Vec::new();
            if let Some(active_id) = st.active_turn_id.take() {
                for entry in st.tracked_callbacks.values_mut() {
                    if entry.request.turn_id == active_id {
                        entry.turn_completed = true;
                    }
                }
                ids_to_retain.push(active_id);
            }
            ids_to_retain.extend(std::mem::take(&mut st.verified_inbox_ids));
            ids_to_retain.extend(std::mem::take(&mut st.verified_assistant_message_ids));
            for m in &messages {
                if let Some(mid) = m
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    ids_to_retain.push(mid.to_string());
                }
            }
            for hid in ids_to_retain {
                if !st.completed_turn_ids.contains(&hid) {
                    if st.completed_turn_ids.len() >= MAX_TRACKED_HISTORY {
                        st.safety_capacity_exhausted = true;
                        st.unreconciled_unknown_present = true;
                        st.local_target_state = ObservedTargetState::Unknown;
                        st.record_coverage_gap(CoverageGapReason::DroppedFrames);
                        return self.record_outcome_locked(
                            &mut st,
                            request,
                            OutcomeStatus::Unknown,
                            OutcomeReasonCode::LostAcknowledgement,
                            true,
                            false,
                            Some(corr),
                            None,
                        );
                    }
                    st.completed_turn_ids.insert(hid);
                }
            }
            st.reset_active_turn_tracking();
            st.active_client_correlation = None;
            st.active_prompt_content_sha256 = None;
            st.unreconciled_unknown_present = false;
            st.local_target_state = ObservedTargetState::Idle;
            let snap = ReconciliationSnapshot {
                thread_status: ReconciledTargetState::Idle,
                queued_client_correlation_ids: Vec::new(),
                observed_turn_client_ids,
            };
            return self.record_outcome_locked(
                &mut st,
                request,
                OutcomeStatus::Accepted,
                OutcomeReasonCode::None,
                true,
                true,
                Some(corr),
                Some(snap),
            );
        }

        st.unreconciled_unknown_present = true;
        st.local_target_state = ObservedTargetState::Unknown;
        self.record_outcome_locked(
            &mut st,
            request,
            OutcomeStatus::Unknown,
            OutcomeReasonCode::LostAcknowledgement,
            true,
            false,
            Some(corr),
            None,
        )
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
        reconciliation_snapshot: Option<ReconciliationSnapshot>,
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
            reconciliation_snapshot,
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
        reconciliation_snapshot: Option<ReconciliationSnapshot>,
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
            reconciliation_snapshot,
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

struct StopAwareStream {
    prefix: VecDeque<u8>,
    inner: TcpStream,
    stop: Arc<AtomicBool>,
}

impl Read for StopAwareStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.prefix.is_empty() {
            return self.prefix.read(buf);
        }
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return Ok(0);
            }
            match self.inner.read(buf) {
                Err(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.stop.load(Ordering::SeqCst) {
                        return Ok(0);
                    }
                }
                other => return other,
            }
        }
    }
}

struct DeadlineStream {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn new(inner: TcpStream, deadline: Instant) -> Self {
        Self { inner, deadline }
    }

    fn into_inner(self) -> TcpStream {
        self.inner
    }

    fn enforce_remaining(&self) -> io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP operation exceeded total deadline",
            ));
        }
        Ok(rem)
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.enforce_remaining()?;
        self.inner.set_read_timeout(Some(rem))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.enforce_remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.enforce_remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush()
    }
}

struct ChunkedOrRawStream {
    reader: BufReader<StopAwareStream>,
    chunked: bool,
    remaining_in_chunk: usize,
    eof: bool,
}

impl ChunkedOrRawStream {
    fn from_parts(
        prefix: VecDeque<u8>,
        stream: TcpStream,
        chunked: bool,
        stop: Arc<AtomicBool>,
    ) -> Self {
        Self {
            reader: BufReader::new(StopAwareStream {
                prefix,
                inner: stream,
                stop,
            }),
            chunked,
            remaining_in_chunk: 0,
            eof: false,
        }
    }
}

impl Read for ChunkedOrRawStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        if !self.chunked {
            return self.reader.read(buf);
        }
        while self.remaining_in_chunk == 0 {
            let size_line = read_line_bounded(&mut self.reader, MAX_HTTP_HEADER_LINE_BYTES)?;
            if size_line.is_empty() {
                self.eof = true;
                return Ok(0);
            }
            let trimmed = size_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let size_hex = trimmed.split(';').next().unwrap_or("0").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid HTTP chunk length: {size_hex:?}"),
                )
            })?;
            if chunk_len > MAX_HTTP_BODY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("HTTP chunk length {chunk_len} exceeds MAX_HTTP_BODY_BYTES"),
                ));
            }
            if chunk_len == 0 {
                let _ = read_line_bounded(&mut self.reader, MAX_HTTP_HEADER_LINE_BYTES);
                self.eof = true;
                return Ok(0);
            }
            self.remaining_in_chunk = chunk_len;
        }
        let to_read = buf.len().min(self.remaining_in_chunk);
        let n = self.reader.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF inside HTTP chunk",
            ));
        }
        self.remaining_in_chunk -= n;
        if self.remaining_in_chunk == 0 {
            let mut crlf = [0u8; 2];
            self.reader.read_exact(&mut crlf)?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after HTTP chunk payload",
                ));
            }
        }
        Ok(n)
    }
}

fn is_verified_native_http_rejection(resp: &HttpResponse) -> bool {
    if !(400..500).contains(&resp.status) || !resp.content_type.starts_with("application/json") {
        return false;
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&resp.body) else {
        return false;
    };
    let Some(tag) = obj.get("_tag").and_then(Value::as_str) else {
        return false;
    };
    let pinned_error_tag = matches!(
        tag,
        "InvalidRequestError"
            | "UnauthorizedError"
            | "ForbiddenError"
            | "NotFoundError"
            | "ConflictError"
            | "BadRequestError"
    );
    let has_non_empty_message = obj
        .get("message")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    pinned_error_tag && has_non_empty_message
}

fn read_line_bounded<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<String> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if buf.len() + take_len > max_bytes {
                reader.consume(take_len);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("line exceeded maximum length of {max_bytes} bytes"),
                ));
            }
            buf.extend_from_slice(&available[..take_len]);
            reader.consume(take_len);
            break;
        }
        let take_len = available.len();
        if buf.len() + take_len > max_bytes {
            reader.consume(take_len);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line exceeded maximum length of {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(take_len);
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn write_all_tracking<W: Write>(
    writer: &mut W,
    mut buf: &[u8],
    io_performed: &mut bool,
) -> io::Result<()> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                *io_performed = true;
                buf = &buf[n..];
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn parse_http_status(status_line: &str) -> io::Result<u16> {
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed HTTP status line: {status_line:?}"),
        ));
    }
    parts[1].parse::<u16>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HTTP status code in {status_line:?}"),
        )
    })
}

#[allow(clippy::too_many_lines)]
fn read_http_response(stream: DeadlineStream, op_deadline: Instant) -> io::Result<HttpResponse> {
    let _ = op_deadline;
    let mut reader = BufReader::new(stream);
    let status_line = read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES)?;
    if status_line.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty HTTP response",
        ));
    }
    let status = parse_http_status(&status_line)?;
    let mut content_type = String::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    loop {
        let line = read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES)?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response exceeded MAX_HTTP_HEADERS",
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-type") {
                content_type = val.to_ascii_lowercase();
            } else if key.eq_ignore_ascii_case("content-length") {
                let parsed_len = val.parse::<usize>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Content-Length header value: {val:?}"),
                    )
                })?;
                if parsed_len > MAX_HTTP_BODY_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Content-Length {parsed_len} exceeds MAX_HTTP_BODY_BYTES ({MAX_HTTP_BODY_BYTES})"
                        ),
                    ));
                }
                content_length = Some(parsed_len);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let mut body = Vec::new();
    if status == 204 {
        return Ok(HttpResponse {
            status,
            content_type,
            body,
        });
    }
    if chunked {
        loop {
            let size_line = read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES)?;
            if size_line.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading HTTP chunk size",
                ));
            }
            let size_hex = size_line.trim().split(';').next().unwrap_or("0").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid chunked length")
            })?;
            if chunk_len > MAX_HTTP_BODY_BYTES
                || body.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunked HTTP response body exceeded MAX_HTTP_BODY_BYTES",
                ));
            }
            if chunk_len == 0 {
                let _ = read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES);
                break;
            }
            let prev_len = body.len();
            reader
                .by_ref()
                .take(chunk_len as u64)
                .read_to_end(&mut body)?;
            if body.len() - prev_len != chunk_len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP chunk payload",
                ));
            }
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf)?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after HTTP chunk",
                ));
            }
        }
    } else if let Some(len) = content_length {
        reader.by_ref().take(len as u64).read_to_end(&mut body)?;
        if body.len() != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "truncated HTTP body: expected {len} bytes, got {}",
                    body.len()
                ),
            ));
        }
    } else {
        reader
            .by_ref()
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut body)?;
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unframed HTTP response body exceeded MAX_HTTP_BODY_BYTES",
            ));
        }
    }
    Ok(HttpResponse {
        status,
        content_type,
        body,
    })
}

fn is_safe_url_path_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
}

fn percent_encode_query_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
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

#[allow(dead_code)]
#[derive(Serialize)]
struct DummySerializeCheck;
