//! Content-free, read-only discovery of coding-harness sessions.

mod drivers;
mod observation;
mod recovery;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub use drivers::{
    AgyDriver, ClaudeCodeDriver, CodexDriver, GrokDriver, GrokSqliteDriver, OpenCodeDriver,
};
pub use observation::{
    ObservationFailureCode, ObservationIdentity, ObservationLimits, ObservationOperation,
    ObservationReportWork, ObservationWork, RecoveryObservationFailure, RecoveryObservationReport,
    RecoveryObservationRequest,
};
pub use recovery::{
    Cancellation, CensusCwd, CensusCwdMode, CensusLimits, CensusTime, RecoveryCensusReport,
    RecoveryCensusRequest, RecoveryDriverContext, RecoveryDriverOutput, RecoveryFailure,
    ScanBudget, UnknownTimePolicy,
};

pub const SESSION_RECORD_CONTRACT: &str = "crowprims/session-record/v0";
pub const IDENTITY_SEARCH_REPORT_CONTRACT: &str = "crowprims/identity-search-report/v0";
pub const MAX_SESSION_ID_CHARS: usize = 256;
pub const MAX_VERSION_CHARS: usize = 128;
pub const MAX_PATH_CHARS: usize = 4096;
pub const MAX_WARNING_CHARS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    Agy,
    ClaudeCode,
    Codex,
    Grok,
    #[serde(rename = "opencode")]
    OpenCode,
}

impl Harness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::OpenCode => "opencode",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Compatibility {
    Compatible,
    UntestedVersion,
    UnknownVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    Json,
    Jsonl,
    Sqlite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetadataProvenance {
    FilesystemMetadata,
    HarnessMetadata,
    SourcePath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionProvenance {
    pub working_directory: Option<MetadataProvenance>,
    pub created_at: Option<MetadataProvenance>,
    pub updated_at: Option<MetadataProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSource {
    pub kind: SourceKind,
    pub locator: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionRecord {
    pub contract: &'static str,
    pub driver: &'static str,
    pub harness: Harness,
    pub session_id: String,
    pub harness_version: Option<String>,
    pub working_directory: Option<PathBuf>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub provenance: SessionProvenance,
    pub source: SessionSource,
    pub compatibility: Compatibility,
    pub observed_live: bool,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverDescriptor {
    pub id: &'static str,
    pub harness: Harness,
    pub driver_version: &'static str,
    pub source_format: &'static str,
    pub tested_harness_versions: &'static str,
    pub priority: u16,
}

#[derive(Debug, Clone)]
pub struct DiscoveryRequest {
    pub home: PathBuf,
    pub working_directory: Option<PathBuf>,
    pub modified_since: Option<OffsetDateTime>,
    pub harnesses: BTreeSet<Harness>,
    pub session_id: Option<String>,
    pub max_sessions: usize,
}

impl DiscoveryRequest {
    #[must_use]
    pub fn new(home: PathBuf) -> Self {
        Self {
            home,
            working_directory: None,
            modified_since: None,
            harnesses: BTreeSet::new(),
            session_id: None,
            max_sessions: 10_000,
        }
    }

    fn includes(&self, harness: Harness) -> bool {
        self.harnesses.is_empty() || self.harnesses.contains(&harness)
    }

    pub(crate) fn matches(&self, record: &SessionRecord) -> bool {
        if let Some(expected) = &self.working_directory {
            let Some(actual) = &record.working_directory else {
                return false;
            };
            if !cwd_contains(expected, actual) {
                return false;
            }
        }

        if let Some(since) = self.modified_since {
            let timestamp = record
                .updated_at
                .as_deref()
                .or(record.created_at.as_deref());
            if timestamp
                .and_then(parse_timestamp)
                .is_none_or(|value| value < since)
            {
                return false;
            }
        }
        true
    }
}

/// Machine-readable reason a discovery or search result is incomplete.
///
/// The closed set distinguishes the four class-1 source conditions (missing,
/// unreadable, changed-during-read, partially enumerated), invalid-timestamp
/// exclusion (class 2), and safety refusal. It never describes caller-bound
/// truncation: reaching a caller `max_sessions` or scan bound is reported
/// through `sessions_truncated` / `scan_truncated` / `inconclusive`, not
/// through this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    SourceMissing,
    SourceUnreadable,
    SourceChangedDuringRead,
    SourcePartiallyEnumerated,
    RecordExcludedInvalidTimestamp,
    SourceRefusedUnsafe,
}

impl WarningCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceMissing => "source_missing",
            Self::SourceUnreadable => "source_unreadable",
            Self::SourceChangedDuringRead => "source_changed_during_read",
            Self::SourcePartiallyEnumerated => "source_partially_enumerated",
            Self::RecordExcludedInvalidTimestamp => "record_excluded_invalid_timestamp",
            Self::SourceRefusedUnsafe => "source_refused_unsafe",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveryWarning {
    pub driver: &'static str,
    pub code: WarningCode,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryReport {
    pub contract: &'static str,
    pub sessions: Vec<SessionRecord>,
    pub drivers: Vec<DriverDescriptor>,
    pub warnings: Vec<DiscoveryWarning>,
    pub observed_at: String,
    pub sessions_truncated: bool,
    /// True when the warning list itself was cut to the caller bound. The
    /// truncation signal is a flag only: no warning `code` describes
    /// caller-bound truncation.
    pub warnings_truncated: bool,
}

#[derive(Debug, Clone)]
pub struct IdentityMarker {
    pub label: String,
    pub exact: String,
}

#[derive(Debug, Clone, Copy)]
pub struct SearchLimits {
    pub max_source_bytes: usize,
    pub max_sessions: usize,
    pub max_results: usize,
}

impl Default for SearchLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: 1_048_576,
            max_sessions: 1000,
            max_results: 100,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IdentitySearchRequest {
    pub discovery: DiscoveryRequest,
    pub markers: Vec<IdentityMarker>,
    pub limits: SearchLimits,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityMatch {
    pub session: SessionRecord,
    pub marker_labels: Vec<String>,
    pub scan_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentitySearchReport {
    pub contract: &'static str,
    pub matches: Vec<IdentityMatch>,
    pub inconclusive: Vec<SessionRecord>,
    pub drivers: Vec<DriverDescriptor>,
    pub warnings: Vec<DiscoveryWarning>,
    pub observed_at: String,
    pub sessions_truncated: bool,
    pub results_truncated: bool,
    /// True when the warning list itself was cut to the caller bound. Flag
    /// only; no warning `code` describes caller-bound truncation.
    pub warnings_truncated: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiscoveryRequestError {
    #[error("max_sessions must be between 1 and 10000")]
    InvalidMaxSessions,
}

#[derive(Debug, thiserror::Error)]
pub enum SearchRequestError {
    #[error("at least one identity marker is required")]
    NoMarkers,
    #[error("at most 16 identity markers are allowed")]
    TooManyMarkers,
    #[error("identity marker labels must use 1-64 ASCII letters, digits, '.', '_', or '-'")]
    InvalidLabel,
    #[error("identity marker values must contain 1-256 bytes")]
    InvalidValue,
    #[error("identity marker labels must be unique")]
    DuplicateLabel,
    #[error("max_source_bytes must be between 1 and 16777216")]
    InvalidSourceLimit,
    #[error("max_sessions must be between 1 and 10000")]
    InvalidSessionLimit,
    #[error("max_results must be between 1 and 1000")]
    InvalidResultLimit,
}

#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid metadata at {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("SQLite error at {path}: {source}")]
    Sqlite {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error("invalid RFC 3339 timestamp at {path}")]
    Timestamp { path: PathBuf },
    #[error("metadata record exceeds {max_bytes} bytes at {path}")]
    MetadataTooLarge { path: PathBuf, max_bytes: usize },
    #[error("refusing symlinked or non-regular source at {path}")]
    UnsafeSource { path: PathBuf },
    #[error("source is missing at {path}")]
    SourceMissing { path: PathBuf },
    #[error("source changed during read at {path}")]
    SourceChangedDuringRead { path: PathBuf },
    #[error("invalid epoch value {value} (expected 1..=253402300799999 ms)")]
    InvalidEpoch { value: i64 },
}

impl DriverError {
    #[must_use]
    pub(crate) fn warning_code(&self) -> WarningCode {
        match self {
            Self::Io { .. }
            | Self::Json { .. }
            | Self::Sqlite { .. }
            | Self::MetadataTooLarge { .. } => WarningCode::SourceUnreadable,
            Self::Timestamp { .. } | Self::InvalidEpoch { .. } => {
                WarningCode::RecordExcludedInvalidTimestamp
            }
            Self::UnsafeSource { .. } => WarningCode::SourceRefusedUnsafe,
            Self::SourceMissing { .. } => WarningCode::SourceMissing,
            Self::SourceChangedDuringRead { .. } => WarningCode::SourceChangedDuringRead,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessEvidence {
    pub pid: u32,
    pub name: String,
    pub command_line: Vec<String>,
}

/// Caller-supplied or snapshotted host process observation for session liveness.
///
/// Distinguishes an omitted command line (`command_line() == None`, for example
/// when a polling daemon skips per-PID argument syscalls) from an observed empty
/// command line (`command_line() == Some(&[])`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProcess {
    pid: u32,
    name: String,
    executable_path: Option<PathBuf>,
    command_line: Option<Vec<String>>,
}

impl ObservedProcess {
    /// Construct a process observation where command-line arguments were not collected.
    #[must_use]
    pub fn without_command_line(
        pid: u32,
        name: impl Into<String>,
        executable_path: Option<PathBuf>,
    ) -> Self {
        Self {
            pid,
            name: name.into(),
            executable_path,
            command_line: None,
        }
    }

    /// Construct a process observation with an observed command-line argument vector.
    #[must_use]
    pub fn with_command_line(
        pid: u32,
        name: impl Into<String>,
        executable_path: Option<PathBuf>,
        command_line: Vec<String>,
    ) -> Self {
        Self {
            pid,
            name: name.into(),
            executable_path,
            command_line: Some(command_line),
        }
    }

    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn executable_path(&self) -> Option<&Path> {
        self.executable_path.as_deref()
    }

    #[must_use]
    pub fn command_line(&self) -> Option<&[String]> {
        self.command_line.as_deref()
    }

    #[must_use]
    pub(crate) fn as_view(&self) -> ProcessView<'_> {
        ProcessView {
            pid: self.pid,
            name: &self.name,
            executable_path: self.executable_path.as_deref(),
            command_line: self.command_line.as_deref(),
        }
    }

    #[must_use]
    fn to_legacy_evidence(&self) -> ProcessEvidence {
        ProcessEvidence {
            pid: self.pid,
            name: self.name.clone(),
            command_line: self.command_line.clone().unwrap_or_default(),
        }
    }
}

impl From<ProcessEvidence> for ObservedProcess {
    fn from(value: ProcessEvidence) -> Self {
        Self::with_command_line(value.pid, value.name, None, value.command_line)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ProcessView<'a> {
    pub pid: u32,
    pub name: &'a str,
    pub executable_path: Option<&'a Path>,
    pub command_line: Option<&'a [String]>,
}

pub struct DriverContext<'a> {
    pub request: &'a DiscoveryRequest,
    pub processes: &'a [ProcessEvidence],
    observed_processes: Option<&'a [ObservedProcess]>,
}

impl<'a> DriverContext<'a> {
    #[must_use]
    pub const fn new(request: &'a DiscoveryRequest, processes: &'a [ProcessEvidence]) -> Self {
        Self {
            request,
            processes,
            observed_processes: None,
        }
    }

    #[must_use]
    pub const fn with_observed_processes(
        request: &'a DiscoveryRequest,
        processes: &'a [ProcessEvidence],
        observed_processes: &'a [ObservedProcess],
    ) -> Self {
        Self {
            request,
            processes,
            observed_processes: Some(observed_processes),
        }
    }

    /// Extended process observations when available (including `executable_path`
    /// and `None` vs `Some(&[])` command-line presence).
    #[must_use]
    pub const fn observed_processes(&self) -> Option<&'a [ObservedProcess]> {
        self.observed_processes
    }

    pub(crate) fn for_each_process_view(&self, mut f: impl FnMut(ProcessView<'a>)) {
        if let Some(observed) = self.observed_processes {
            for process in observed {
                f(process.as_view());
            }
        } else {
            for process in self.processes {
                f(ProcessView {
                    pid: process.pid,
                    name: &process.name,
                    executable_path: None,
                    command_line: Some(&process.command_line),
                });
            }
        }
    }

    pub(crate) fn has_omitted_command_line(&self, harness: Harness) -> bool {
        self.observed_processes.is_some_and(|observed| {
            observed.iter().any(|process| {
                process.pid > 0
                    && process.command_line.is_none()
                    && (is_harness_process(harness, process.as_view())
                        || (process.executable_path.is_none() && process.name.is_empty()))
            })
        })
    }
}

/// Driver-side warning detail before the registry attaches the driver id.
///
/// Drivers never pass marker values, argv, or source excerpts as `message`;
/// only bounded locators and counts. The registry escapes control characters
/// and truncates through [`warn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverWarning {
    pub code: WarningCode,
    pub message: String,
}

#[must_use]
pub fn driver_warning(code: WarningCode, message: String) -> DriverWarning {
    DriverWarning { code, message }
}

#[derive(Debug, Default)]
pub struct DriverOutput {
    pub sessions: Vec<SessionRecord>,
    pub warnings: Vec<DriverWarning>,
    pub truncated: bool,
    /// Candidates this driver inspected, including excluded, warned,
    /// duplicate, and contract-rejected records. The registry debits this
    /// from the caller work budget, so examination — not only accepted
    /// output — constrains later drivers. Drivers must keep it at or below
    /// the bound they were given.
    pub examined: usize,
}

#[derive(Debug, Default)]
pub struct SearchDriverOutput {
    pub matches: Vec<IdentityMatch>,
    pub inconclusive: Vec<SessionRecord>,
    pub warnings: Vec<DriverWarning>,
}

/// A report is a complete negative for a driver when that driver ran,
/// produced zero sessions, raised no warning, and the report is not
/// truncated. Filter-zero matches remain legitimate complete negatives.
#[must_use]
pub fn driver_complete(report: &DiscoveryReport, driver_id: &str) -> bool {
    report
        .drivers
        .iter()
        .any(|descriptor| descriptor.id == driver_id)
        && !report
            .sessions
            .iter()
            .any(|session| session.driver == driver_id)
        && !report
            .warnings
            .iter()
            .any(|warning| warning.driver == driver_id)
        && !report.sessions_truncated
}

pub trait SessionDriver: Send + Sync {
    fn descriptor(&self) -> DriverDescriptor;

    /// Discover content-free records from this driver's source format.
    ///
    /// # Errors
    ///
    /// Returns a driver error when the source root cannot be safely inspected.
    /// Individual malformed records should be reported in `DriverOutput::warnings`.
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError>;

    /// Search bounded driver-owned sources for exact identity markers.
    ///
    /// Implementations must never return matched text or surrounding content.
    ///
    /// # Errors
    ///
    /// Returns a driver error when a source cannot be inspected safely.
    fn search_exact(
        &self,
        context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError>;

    /// Whether this driver handles the supplied recovery source root when a
    /// harness registers multiple coexisting format drivers.
    fn applies_to_recovery_root(&self, _root: &Path) -> bool {
        true
    }

    /// Stream recovery census observations without retaining the whole
    /// selected universe. Unimplemented drivers are explicitly incomplete.
    fn recovery_scan(
        &self,
        _context: &RecoveryDriverContext<'_>,
        _sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        RecoveryDriverOutput {
            reasons: vec!["unsupported_driver"],
            ..RecoveryDriverOutput::default()
        }
    }
}

#[derive(Default)]
pub struct DriverRegistry {
    drivers: Vec<Box<dyn SessionDriver>>,
}

impl DriverRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, driver: impl SessionDriver + 'static) {
        self.drivers.push(Box::new(driver));
        self.drivers
            .sort_by_key(|driver| std::cmp::Reverse(driver.descriptor().priority));
    }

    #[must_use]
    pub fn with_default_drivers() -> Self {
        let mut registry = Self::new();
        registry.register(GrokSqliteDriver);
        registry.register(AgyDriver);
        registry.register(ClaudeCodeDriver);
        registry.register(CodexDriver);
        registry.register(GrokDriver);
        registry.register(OpenCodeDriver);
        registry
    }

    /// Discover content-free records across the selected drivers.
    ///
    /// The caller bound caps work and output across the whole registry, not
    /// per driver: each driver sees only the sessions still unfilled, and
    /// iteration stops with `sessions_truncated` once the bound is filled.
    /// Fill order is driver priority order, consistent with `search_exact`;
    /// the final pool is still sorted by recency for display. An exact
    /// `session_id` lookup is targeted rather than enumeration, so every
    /// driver runs there with the full bound and no driver is skipped.
    /// File-driver enumeration honors the same caller bound for exact
    /// lookups: a target beyond the bound is an honest miss with
    /// `sessions_truncated`, never an unbounded walk.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryRequestError::InvalidMaxSessions`] when
    /// `max_sessions` is outside `1..=10000`. An illegal bound fails closed:
    /// it is never clamped, never coded as a source warning, and never
    /// reported through `sessions_truncated`.
    pub fn discover(
        &self,
        request: &DiscoveryRequest,
    ) -> Result<DiscoveryReport, DiscoveryRequestError> {
        if !(1..=10_000).contains(&request.max_sessions) {
            return Err(DiscoveryRequestError::InvalidMaxSessions);
        }
        let mut warnings = Vec::new();
        let observed_at = now_rfc3339();
        let observed_processes = observed_process_snapshot(&mut warnings);
        Ok(self.discover_inner(request, &observed_processes, warnings, observed_at))
    }

    /// Discover content-free records using caller-supplied host process observations.
    ///
    /// Never invokes `sysprims_proc::snapshot()`, even when `processes` is empty (`&[]`),
    /// allowing polling daemons to reuse one host process table read without triggering
    /// per-PID command-line argument collection (`KERN_PROCARGS2` on macOS).
    ///
    /// Liveness notes:
    /// - `AgyDriver` still invokes `sysprims_proc::list_fds` for PIDs in `processes`
    ///   identified as Agy processes so open `presence/<conversation-id>.lock` file
    ///   descriptors bind live sessions without `argv`.
    /// - `GrokSqliteDriver` binds active `SQLite` writer-lease PIDs using `name` or
    ///   `executable_path` (including `.grok/runtime/.../node`) without `argv`.
    /// - When a process in `processes` omits `command_line` (`None`, as distinct from
    ///   an observed empty `Some(vec![])`) and a driver emits an unbound session whose
    ///   liveness or fallback liveness required `argv`, that driver emits a content-free
    ///   [`WarningCode::SourcePartiallyEnumerated`] diagnostic.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryRequestError::InvalidMaxSessions`] when `max_sessions` is
    /// outside `1..=10000`.
    pub fn discover_with_processes(
        &self,
        request: &DiscoveryRequest,
        processes: &[ObservedProcess],
    ) -> Result<DiscoveryReport, DiscoveryRequestError> {
        if !(1..=10_000).contains(&request.max_sessions) {
            return Err(DiscoveryRequestError::InvalidMaxSessions);
        }
        let observed_at = now_rfc3339();
        Ok(self.discover_inner(request, processes, Vec::new(), observed_at))
    }

    fn discover_inner(
        &self,
        request: &DiscoveryRequest,
        observed_processes: &[ObservedProcess],
        mut warnings: Vec<DiscoveryWarning>,
        observed_at: String,
    ) -> DiscoveryReport {
        let effective_request = request.clone();
        let legacy_processes: Vec<ProcessEvidence> = observed_processes
            .iter()
            .map(ObservedProcess::to_legacy_evidence)
            .collect();

        let mut descriptors = Vec::new();
        let mut sessions = BTreeMap::new();
        let mut sessions_truncated = false;
        // Work budget: examination debits, not only accepted output. A
        // driver that inspects and excludes N candidates constrains the
        // next driver exactly as one that yields N.
        let mut consumed_work: usize = 0;
        for driver in &self.drivers {
            let descriptor = driver.descriptor();
            if !effective_request.includes(descriptor.harness) {
                continue;
            }
            let mut driver_request = effective_request.clone();
            if driver_request.session_id.is_none() {
                let Some(budget) =
                    driver_budget(driver_request.max_sessions, sessions.len(), consumed_work)
                else {
                    sessions_truncated = true;
                    break;
                };
                driver_request.max_sessions = budget;
            }
            let context = DriverContext::with_observed_processes(
                &driver_request,
                &legacy_processes,
                observed_processes,
            );
            descriptors.push(descriptor.clone());
            match driver.discover(&context) {
                Ok(output) => {
                    sessions_truncated |= output.truncated;
                    consumed_work = consumed_work.saturating_add(output.examined);
                    warnings.extend(with_driver(descriptor.id, output.warnings));
                    for record in output
                        .sessions
                        .into_iter()
                        .filter(|record| effective_request.matches(record))
                    {
                        sessions
                            .entry((record.harness, record.session_id.clone()))
                            .or_insert(record);
                    }
                }
                Err(error) => {
                    push_driver_error(&mut warnings, descriptor.id, &error);
                }
            }
        }

        let mut sessions: Vec<_> = sessions.into_values().collect();
        sessions.sort_by(|left, right| {
            right
                .updated_at
                .cmp(&left.updated_at)
                .then_with(|| left.harness.cmp(&right.harness))
                .then_with(|| left.session_id.cmp(&right.session_id))
        });
        if sessions.len() > effective_request.max_sessions {
            sessions.truncate(effective_request.max_sessions);
            sessions_truncated = true;
        }
        let (warnings, warnings_truncated) = cap_warnings(warnings, effective_request.max_sessions);

        DiscoveryReport {
            contract: "crowprims/session-discovery-report/v0",
            sessions,
            drivers: descriptors,
            warnings,
            observed_at,
            sessions_truncated,
            warnings_truncated,
        }
    }

    /// Fetch one exact harness/session pair through [`discover`].
    ///
    /// The caller `max_sessions` is honored as the enumeration work bound
    /// for the lookup (output holds at most the one requested pair); a
    /// target beyond the bound is an honest miss with `sessions_truncated`.
    ///
    /// # Errors
    ///
    /// Mirrors [`discover`]: returns [`DiscoveryRequestError::InvalidMaxSessions`]
    /// when `max_sessions` is outside `1..=10000`.
    pub fn get(
        &self,
        request: &DiscoveryRequest,
        harness: Harness,
        session_id: &str,
    ) -> Result<DiscoveryReport, DiscoveryRequestError> {
        let mut request = request.clone();
        request.harnesses = BTreeSet::from([harness]);
        request.session_id = Some(session_id.to_owned());
        self.discover(&request)
    }

    /// Search driver-owned session sources without returning source content.
    ///
    /// # Errors
    ///
    /// Returns an error when marker or scan bounds are invalid.
    pub fn search_exact(
        &self,
        request: &IdentitySearchRequest,
    ) -> Result<IdentitySearchReport, SearchRequestError> {
        validate_search_request(request)?;

        let mut warnings = Vec::new();
        let observed_at = now_rfc3339();
        let observed_processes = observed_process_snapshot(&mut warnings);
        let legacy_processes: Vec<ProcessEvidence> = observed_processes
            .iter()
            .map(ObservedProcess::to_legacy_evidence)
            .collect();
        let mut descriptors = Vec::new();
        let mut matches = Vec::new();
        let mut inconclusive = Vec::new();
        let mut sessions_scanned = 0usize;
        let mut work_consumed = 0usize;
        let mut sessions_truncated = false;
        let mut results_truncated = false;

        let selected = self
            .drivers
            .iter()
            .filter(|driver| request.discovery.includes(driver.descriptor().harness))
            .collect::<Vec<_>>();
        for (index, driver) in selected.iter().enumerate() {
            let descriptor = driver.descriptor();
            let Some(budget) =
                driver_budget(request.limits.max_sessions, sessions_scanned, work_consumed)
            else {
                sessions_truncated = true;
                break;
            };
            descriptors.push(descriptor.clone());
            let mut discovery_request = request.discovery.clone();
            discovery_request.max_sessions = budget;
            let context = DriverContext::with_observed_processes(
                &discovery_request,
                &legacy_processes,
                &observed_processes,
            );
            let discovered = match driver.discover(&context) {
                Ok(output) => output,
                Err(error) => {
                    push_driver_error(&mut warnings, descriptor.id, &error);
                    continue;
                }
            };
            sessions_truncated |= discovered.truncated;
            work_consumed = work_consumed.saturating_add(discovered.examined);
            warnings.extend(with_driver(descriptor.id, discovered.warnings));
            let mut sessions = discovered
                .sessions
                .into_iter()
                .filter(|record| request.discovery.matches(record))
                .collect::<Vec<_>>();
            if sessions.len() > budget {
                sessions.truncate(budget);
                sessions_truncated = true;
            }
            sessions_scanned += sessions.len();
            match driver.search_exact(&context, &sessions, &request.markers, request.limits) {
                Ok(output) => {
                    warnings.extend(with_driver(descriptor.id, output.warnings));
                    inconclusive.extend(output.inconclusive);
                    for found in output.matches {
                        if matches.len() == request.limits.max_results {
                            results_truncated = true;
                            break;
                        }
                        matches.push(found);
                    }
                }
                Err(error) => {
                    push_driver_error(&mut warnings, descriptor.id, &error);
                }
            }
            if results_truncated {
                break;
            }
            if sessions_scanned == request.limits.max_sessions && index + 1 < selected.len() {
                sessions_truncated = true;
                break;
            }
        }

        matches.sort_by(|left, right| {
            left.session
                .harness
                .cmp(&right.session.harness)
                .then_with(|| left.session.session_id.cmp(&right.session.session_id))
        });
        let (warnings, warnings_truncated) = cap_warnings(warnings, request.limits.max_sessions);
        Ok(IdentitySearchReport {
            contract: IDENTITY_SEARCH_REPORT_CONTRACT,
            matches,
            inconclusive,
            drivers: descriptors,
            warnings,
            observed_at,
            sessions_truncated,
            results_truncated,
            warnings_truncated,
        })
    }
}

fn observed_process_snapshot(warnings: &mut Vec<DiscoveryWarning>) -> Vec<ObservedProcess> {
    match sysprims_proc::snapshot() {
        Ok(snapshot) => snapshot
            .processes
            .into_iter()
            .map(|process| {
                ObservedProcess::with_command_line(
                    process.pid,
                    process.name,
                    process
                        .exe_path
                        .filter(|p| !p.is_empty())
                        .map(PathBuf::from),
                    process.cmdline,
                )
            })
            .collect(),
        Err(error) => {
            // The process table is a read source like any other: when it
            // cannot be snapshotted, liveness evidence is incomplete.
            warnings.push(warn(
                "process-evidence",
                WarningCode::SourceUnreadable,
                &format!(
                    "process snapshot unavailable: {error}; liveness evidence may be incomplete"
                ),
            ));
            Vec::new()
        }
    }
}

/// Detail bound for a single warning message.
///
/// Locators stay well under the 8192-character schema bound; the constructor
/// truncates defensively so a hostile path can never bloat a report.
const MAX_WARNING_DETAIL_CHARS: usize = 256;

/// Containment is computed on lexically normalized paths without resolving
/// symlinks, because matching only filters display metadata while every
/// byte read goes through the no-follow open layer that refuses symlinked
/// leaves.
pub(crate) fn cwd_contains(requested: &Path, candidate: &Path) -> bool {
    let (Some(requested), Some(candidate)) =
        (normalize_lexical(requested), normalize_lexical(candidate))
    else {
        return false;
    };
    candidate == requested || candidate.starts_with(&requested)
}

/// Resolve `.` and `..` lexically with no filesystem access.
///
/// Returns `None` when `..` climbs past the root: an escaped path never
/// matches, and a requested directory that escapes matches nothing. symlinks
/// are deliberately never resolved here; see [`cwd_contains`].
pub(crate) fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    // An empty stack (`.`, `foo/..`) would match every candidate through
    // `starts_with`, so it fails closed instead: ambiguity never widens.
    if normalized.as_os_str().is_empty() {
        return None;
    }
    Some(normalized)
}

pub(crate) fn warn(driver: &'static str, code: WarningCode, detail: &str) -> DiscoveryWarning {
    let detail = escape_control_characters(detail);
    DiscoveryWarning {
        driver,
        code,
        message: truncate_chars(&detail, MAX_WARNING_DETAIL_CHARS),
    }
}

fn push_driver_error(
    warnings: &mut Vec<DiscoveryWarning>,
    driver: &'static str,
    error: &DriverError,
) {
    warnings.push(warn(driver, error.warning_code(), &error.to_string()));
}

fn with_driver(driver: &'static str, details: Vec<DriverWarning>) -> Vec<DiscoveryWarning> {
    details
        .into_iter()
        .map(|detail| warn(driver, detail.code, &detail.message))
        .collect()
}

/// Remaining per-driver budget from accepted output and examined work.
///
/// Both rooms debit the same caller bound: accepted records and examined
/// candidates constrain later drivers alike. `None` means the budget is
/// spent and iteration must stop with the truncation flag set.
fn driver_budget(max: usize, used_output: usize, used_work: usize) -> Option<usize> {
    let budget = max
        .saturating_sub(used_output)
        .min(max.saturating_sub(used_work));
    if budget == 0 {
        None
    } else {
        Some(budget)
    }
}

/// Cut the collected warnings to the caller bound, reporting the cut.
///
/// Driver-priority order is kept, so the first `cap` warnings survive. The
/// signal is the flag alone: caller-bound truncation never takes a warning
/// `code`.
fn cap_warnings(mut warnings: Vec<DiscoveryWarning>, cap: usize) -> (Vec<DiscoveryWarning>, bool) {
    if warnings.len() > cap {
        warnings.truncate(cap);
        (warnings, true)
    } else {
        (warnings, false)
    }
}

fn escape_control_characters(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    value.chars().take(max).collect()
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("current UTC time always formats as RFC 3339")
}

fn validate_search_request(request: &IdentitySearchRequest) -> Result<(), SearchRequestError> {
    if request.markers.is_empty() {
        return Err(SearchRequestError::NoMarkers);
    }
    if request.markers.len() > 16 {
        return Err(SearchRequestError::TooManyMarkers);
    }
    let mut labels = BTreeSet::new();
    for marker in &request.markers {
        if marker.label.is_empty()
            || marker.label.len() > 64
            || !marker
                .label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(SearchRequestError::InvalidLabel);
        }
        if marker.exact.is_empty() || marker.exact.len() > 256 {
            return Err(SearchRequestError::InvalidValue);
        }
        if !labels.insert(&marker.label) {
            return Err(SearchRequestError::DuplicateLabel);
        }
    }
    if !(1..=16_777_216).contains(&request.limits.max_source_bytes) {
        return Err(SearchRequestError::InvalidSourceLimit);
    }
    if !(1..=10_000).contains(&request.limits.max_sessions) {
        return Err(SearchRequestError::InvalidSessionLimit);
    }
    // The discovery bound feeds driver truncation flags directly; an illegal
    // value here would report `sessions_truncated` with zero candidates, the
    // same lie closed in `discover`.
    if !(1..=10_000).contains(&request.discovery.max_sessions) {
        return Err(SearchRequestError::InvalidSessionLimit);
    }
    if !(1..=1000).contains(&request.limits.max_results) {
        return Err(SearchRequestError::InvalidResultLimit);
    }
    Ok(())
}

pub(crate) fn parse_timestamp(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
}

fn path_basename_lower(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

pub(crate) fn is_agy_token(raw: &str) -> bool {
    let base = path_basename_lower(raw);
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    stem == "agy" || stem.starts_with("agy-")
}

pub(crate) fn is_grok_executable_str(raw: &str) -> bool {
    let segments: Vec<&str> = raw
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .collect();
    let Some(last) = segments.last() else {
        return false;
    };
    let lower = last.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if stem.contains("grok") {
        return true;
    }
    stem == "node"
        && segments.windows(2).any(|pair| {
            pair[0].eq_ignore_ascii_case(".grok") && pair[1].eq_ignore_ascii_case("runtime")
        })
}

pub(crate) fn is_harness_process(harness: Harness, process: ProcessView<'_>) -> bool {
    let exe_str = process.executable_path.map(path_string);
    let arg0 = process
        .command_line
        .and_then(|argv| argv.first())
        .map(String::as_str);
    match harness {
        Harness::Agy => {
            is_agy_token(process.name)
                || exe_str.as_deref().is_some_and(is_agy_token)
                || arg0.is_some_and(is_agy_token)
        }
        Harness::Grok => {
            process.name.to_ascii_lowercase().contains("grok")
                || exe_str.as_deref().is_some_and(is_grok_executable_str)
                || arg0.is_some_and(is_grok_executable_str)
        }
        Harness::ClaudeCode => {
            let matches = |s: &str| path_basename_lower(s).contains("claude");
            process.name.to_ascii_lowercase().contains("claude")
                || exe_str.as_deref().is_some_and(matches)
                || arg0.is_some_and(matches)
        }
        Harness::Codex => {
            let matches = |s: &str| path_basename_lower(s).contains("codex");
            process.name.to_ascii_lowercase().contains("codex")
                || exe_str.as_deref().is_some_and(matches)
                || arg0.is_some_and(matches)
        }
        Harness::OpenCode => {
            let matches = |s: &str| path_basename_lower(s).contains("opencode");
            process.name.to_ascii_lowercase().contains("opencode")
                || exe_str.as_deref().is_some_and(matches)
                || arg0.is_some_and(matches)
        }
    }
}

pub(crate) fn observed_pid_for_view(
    harness: Harness,
    session_id: &str,
    process: ProcessView<'_>,
) -> Option<u32> {
    if process.pid == 0 || !is_harness_process(harness, process) {
        return None;
    }
    let argv = process.command_line?;
    argv.iter()
        .any(|argument| {
            argument == session_id
                || argument
                    .strip_prefix("--resume=")
                    .is_some_and(|value| value == session_id)
                || argument
                    .strip_prefix("--session=")
                    .is_some_and(|value| value == session_id)
        })
        .then_some(process.pid)
}

pub(crate) fn observed_pid_in_context(
    harness: Harness,
    session_id: &str,
    context: &DriverContext<'_>,
) -> Option<u32> {
    if let Some(observed) = context.observed_processes {
        observed
            .iter()
            .find_map(|process| observed_pid_for_view(harness, session_id, process.as_view()))
    } else {
        observed_pid(harness, session_id, context.processes)
    }
}

pub(crate) fn observed_pid(
    harness: Harness,
    session_id: &str,
    processes: &[ProcessEvidence],
) -> Option<u32> {
    processes.iter().find_map(|process| {
        observed_pid_for_view(
            harness,
            session_id,
            ProcessView {
                pid: process.pid,
                name: &process.name,
                executable_path: None,
                command_line: Some(&process.command_line),
            },
        )
    })
}

pub(crate) fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_with_times(created_at: Option<&str>, updated_at: Option<&str>) -> SessionRecord {
        SessionRecord {
            contract: SESSION_RECORD_CONTRACT,
            driver: "test-driver",
            harness: Harness::Codex,
            session_id: "test-session".to_owned(),
            harness_version: None,
            working_directory: None,
            created_at: created_at.map(str::to_owned),
            updated_at: updated_at.map(str::to_owned),
            provenance: SessionProvenance {
                working_directory: None,
                created_at: created_at.map(|_| MetadataProvenance::HarnessMetadata),
                updated_at: updated_at.map(|_| MetadataProvenance::HarnessMetadata),
            },
            source: SessionSource {
                kind: SourceKind::Jsonl,
                locator: "fixture.jsonl".into(),
            },
            compatibility: Compatibility::UnknownVersion,
            observed_live: false,
            pid: None,
        }
    }

    #[test]
    fn harness_wire_names_match_the_contract() {
        assert_eq!(serde_json::to_string(&Harness::Agy).unwrap(), "\"agy\"");
        assert_eq!(
            serde_json::to_string(&Harness::ClaudeCode).unwrap(),
            "\"claude-code\""
        );
        assert_eq!(
            serde_json::to_string(&Harness::OpenCode).unwrap(),
            "\"opencode\""
        );
    }

    #[test]
    fn time_bounds_fail_closed_without_a_parseable_timestamp() {
        let mut request = DiscoveryRequest::new("/home/test".into());
        request.modified_since = parse_timestamp("2026-08-30T10:00:00Z");

        assert!(!request.matches(&record_with_times(None, None)));
        assert!(!request.matches(&record_with_times(Some("not-a-time"), None)));
        assert!(!request.matches(&record_with_times(Some("2026-08-30T09:59:59Z"), None)));
        assert!(request.matches(&record_with_times(Some("2026-08-30T10:00:00Z"), None)));
    }

    #[test]
    fn identity_markers_require_unique_labels_and_byte_bounded_values() {
        let duplicate = IdentitySearchRequest {
            discovery: DiscoveryRequest::new("/home/test".into()),
            markers: vec![
                IdentityMarker {
                    label: "role".to_owned(),
                    exact: "first".to_owned(),
                },
                IdentityMarker {
                    label: "role".to_owned(),
                    exact: "second".to_owned(),
                },
            ],
            limits: SearchLimits::default(),
        };
        assert!(matches!(
            validate_search_request(&duplicate),
            Err(SearchRequestError::DuplicateLabel)
        ));

        let multibyte = IdentitySearchRequest {
            discovery: DiscoveryRequest::new("/home/test".into()),
            markers: vec![IdentityMarker {
                label: "role".to_owned(),
                exact: "é".repeat(129),
            }],
            limits: SearchLimits::default(),
        };
        assert!(matches!(
            validate_search_request(&multibyte),
            Err(SearchRequestError::InvalidValue)
        ));
    }

    #[test]
    fn warning_messages_escape_control_characters() {
        let warning = warn("test", WarningCode::SourceUnreadable, "first\nsecond\u{1b}");
        assert_eq!(warning.driver, "test");
        assert_eq!(warning.code, WarningCode::SourceUnreadable);
        assert_eq!(warning.message, "first\\nsecond\\u{1b}");
    }

    #[test]
    fn cwd_containment_is_lexical_and_component_aware() {
        fn request_for(cwd: &str) -> DiscoveryRequest {
            let mut request = DiscoveryRequest::new("/home/test".into());
            request.working_directory = Some(cwd.into());
            request
        }
        fn record_with_cwd(cwd: &str) -> SessionRecord {
            SessionRecord {
                working_directory: Some(cwd.into()),
                ..record_with_times(None, None)
            }
        }

        assert!(request_for("/work").matches(&record_with_cwd("/work")));
        assert!(request_for("/work").matches(&record_with_cwd("/work/sub")));
        // Prefix lookalikes share no component.
        assert!(!request_for("/work").matches(&record_with_cwd("/work-evil")));
        // Dot-dot traversal escapes the filter; benign normalization stays.
        assert!(!request_for("/work").matches(&record_with_cwd("/work/../evil")));
        assert!(request_for("/work").matches(&record_with_cwd("/work/sub/..")));
        assert!(!request_for("/work").matches(&record_with_cwd("/work/sub/../../evil")));
        // A requested directory that escapes matches nothing.
        assert!(!request_for("/work/../../evil").matches(&record_with_cwd("/evil")));
        // Relative filters never match absolute candidates.
        assert!(!request_for("work").matches(&record_with_cwd("/work/sub")));
        // Empty-after-normalization requests match nothing: `.` and `foo/..`
        // must not widen to every record.
        assert!(!request_for(".").matches(&record_with_cwd("/work/sub")));
        assert!(!request_for("foo/..").matches(&record_with_cwd("/work/sub")));
        assert!(!request_for(".").matches(&record_with_cwd("work/sub")));
        // symlinks are never resolved at match time: lexical only.
        assert!(request_for("/work").matches(&record_with_cwd("/work/link")));
    }

    #[test]
    fn warning_details_are_char_bounded() {
        let warning = warn("test", WarningCode::SourceMissing, &"x".repeat(10_000));
        assert_eq!(warning.message.chars().count(), 256);
    }

    #[test]
    fn warning_cap_keeps_priority_order_and_reports_the_cut() {
        let warnings: Vec<DiscoveryWarning> = (0..5)
            .map(|index| {
                warn(
                    "test-driver",
                    WarningCode::SourceUnreadable,
                    &format!("leaf {index} unreadable"),
                )
            })
            .collect();
        let (kept, truncated) = cap_warnings(warnings.clone(), 5);
        assert_eq!(kept.len(), 5);
        assert!(!truncated);
        let (kept, truncated) = cap_warnings(warnings, 3);
        assert_eq!(kept.len(), 3);
        assert!(truncated);
        assert!(kept[0].message.contains("leaf 0"));
        assert!(kept[2].message.contains("leaf 2"));
        let (kept, truncated) = cap_warnings(Vec::new(), 0);
        assert!(kept.is_empty());
        assert!(!truncated);
    }

    #[test]
    fn warning_codes_serialize_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&WarningCode::SourcePartiallyEnumerated).unwrap(),
            "\"source_partially_enumerated\""
        );
        assert_eq!(
            serde_json::to_string(&WarningCode::RecordExcludedInvalidTimestamp).unwrap(),
            "\"record_excluded_invalid_timestamp\""
        );
    }

    #[test]
    fn driver_complete_requires_a_clean_run() {
        fn report_with(
            driver_present: bool,
            sessions: usize,
            warned: bool,
            truncated: bool,
        ) -> DiscoveryReport {
            DiscoveryReport {
                contract: "test",
                sessions: (0..sessions)
                    .map(|index| SessionRecord {
                        driver: "test-driver",
                        session_id: format!("session-{index}"),
                        ..record_with_times(None, None)
                    })
                    .collect(),
                drivers: if driver_present {
                    vec![DriverDescriptor {
                        id: "test-driver",
                        harness: Harness::Codex,
                        driver_version: "0",
                        source_format: "test",
                        tested_harness_versions: "test",
                        priority: 0,
                    }]
                } else {
                    Vec::new()
                },
                warnings: if warned {
                    vec![warn(
                        "test-driver",
                        WarningCode::SourceUnreadable,
                        "leaf unreadable",
                    )]
                } else {
                    Vec::new()
                },
                observed_at: "2026-09-07T00:00:00Z".to_owned(),
                sessions_truncated: truncated,
                warnings_truncated: false,
            }
        }

        assert!(driver_complete(
            &report_with(true, 0, false, false),
            "test-driver"
        ));
        assert!(!driver_complete(
            &report_with(false, 0, false, false),
            "test-driver"
        ));
        assert!(!driver_complete(
            &report_with(true, 1, false, false),
            "test-driver"
        ));
        assert!(!driver_complete(
            &report_with(true, 0, true, false),
            "test-driver"
        ));
        assert!(!driver_complete(
            &report_with(true, 0, false, true),
            "test-driver"
        ));
        assert!(!driver_complete(
            &report_with(true, 0, false, false),
            "other-driver"
        ));
    }
}
