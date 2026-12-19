//! Bounded, content-free recovery census. Existing discovery operations keep
//! their v0 semantics; this module owns the separate request and report.

use crate::{
    now_rfc3339, parse_timestamp, Compatibility, DriverDescriptor, DriverRegistry, Harness,
    SessionProvenance, SessionRecord, SessionSource,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

pub const REQUEST_CONTRACT: &str = "crowprims/recovery-census-request/v0";
pub const REPORT_CONTRACT: &str = "crowprims/recovery-census-report/v0";
pub const FAILURE_CONTRACT: &str = "crowprims/recovery-census-failure/v0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCensusRequest {
    pub contract: String,
    pub harnesses: Vec<Harness>,
    pub source_roots: BTreeMap<Harness, PathBuf>,
    pub cwd: Option<CensusCwd>,
    pub time: CensusTime,
    pub limits: CensusLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CensusCwd {
    pub path: PathBuf,
    pub mode: CensusCwdMode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CensusCwdMode {
    Exact,
    Subtree,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CensusTime {
    pub from_inclusive: Option<String>,
    pub before_exclusive: Option<String>,
    pub unknown: UnknownTimePolicy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownTimePolicy {
    Include,
    Exclude,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CensusLimits {
    pub max_results: usize,
    pub max_entries: usize,
    pub max_metadata_reads: usize,
    pub max_candidates: usize,
    pub max_metadata_bytes: usize,
    pub max_record_bytes: usize,
    pub max_report_bytes: usize,
    pub max_warnings: usize,
    pub max_elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    InvalidRequest,
    UnsupportedVersion,
    UnsupportedDriver,
    SourceMissing,
    SourceUnreadable,
    SourceChanged,
    SourceRefused,
    InvalidTimestamp,
    BudgetExhausted,
    ReportLimit,
    Cancelled,
    Internal,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureOperation {
    Admit,
    Enumerate,
    ReadMetadata,
    Render,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryFailure {
    pub contract: String,
    pub code: FailureCode,
    pub operation: FailureOperation,
    pub harness: Option<Harness>,
    pub driver: Option<String>,
    pub retryable: Option<bool>,
    pub detail: String,
}

impl std::fmt::Display for RecoveryFailure {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(fmt, "recovery census {:?}: {}", self.code, self.detail)
    }
}

impl std::error::Error for RecoveryFailure {}

impl RecoveryFailure {
    fn new(code: FailureCode, operation: FailureOperation, detail: &'static str) -> Self {
        Self {
            contract: FAILURE_CONTRACT.to_owned(),
            code,
            operation,
            harness: None,
            driver: None,
            retryable: Some(false),
            detail: detail.to_owned(),
        }
    }

    pub(crate) fn driver(
        code: FailureCode,
        operation: FailureOperation,
        harness: Harness,
        driver: Option<&str>,
        detail: &'static str,
    ) -> Self {
        Self {
            contract: FAILURE_CONTRACT.to_owned(),
            code,
            operation,
            harness: Some(harness),
            driver: driver.map(str::to_owned),
            retryable: None,
            detail: detail.to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectedTimeSource {
    UpdatedAt,
    CreatedAt,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct CensusSession {
    pub record: SessionRecord,
    pub selection_time: Option<String>,
    pub selection_time_source: SelectedTimeSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllocatedBudget {
    pub entries: usize,
    pub metadata_reads: usize,
    pub candidates: usize,
    pub metadata_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverCoverage {
    pub harness: Harness,
    pub driver: Option<String>,
    pub requested: bool,
    pub executed: bool,
    pub complete: bool,
    pub allocated: AllocatedBudget,
    pub entries_visited: usize,
    pub metadata_reads: usize,
    pub candidates_examined: usize,
    pub accepted_candidates: usize,
    pub returned_count: usize,
    pub metadata_bytes_read: usize,
    pub invalid_timestamps: usize,
    pub unknown_time_excluded: usize,
    pub unknown_time_included: usize,
    pub reasons: Vec<&'static str>,
}

impl DriverCoverage {
    fn new(harness: Harness, driver: Option<String>, allocated: AllocatedBudget) -> Self {
        Self {
            harness,
            driver,
            requested: true,
            executed: false,
            complete: false,
            allocated,
            entries_visited: 0,
            metadata_reads: 0,
            candidates_examined: 0,
            accepted_candidates: 0,
            returned_count: 0,
            metadata_bytes_read: 0,
            invalid_timestamps: 0,
            unknown_time_excluded: 0,
            unknown_time_included: 0,
            reasons: vec!["budget_unallocated"],
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RecoveryCensusReport {
    pub contract: &'static str,
    pub observed_from: String,
    pub observed_through: String,
    pub sessions: Vec<CensusSession>,
    pub coverage: Vec<DriverCoverage>,
    pub failures: Vec<RecoveryFailure>,
    pub matched_total: Option<usize>,
    pub results_truncated: bool,
    pub output_limits: Vec<&'static str>,
    pub examination_complete: bool,
    pub warnings_truncated: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSessionRecord {
    contract: String,
    driver: String,
    harness: Harness,
    session_id: String,
    harness_version: Option<String>,
    working_directory: Option<PathBuf>,
    created_at: Option<String>,
    updated_at: Option<String>,
    provenance: SessionProvenance,
    source: SessionSource,
    compatibility: Compatibility,
    observed_live: bool,
    pid: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCensusSession {
    record: WireSessionRecord,
    selection_time: Option<String>,
    selection_time_source: SelectedTimeSource,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDriverCoverage {
    harness: Harness,
    driver: Option<String>,
    requested: bool,
    executed: bool,
    complete: bool,
    allocated: AllocatedBudget,
    entries_visited: usize,
    metadata_reads: usize,
    candidates_examined: usize,
    accepted_candidates: usize,
    returned_count: usize,
    metadata_bytes_read: usize,
    invalid_timestamps: usize,
    unknown_time_excluded: usize,
    unknown_time_included: usize,
    reasons: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReport {
    contract: String,
    observed_from: String,
    observed_through: String,
    sessions: Vec<WireCensusSession>,
    coverage: Vec<WireDriverCoverage>,
    failures: Vec<RecoveryFailure>,
    matched_total: Option<usize>,
    results_truncated: bool,
    output_limits: Vec<String>,
    examination_complete: bool,
    warnings_truncated: bool,
}

fn report_symbol(value: &str) -> Option<&'static str> {
    match value {
        "complete" => Some("complete"),
        "budget_unallocated" => Some("budget_unallocated"),
        "entries_limit" => Some("entries_limit"),
        "metadata_reads_limit" => Some("metadata_reads_limit"),
        "candidates_limit" => Some("candidates_limit"),
        "metadata_bytes_limit" => Some("metadata_bytes_limit"),
        "record_bytes_limit" => Some("record_bytes_limit"),
        "report_bytes_limit" => Some("report_bytes_limit"),
        "results_limit" => Some("results_limit"),
        "elapsed_limit" => Some("elapsed_limit"),
        "cancelled" => Some("cancelled"),
        "unsupported_driver" => Some("unsupported_driver"),
        "source_missing" => Some("source_missing"),
        "source_unreadable" => Some("source_unreadable"),
        "source_changed" => Some("source_changed"),
        "source_refused" => Some("source_refused"),
        "invalid_timestamp" => Some("invalid_timestamp"),
        _ => None,
    }
}

impl RecoveryCensusReport {
    /// Decode a report and run stateless semantic validation against the request
    /// and registered driver descriptors.
    ///
    /// Unlike live production in [`DriverRegistry::recovery_census`] (which
    /// queries `SessionDriver::applies_to_recovery_root` against the live
    /// filesystem), `from_json` and [`Self::validate`] reconstruct per-driver
    /// budget plans directly from the report's declared `coverage` without
    /// touching `source_roots` on disk. That keeps stored reports decodable
    /// after source directories are moved or deleted, while enforcing exact
    /// budget-share arithmetic across the declared drivers. Consumers requiring
    /// proof that a specific multi-driver set ran on a coexisting store root
    /// must also compare `report.coverage` against their expected driver IDs.
    ///
    /// # Errors
    /// Returns a typed failure for malformed or inconsistent reports.
    #[allow(clippy::too_many_lines)]
    pub fn from_json(
        bytes: &[u8],
        request: &RecoveryCensusRequest,
        registry: &DriverRegistry,
    ) -> Result<Self, RecoveryFailure> {
        let invalid = || {
            RecoveryFailure::new(
                FailureCode::InvalidRequest,
                FailureOperation::Admit,
                "invalid recovery census report",
            )
        };
        request.validate()?;
        if bytes.len() > request.limits.max_report_bytes {
            return Err(invalid());
        }
        let wire: WireReport = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if wire.contract != REPORT_CONTRACT {
            return Err(invalid());
        }
        let mut sessions = Vec::with_capacity(wire.sessions.len());
        for item in wire.sessions {
            if item.record.contract != crate::SESSION_RECORD_CONTRACT {
                return Err(invalid());
            }
            let driver = registry
                .drivers
                .iter()
                .map(|value| value.descriptor())
                .find(|descriptor| {
                    descriptor.harness == item.record.harness && descriptor.id == item.record.driver
                })
                .map(|descriptor| descriptor.id)
                .ok_or_else(invalid)?;
            sessions.push(CensusSession {
                record: SessionRecord {
                    contract: crate::SESSION_RECORD_CONTRACT,
                    driver,
                    harness: item.record.harness,
                    session_id: item.record.session_id,
                    harness_version: item.record.harness_version,
                    working_directory: item.record.working_directory,
                    created_at: item.record.created_at,
                    updated_at: item.record.updated_at,
                    provenance: item.record.provenance,
                    source: item.record.source,
                    compatibility: item.record.compatibility,
                    observed_live: item.record.observed_live,
                    pid: item.record.pid,
                },
                selection_time: item.selection_time,
                selection_time_source: item.selection_time_source,
            });
        }
        let mut coverage = Vec::with_capacity(wire.coverage.len());
        for item in wire.coverage {
            coverage.push(DriverCoverage {
                harness: item.harness,
                driver: item.driver,
                requested: item.requested,
                executed: item.executed,
                complete: item.complete,
                allocated: item.allocated,
                entries_visited: item.entries_visited,
                metadata_reads: item.metadata_reads,
                candidates_examined: item.candidates_examined,
                accepted_candidates: item.accepted_candidates,
                returned_count: item.returned_count,
                metadata_bytes_read: item.metadata_bytes_read,
                invalid_timestamps: item.invalid_timestamps,
                unknown_time_excluded: item.unknown_time_excluded,
                unknown_time_included: item.unknown_time_included,
                reasons: item
                    .reasons
                    .iter()
                    .map(|value| report_symbol(value).ok_or_else(invalid))
                    .collect::<Result<Vec<_>, _>>()?,
            });
        }
        let report = Self {
            contract: REPORT_CONTRACT,
            observed_from: wire.observed_from,
            observed_through: wire.observed_through,
            sessions,
            coverage,
            failures: wire.failures,
            matched_total: wire.matched_total,
            results_truncated: wire.results_truncated,
            output_limits: wire
                .output_limits
                .iter()
                .map(|value| report_symbol(value).ok_or_else(invalid))
                .collect::<Result<Vec<_>, _>>()?,
            examination_complete: wire.examination_complete,
            warnings_truncated: wire.warnings_truncated,
        };
        report.validate(request, registry)?;
        Ok(report)
    }

    /// Check semantic constraints that JSON Schema alone cannot express.
    ///
    /// # Errors
    /// Returns a typed failure when the report, request, or driver coverage is inconsistent.
    pub fn validate(
        &self,
        request: &RecoveryCensusRequest,
        registry: &DriverRegistry,
    ) -> Result<(), RecoveryFailure> {
        request.validate()?;
        let plans = make_plans(registry, request, Some(&self.coverage))?;
        validate_report(self, request, &plans)
    }
}

#[derive(Default)]
pub struct Cancellation(AtomicBool);

impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

pub struct AdmittedRecoveryCensus<'a> {
    request: &'a RecoveryCensusRequest,
    from: Option<OffsetDateTime>,
    before: Option<OffsetDateTime>,
}

impl RecoveryCensusRequest {
    /// Decode a structured request and run the same semantic validator used
    /// by Rust callers. Diagnostics never include caller values.
    ///
    /// # Errors
    /// Returns a typed admission failure for malformed or unsupported requests.
    pub fn from_json(bytes: &[u8]) -> Result<Self, RecoveryFailure> {
        let request: Self = serde_json::from_slice(bytes).map_err(|_| {
            RecoveryFailure::new(
                FailureCode::InvalidRequest,
                FailureOperation::Admit,
                "invalid recovery census request",
            )
        })?;
        request.validate()?;
        Ok(request)
    }

    /// Validate a request before accessing any source.
    ///
    /// # Errors
    /// Returns a typed admission failure for an unsupported or inconsistent request.
    pub fn validate(&self) -> Result<AdmittedRecoveryCensus<'_>, RecoveryFailure> {
        let invalid = || {
            RecoveryFailure::new(
                FailureCode::InvalidRequest,
                FailureOperation::Admit,
                "invalid recovery census request",
            )
        };
        if self.contract != REQUEST_CONTRACT {
            return Err(RecoveryFailure::new(
                FailureCode::UnsupportedVersion,
                FailureOperation::Admit,
                "unsupported recovery census contract",
            ));
        }
        let selected = self.harnesses.iter().copied().collect::<BTreeSet<_>>();
        if selected.is_empty()
            || selected.len() != self.harnesses.len()
            || selected.len() > 5
            || selected.len() != self.source_roots.len()
            || !selected.iter().all(|h| self.source_roots.contains_key(h))
        {
            return Err(invalid());
        }
        if self
            .source_roots
            .values()
            .any(|root| !valid_absolute_path(root))
            || self
                .cwd
                .as_ref()
                .is_some_and(|cwd| !valid_absolute_path(&cwd.path))
        {
            return Err(invalid());
        }
        let from = match self.time.from_inclusive.as_deref() {
            Some(value) => Some(parse_timestamp(value).ok_or_else(invalid)?),
            None => None,
        };
        let before = match self.time.before_exclusive.as_deref() {
            Some(value) => Some(parse_timestamp(value).ok_or_else(invalid)?),
            None => None,
        };
        if from
            .zip(before)
            .is_some_and(|(from, before)| from >= before)
        {
            return Err(invalid());
        }
        let l = self.limits;
        if !(1..=1000).contains(&l.max_results)
            || !(1..=1_000_000).contains(&l.max_entries)
            || !(1..=1_000_000).contains(&l.max_metadata_reads)
            || !(1..=1_000_000).contains(&l.max_candidates)
            || !(1..=1_073_741_824).contains(&l.max_metadata_bytes)
            || !(1..=65_536).contains(&l.max_record_bytes)
            || !(1..=67_108_864).contains(&l.max_report_bytes)
            || !(1..=1000).contains(&l.max_warnings)
            || !(1..=600_000).contains(&l.max_elapsed_ms)
        {
            return Err(invalid());
        }
        Ok(AdmittedRecoveryCensus {
            request: self,
            from,
            before,
        })
    }
}

fn valid_absolute_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    if !path.is_absolute() || text.is_empty() || text.chars().count() > 4096 {
        return false;
    }
    !path
        .components()
        .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
        && !text
            .split(std::path::MAIN_SEPARATOR)
            .any(|part| part == "." || part == "..")
}

#[derive(Clone, Copy)]
pub struct ScanBudget {
    pub entries: usize,
    pub metadata_reads: usize,
    pub candidates: usize,
    pub metadata_bytes: usize,
    pub record_bytes: usize,
}

pub struct RecoveryDriverContext<'a> {
    pub root: &'a Path,
    pub budget: ScanBudget,
    pub deadline: Instant,
    pub cancellation: &'a Cancellation,
}

#[derive(Default)]
pub struct RecoveryDriverOutput {
    pub entries_visited: usize,
    pub metadata_reads: usize,
    pub candidates_examined: usize,
    pub metadata_bytes_read: usize,
    pub complete: bool,
    pub reasons: Vec<&'static str>,
    pub failures: Vec<RecoveryFailure>,
    pub failures_truncated: bool,
}

impl RecoveryDriverContext<'_> {
    #[must_use]
    pub fn stop_reason(&self) -> Option<&'static str> {
        if self.cancellation.is_cancelled() {
            Some("cancelled")
        } else if Instant::now() >= self.deadline {
            Some("elapsed_limit")
        } else {
            None
        }
    }
}

struct DriverPlan<'a> {
    driver: Option<&'a dyn crate::SessionDriver>,
    descriptor: Option<DriverDescriptor>,
    harness: Harness,
    allocation: AllocatedBudget,
}

struct RankedSession {
    result: CensusSession,
    instant: Option<OffsetDateTime>,
}

struct OversizedRank {
    instant: Option<OffsetDateTime>,
    harness: Harness,
    session_id: String,
    driver: &'static str,
    locator: PathBuf,
}

impl OversizedRank {
    fn from_ranked(row: &RankedSession) -> Self {
        Self {
            instant: row.instant,
            harness: row.result.record.harness,
            session_id: row.result.record.session_id.clone(),
            driver: row.result.record.driver,
            locator: row.result.record.source.locator.clone(),
        }
    }

    fn order_before(&self, other: &Self) -> std::cmp::Ordering {
        other
            .instant
            .cmp(&self.instant)
            .then_with(|| self.harness.cmp(&other.harness))
            .then_with(|| self.session_id.cmp(&other.session_id))
            .then_with(|| self.driver.cmp(other.driver))
            .then_with(|| self.locator.cmp(&other.locator))
    }

    fn order_row(&self, row: &RankedSession) -> std::cmp::Ordering {
        self.order_before(&Self::from_ranked(row))
    }
}

fn share(total: usize, index: usize, count: usize) -> usize {
    total / count + usize::from(index < total % count)
}

fn rank_order(left: &RankedSession, right: &RankedSession) -> std::cmp::Ordering {
    right
        .instant
        .cmp(&left.instant)
        .then_with(|| left.result.record.harness.cmp(&right.result.record.harness))
        .then_with(|| {
            left.result
                .record
                .session_id
                .cmp(&right.result.record.session_id)
        })
        .then_with(|| left.result.record.driver.cmp(right.result.record.driver))
        .then_with(|| {
            left.result
                .record
                .source
                .locator
                .cmp(&right.result.record.source.locator)
        })
        .then_with(|| {
            serde_json::to_vec(&left.result.record)
                .expect("record serializes")
                .cmp(&serde_json::to_vec(&right.result.record).expect("record serializes"))
        })
}

#[allow(clippy::too_many_lines)]
fn make_plans<'a>(
    registry: &'a DriverRegistry,
    request: &RecoveryCensusRequest,
    declared_coverage: Option<&[DriverCoverage]>,
) -> Result<Vec<DriverPlan<'a>>, RecoveryFailure> {
    let harnesses = request.harnesses.iter().copied().collect::<BTreeSet<_>>();
    let mut plans = Vec::new();
    let mut seen = BTreeSet::new();
    for (harness_index, harness) in harnesses.iter().enumerate() {
        let mut drivers = registry
            .drivers
            .iter()
            .filter(|driver| driver.descriptor().harness == *harness)
            .map(|driver| (driver.as_ref(), driver.descriptor()))
            .collect::<Vec<_>>();
        drivers.sort_by(|left, right| {
            right
                .1
                .priority
                .cmp(&left.1.priority)
                .then_with(|| left.1.id.cmp(right.1.id))
        });
        let harness_share = AllocatedBudget {
            entries: share(request.limits.max_entries, harness_index, harnesses.len()),
            metadata_reads: share(
                request.limits.max_metadata_reads,
                harness_index,
                harnesses.len(),
            ),
            candidates: share(
                request.limits.max_candidates,
                harness_index,
                harnesses.len(),
            ),
            metadata_bytes: share(
                request.limits.max_metadata_bytes,
                harness_index,
                harnesses.len(),
            ),
        };
        if drivers.is_empty() {
            plans.push(DriverPlan {
                driver: None,
                descriptor: None,
                harness: *harness,
                allocation: harness_share,
            });
            continue;
        }
        for (_, descriptor) in &drivers {
            if descriptor.id.is_empty()
                || descriptor.id.len() > 128
                || !descriptor.id.bytes().enumerate().all(|(i, b)| {
                    if i == 0 {
                        b.is_ascii_lowercase()
                    } else {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
                    }
                })
                || !seen.insert((*harness, descriptor.id))
            {
                return Err(RecoveryFailure::new(
                    FailureCode::UnsupportedDriver,
                    FailureOperation::Admit,
                    "driver identity is unsupported for recovery census",
                ));
            }
        }
        let selected_drivers = if let Some(coverage) = declared_coverage {
            let declared_ids: BTreeSet<&str> = coverage
                .iter()
                .filter(|item| item.harness == *harness)
                .filter_map(|item| item.driver.as_deref())
                .collect();
            let subset: Vec<_> = drivers
                .iter()
                .filter(|&(_, desc)| declared_ids.contains(desc.id))
                .cloned()
                .collect();
            if subset.is_empty() || subset.len() != declared_ids.len() {
                return Err(RecoveryFailure::new(
                    FailureCode::Internal,
                    FailureOperation::Render,
                    "recovery census report is inconsistent",
                ));
            }
            subset
        } else {
            let root = request.source_roots.get(harness);
            let applicable: Vec<_> = drivers
                .iter()
                .filter(|&(driver, _)| root.is_none_or(|r| driver.applies_to_recovery_root(r)))
                .cloned()
                .collect();
            if applicable.is_empty() {
                drivers
            } else {
                applicable
            }
        };
        for (driver_index, (driver, descriptor)) in selected_drivers.iter().enumerate() {
            plans.push(DriverPlan {
                driver: Some(*driver),
                descriptor: Some(descriptor.clone()),
                harness: *harness,
                allocation: AllocatedBudget {
                    entries: share(harness_share.entries, driver_index, selected_drivers.len()),
                    metadata_reads: share(
                        harness_share.metadata_reads,
                        driver_index,
                        selected_drivers.len(),
                    ),
                    candidates: share(
                        harness_share.candidates,
                        driver_index,
                        selected_drivers.len(),
                    ),
                    metadata_bytes: share(
                        harness_share.metadata_bytes,
                        driver_index,
                        selected_drivers.len(),
                    ),
                },
            });
        }
    }
    if plans.len() > 64 {
        return Err(RecoveryFailure::new(
            FailureCode::UnsupportedDriver,
            FailureOperation::Admit,
            "too many recovery census drivers",
        ));
    }
    Ok(plans)
}

fn mandatory_envelope_bound(plans: &[DriverPlan<'_>]) -> usize {
    let maximal_reasons = vec![
        "budget_unallocated",
        "entries_limit",
        "metadata_reads_limit",
        "candidates_limit",
        "metadata_bytes_limit",
        "record_bytes_limit",
        "report_bytes_limit",
        "elapsed_limit",
        "cancelled",
        "unsupported_driver",
        "source_missing",
        "source_unreadable",
        "source_changed",
        "source_refused",
        "invalid_timestamp",
    ];
    let mut coverage = plans
        .iter()
        .map(|plan| {
            let mut value = DriverCoverage::new(
                plan.harness,
                plan.descriptor
                    .as_ref()
                    .map(|descriptor| descriptor.id.to_owned()),
                plan.allocation.clone(),
            );
            value.entries_visited = usize::MAX;
            value.metadata_reads = usize::MAX;
            value.candidates_examined = usize::MAX;
            value.accepted_candidates = usize::MAX;
            value.returned_count = usize::MAX;
            value.metadata_bytes_read = usize::MAX;
            value.invalid_timestamps = usize::MAX;
            value.unknown_time_excluded = usize::MAX;
            value.unknown_time_included = usize::MAX;
            value.reasons.clone_from(&maximal_reasons);
            value
        })
        .collect::<Vec<_>>();
    // The actual report has fewer digits/reasons than this deliberately
    // over-sized skeleton. Keep every driver entry so admission is registry-aware.
    coverage.shrink_to_fit();
    let skeleton = RecoveryCensusReport {
        contract: REPORT_CONTRACT,
        observed_from: "9999-12-31T23:59:59.999999999Z".to_owned(),
        observed_through: "9999-12-31T23:59:59.999999999Z".to_owned(),
        sessions: Vec::new(),
        coverage,
        failures: Vec::new(),
        matched_total: Some(usize::MAX),
        results_truncated: true,
        output_limits: vec!["results_limit", "report_bytes_limit"],
        examination_complete: true,
        warnings_truncated: true,
    };
    serde_json::to_vec(&skeleton)
        .expect("typed envelope serializes")
        .len()
}

fn candidate_matches_cwd(record: &SessionRecord, cwd: Option<&CensusCwd>) -> bool {
    let Some(cwd) = cwd else {
        return true;
    };
    let Some(actual) = record.working_directory.as_deref() else {
        return false;
    };
    if !valid_absolute_path(actual) {
        return false;
    }
    match cwd.mode {
        CensusCwdMode::Exact => actual == cwd.path,
        CensusCwdMode::Subtree => actual == cwd.path || actual.starts_with(&cwd.path),
    }
}

fn observe_record(
    mut record: SessionRecord,
    admitted: &AdmittedRecoveryCensus<'_>,
    coverage: &mut DriverCoverage,
    failures: &mut Vec<RecoveryFailure>,
    warning_cap: usize,
) -> Option<RankedSession> {
    let mut invalid = 0;
    let created = record.created_at.as_deref().and_then(parse_timestamp);
    if record.created_at.is_some() && created.is_none() {
        record.created_at = None;
        record.provenance.created_at = None;
        invalid += 1;
    }
    let updated = record.updated_at.as_deref().and_then(parse_timestamp);
    if record.updated_at.is_some() && updated.is_none() {
        record.updated_at = None;
        record.provenance.updated_at = None;
        invalid += 1;
    }
    if invalid > 0 {
        coverage.invalid_timestamps += invalid;
        if failures.len() < warning_cap.saturating_add(1) {
            failures.push(RecoveryFailure::driver(
                FailureCode::InvalidTimestamp,
                FailureOperation::ReadMetadata,
                record.harness,
                Some(record.driver),
                "source time was malformed and normalized to null",
            ));
        }
    }
    if !candidate_matches_cwd(&record, admitted.request.cwd.as_ref()) {
        return None;
    }
    let (instant, source) = if let Some(value) = updated {
        (Some(value), SelectedTimeSource::UpdatedAt)
    } else if let Some(value) = created {
        (Some(value), SelectedTimeSource::CreatedAt)
    } else {
        (None, SelectedTimeSource::Unknown)
    };
    match instant {
        Some(value) => {
            if admitted.from.is_some_and(|from| value < from)
                || admitted.before.is_some_and(|before| value >= before)
            {
                return None;
            }
        }
        None => match admitted.request.time.unknown {
            UnknownTimePolicy::Exclude => {
                coverage.unknown_time_excluded += 1;
                return None;
            }
            UnknownTimePolicy::Include => coverage.unknown_time_included += 1,
        },
    }
    coverage.accepted_candidates += 1;
    let selection_time = match source {
        SelectedTimeSource::UpdatedAt => record.updated_at.clone(),
        SelectedTimeSource::CreatedAt => record.created_at.clone(),
        SelectedTimeSource::Unknown => None,
    };
    Some(RankedSession {
        result: CensusSession {
            record,
            selection_time,
            selection_time_source: source,
        },
        instant,
    })
}

impl DriverRegistry {
    /// Run a separately bounded metadata census. Source roots and all limits
    /// are explicit; this does not alter list/get/search.
    ///
    /// # Errors
    /// Returns a typed failure on admission, source, or report-construction errors.
    ///
    /// # Panics
    /// Panics only if an admitted root disappears from the immutable request or
    /// a typed report value unexpectedly fails JSON serialization.
    #[allow(clippy::too_many_lines)] // Allocation, scanning, and final byte accounting share one report.
    pub fn recovery_census(
        &self,
        request: &RecoveryCensusRequest,
        cancellation: &Cancellation,
    ) -> Result<RecoveryCensusReport, RecoveryFailure> {
        let admitted = request.validate()?;
        let plans = make_plans(self, request, None)?;
        if mandatory_envelope_bound(&plans) > request.limits.max_report_bytes {
            return Err(RecoveryFailure::new(
                FailureCode::InvalidRequest,
                FailureOperation::Admit,
                "max_report_bytes cannot hold the mandatory report envelope",
            ));
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(request.limits.max_elapsed_ms))
            .ok_or_else(|| {
                RecoveryFailure::new(
                    FailureCode::InvalidRequest,
                    FailureOperation::Admit,
                    "invalid elapsed limit",
                )
            })?;
        let mut report = RecoveryCensusReport {
            contract: REPORT_CONTRACT,
            observed_from: now_rfc3339(),
            observed_through: String::new(),
            sessions: Vec::new(),
            coverage: plans
                .iter()
                .map(|plan| {
                    DriverCoverage::new(
                        plan.harness,
                        plan.descriptor
                            .as_ref()
                            .map(|descriptor| descriptor.id.to_owned()),
                        plan.allocation.clone(),
                    )
                })
                .collect(),
            failures: Vec::new(),
            matched_total: None,
            results_truncated: false,
            output_limits: Vec::new(),
            examination_complete: false,
            warnings_truncated: false,
        };
        let mut ranked = Vec::<RankedSession>::new();
        let mut retained_row_bytes = 0usize;
        let mut retention_trimmed = false;
        let mut oversized_best: Option<OversizedRank> = None;
        let mut pending_failures = Vec::new();
        for (index, plan) in plans.iter().enumerate() {
            let coverage = &mut report.coverage[index];
            let Some(driver) = plan.driver else {
                coverage.reasons = vec!["unsupported_driver"];
                pending_failures.push(RecoveryFailure::driver(
                    FailureCode::UnsupportedDriver,
                    FailureOperation::Enumerate,
                    plan.harness,
                    None,
                    "no compatible recovery census driver",
                ));
                continue;
            };
            if plan.allocation.entries == 0
                || plan.allocation.metadata_reads == 0
                || plan.allocation.candidates == 0
                || plan.allocation.metadata_bytes == 0
            {
                continue;
            }
            let context = RecoveryDriverContext {
                root: request
                    .source_roots
                    .get(&plan.harness)
                    .expect("admitted root"),
                budget: ScanBudget {
                    entries: plan.allocation.entries,
                    metadata_reads: plan.allocation.metadata_reads,
                    candidates: plan.allocation.candidates,
                    metadata_bytes: plan.allocation.metadata_bytes,
                    record_bytes: request.limits.max_record_bytes,
                },
                deadline,
                cancellation,
            };
            coverage.executed = true;
            let scanned = driver.recovery_scan(&context, &mut |record| {
                if let Some(found) = observe_record(
                    record,
                    &admitted,
                    coverage,
                    &mut pending_failures,
                    request.limits.max_warnings,
                ) {
                    let row_bytes = serde_json::to_vec(&found.result)
                        .expect("row serializes")
                        .len();
                    if row_bytes > request.limits.max_report_bytes {
                        let key = OversizedRank::from_ranked(&found);
                        if oversized_best
                            .as_ref()
                            .is_none_or(|best| key.order_before(best).is_lt())
                        {
                            oversized_best = Some(key);
                        }
                        retention_trimmed = true;
                        return;
                    }
                    retained_row_bytes += row_bytes;
                    ranked.push(found);
                    ranked.sort_by(rank_order);
                    if ranked.len() > request.limits.max_results {
                        let dropped = ranked.pop().expect("over result cap");
                        retained_row_bytes -= serde_json::to_vec(&dropped.result)
                            .expect("row serializes")
                            .len();
                    }
                    while retained_row_bytes > request.limits.max_report_bytes {
                        let dropped = ranked.pop().expect("nonempty retained shortlist");
                        retained_row_bytes -= serde_json::to_vec(&dropped.result)
                            .expect("row serializes")
                            .len();
                        retention_trimmed = true;
                    }
                    debug_assert!(retained_row_bytes <= request.limits.max_report_bytes);
                }
            });
            coverage.entries_visited = scanned.entries_visited;
            coverage.metadata_reads = scanned.metadata_reads;
            coverage.candidates_examined = scanned.candidates_examined;
            coverage.metadata_bytes_read = scanned.metadata_bytes_read;
            coverage.complete = scanned.complete;
            coverage.reasons = if scanned.complete {
                vec!["complete"]
            } else {
                scanned.reasons
            };
            report.warnings_truncated |= scanned.failures_truncated;
            for failure in scanned.failures {
                if pending_failures.len() < request.limits.max_warnings.saturating_add(1) {
                    pending_failures.push(failure);
                }
            }
        }
        report.observed_through = now_rfc3339();
        report.examination_complete = report.coverage.iter().all(|item| item.complete);
        let matched = report
            .coverage
            .iter()
            .map(|item| item.accepted_candidates)
            .sum::<usize>();
        if report.examination_complete {
            report.matched_total = Some(matched);
        }
        if matched > request.limits.max_results {
            report.results_truncated = true;
            report.output_limits.push("results_limit");
        }
        if retention_trimmed {
            report.results_truncated = true;
            report.output_limits.push("report_bytes_limit");
        }
        for entry in ranked {
            if oversized_best
                .as_ref()
                .is_some_and(|key| !key.order_row(&entry).is_gt())
            {
                break;
            }
            let driver = entry.result.record.driver;
            let harness = entry.result.record.harness;
            report.sessions.push(entry.result);
            if let Some(item) = report
                .coverage
                .iter_mut()
                .find(|item| item.harness == harness && item.driver.as_deref() == Some(driver))
            {
                item.returned_count += 1;
            }
            if serialized_len(&report) > request.limits.max_report_bytes {
                report.results_truncated = true;
                if !report.output_limits.contains(&"report_bytes_limit") {
                    report.output_limits.push("report_bytes_limit");
                }
                while serialized_len(&report) > request.limits.max_report_bytes {
                    let Some(removed) = report.sessions.pop() else {
                        return Err(RecoveryFailure::new(
                            FailureCode::ReportLimit,
                            FailureOperation::Render,
                            "first ranked row cannot fit within max_report_bytes",
                        ));
                    };
                    if let Some(item) = report.coverage.iter_mut().find(|item| {
                        item.harness == removed.record.harness
                            && item.driver.as_deref() == Some(removed.record.driver)
                    }) {
                        item.returned_count -= 1;
                    }
                }
                if report.sessions.is_empty() {
                    return Err(RecoveryFailure::new(
                        FailureCode::ReportLimit,
                        FailureOperation::Render,
                        "first ranked row cannot fit within max_report_bytes",
                    ));
                }
                break;
            }
        }
        if report.sessions.is_empty() && matched > 0 {
            return Err(RecoveryFailure::new(
                FailureCode::ReportLimit,
                FailureOperation::Render,
                "first ranked row cannot fit within max_report_bytes",
            ));
        }
        for failure in pending_failures {
            if report.failures.len() == request.limits.max_warnings {
                report.warnings_truncated = true;
                break;
            }
            report.failures.push(failure);
            if serialized_len(&report) > request.limits.max_report_bytes {
                report.failures.pop();
                report.warnings_truncated = true;
                break;
            }
        }
        validate_report(&report, request, &plans)?;
        Ok(report)
    }
}

fn serialized_len(report: &RecoveryCensusReport) -> usize {
    serde_json::to_vec(report)
        .expect("typed report serializes")
        .len()
}

#[allow(clippy::too_many_lines)] // Keep the cross-field invariants together for review.
fn validate_report(
    report: &RecoveryCensusReport,
    request: &RecoveryCensusRequest,
    plans: &[DriverPlan<'_>],
) -> Result<(), RecoveryFailure> {
    let invalid = || {
        RecoveryFailure::new(
            FailureCode::Internal,
            FailureOperation::Render,
            "recovery census report is inconsistent",
        )
    };
    if parse_timestamp(&report.observed_from)
        .zip(parse_timestamp(&report.observed_through))
        .is_none_or(|(from, through)| from > through)
        || report.sessions.len() > request.limits.max_results
        || serialized_len(report) > request.limits.max_report_bytes
        || report.results_truncated == report.output_limits.is_empty()
        || report.examination_complete != report.coverage.iter().all(|item| item.complete)
        || report.examination_complete != report.matched_total.is_some()
        || report
            .coverage
            .iter()
            .map(|item| item.returned_count)
            .sum::<usize>()
            != report.sessions.len()
        || report.coverage.len() != plans.len()
        || report.results_truncated
            != (report
                .coverage
                .iter()
                .map(|item| item.accepted_candidates)
                .sum::<usize>()
                > report.sessions.len())
        || report.failures.len() > request.limits.max_warnings
        || report.failures.iter().any(|failure| {
            failure.contract != FAILURE_CONTRACT
                || failure.detail.is_empty()
                || failure.detail.chars().count() > 512
        })
        || report.output_limits.len() > 2
        || report.output_limits.iter().collect::<BTreeSet<_>>().len() != report.output_limits.len()
        || report
            .output_limits
            .iter()
            .any(|limit| !["results_limit", "report_bytes_limit"].contains(limit))
        || report.examination_complete
            && report.matched_total
                != Some(
                    report
                        .coverage
                        .iter()
                        .map(|item| item.accepted_candidates)
                        .sum(),
                )
    {
        return Err(invalid());
    }
    let mut pairs = BTreeSet::new();
    for (item, plan) in report.coverage.iter().zip(plans) {
        if !pairs.insert((item.harness, item.driver.as_deref()))
            || item.harness != plan.harness
            || !item.requested
            || item.driver.as_deref() != plan.descriptor.as_ref().map(|value| value.id)
            || item.allocated.entries != plan.allocation.entries
            || item.allocated.metadata_reads != plan.allocation.metadata_reads
            || item.allocated.candidates != plan.allocation.candidates
            || item.allocated.metadata_bytes != plan.allocation.metadata_bytes
            || (!item.executed
                && (item.reasons != ["budget_unallocated"]
                    && item.reasons != ["unsupported_driver"]))
            || (item.executed
                && (item.allocated.entries == 0
                    || item.allocated.metadata_reads == 0
                    || item.allocated.candidates == 0
                    || item.allocated.metadata_bytes == 0))
            || (item.complete != (item.reasons == ["complete"]))
            || (item.driver.is_none() && item.executed)
            || item.complete && !item.executed
            || item.reasons.is_empty()
            || item.reasons.iter().collect::<BTreeSet<_>>().len() != item.reasons.len()
            || item.reasons.iter().any(|reason| {
                ![
                    "complete",
                    "budget_unallocated",
                    "entries_limit",
                    "metadata_reads_limit",
                    "candidates_limit",
                    "metadata_bytes_limit",
                    "record_bytes_limit",
                    "report_bytes_limit",
                    "elapsed_limit",
                    "cancelled",
                    "unsupported_driver",
                    "source_missing",
                    "source_unreadable",
                    "source_changed",
                    "source_refused",
                    "invalid_timestamp",
                ]
                .contains(reason)
            })
            || item.entries_visited > item.allocated.entries
            || item.metadata_reads > item.allocated.metadata_reads
            || item.candidates_examined > item.allocated.candidates
            || item.metadata_bytes_read > item.allocated.metadata_bytes
            || item.accepted_candidates > item.candidates_examined
            || item.returned_count > item.accepted_candidates
            || item.returned_count
                != report
                    .sessions
                    .iter()
                    .filter(|session| {
                        session.record.harness == item.harness
                            && Some(session.record.driver) == item.driver.as_deref()
                    })
                    .count()
            || item.invalid_timestamps > item.candidates_examined.saturating_mul(2)
            || item
                .unknown_time_excluded
                .saturating_add(item.unknown_time_included)
                > item.candidates_examined
        {
            return Err(invalid());
        }
    }
    for session in &report.sessions {
        let selected = match session.selection_time_source {
            SelectedTimeSource::UpdatedAt => session.record.updated_at.as_deref(),
            SelectedTimeSource::CreatedAt => session.record.created_at.as_deref(),
            SelectedTimeSource::Unknown => None,
        };
        if session.selection_time.as_deref() != selected
            || session.record.contract != crate::SESSION_RECORD_CONTRACT
            || session.record.working_directory.is_some()
                != session.record.provenance.working_directory.is_some()
            || session.record.created_at.is_some() != session.record.provenance.created_at.is_some()
            || session.record.updated_at.is_some() != session.record.provenance.updated_at.is_some()
            || session
                .selection_time
                .as_deref()
                .is_some_and(|value| parse_timestamp(value).is_none())
            || (session.selection_time_source == SelectedTimeSource::Unknown
                && session.selection_time.is_some())
            || (session.selection_time_source == SelectedTimeSource::Unknown
                && session.record.created_at.is_some())
            || session.record.updated_at.is_some()
                && session.selection_time_source != SelectedTimeSource::UpdatedAt
            || !pairs.contains(&(session.record.harness, Some(session.record.driver)))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
