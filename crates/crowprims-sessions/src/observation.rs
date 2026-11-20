//! Content-free observation of one previously selected recovery identity.

use crate::{Cancellation, DriverRegistry, Harness, SessionRecord, SessionSource, SourceKind};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const REQUEST_CONTRACT: &str = "crowprims/recovery-observation-request/v0";
pub const REPORT_CONTRACT: &str = "crowprims/recovery-observation-report/v0";
pub const FAILURE_CONTRACT: &str = "crowprims/recovery-observation-failure/v0";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryObservationRequest {
    pub contract: String,
    pub source_root: PathBuf,
    pub identity: ObservationIdentity,
    pub limits: ObservationLimits,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationIdentity {
    pub harness: Harness,
    pub driver: String,
    pub session_id: String,
    pub source: SessionSource,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationLimits {
    pub max_metadata_reads: usize,
    pub max_metadata_bytes: usize,
    pub max_record_bytes: usize,
    pub max_report_bytes: usize,
    pub max_elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ObservationWork {
    pub entries_visited: usize,
    pub metadata_reads: usize,
    pub metadata_bytes_read: usize,
}

#[derive(Debug, Serialize)]
pub struct RecoveryObservationReport {
    pub contract: &'static str,
    pub observed_from: String,
    pub observed_through: String,
    pub record: SessionRecord,
    pub work: ObservationReportWork,
}

#[derive(Debug, Serialize)]
pub struct ObservationReportWork {
    pub entries_visited: usize,
    pub metadata_reads: usize,
    pub metadata_bytes_read: usize,
    pub report_bytes: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationFailureCode {
    InvalidRequest,
    UnsupportedVersion,
    UnsupportedDriver,
    SourceMissing,
    SourceUnreadable,
    SourceChanged,
    SourceRefused,
    BudgetExhausted,
    ReportLimit,
    Cancelled,
    Internal,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationOperation {
    Admit,
    Resolve,
    ReadMetadata,
    Render,
}

#[derive(Debug, Serialize)]
pub struct RecoveryObservationFailure {
    pub contract: &'static str,
    pub code: ObservationFailureCode,
    pub operation: ObservationOperation,
    pub retryable: bool,
    pub detail: &'static str,
    pub work: ObservationWork,
}

impl std::fmt::Display for RecoveryObservationFailure {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(fmt, "{}", self.detail)
    }
}
impl std::error::Error for RecoveryObservationFailure {}

impl RecoveryObservationFailure {
    pub(crate) fn new(
        code: ObservationFailureCode,
        operation: ObservationOperation,
        work: &ObservationWork,
    ) -> Self {
        let (detail, retryable) = match code {
            ObservationFailureCode::InvalidRequest => ("observation request rejected", false),
            ObservationFailureCode::UnsupportedVersion => {
                ("unsupported observation contract", false)
            }
            ObservationFailureCode::UnsupportedDriver => ("unsupported observation driver", false),
            ObservationFailureCode::SourceMissing => ("selected source missing", true),
            ObservationFailureCode::SourceUnreadable => ("selected source unreadable", true),
            ObservationFailureCode::SourceChanged => {
                ("selected metadata leaf changed during observation", true)
            }
            ObservationFailureCode::SourceRefused => ("selected source refused", false),
            ObservationFailureCode::BudgetExhausted => ("observation budget exhausted", false),
            ObservationFailureCode::ReportLimit => ("observation report limit reached", false),
            ObservationFailureCode::Cancelled => ("observation cancelled", true),
            ObservationFailureCode::Internal => ("internal observation failure", false),
        };
        Self {
            contract: FAILURE_CONTRACT,
            code,
            operation,
            retryable,
            detail,
            work: work.clone(),
        }
    }
}

impl RecoveryObservationRequest {
    /// Decode and semantically validate a targeted observation request.
    ///
    /// # Errors
    /// Returns a fixed, content-free admission failure.
    pub fn from_json(bytes: &[u8]) -> Result<Self, RecoveryObservationFailure> {
        if bytes.len() > 32_768 {
            return Err(Self::invalid());
        }
        let request: Self = serde_json::from_slice(bytes).map_err(|_| Self::invalid())?;
        request.validate()?;
        Ok(request)
    }

    /// Apply the same semantic admission to Rust-constructed requests.
    ///
    /// # Errors
    /// Returns a fixed, content-free admission failure.
    pub fn validate(&self) -> Result<(), RecoveryObservationFailure> {
        if self.contract != REQUEST_CONTRACT {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::UnsupportedVersion,
                ObservationOperation::Admit,
                &ObservationWork::default(),
            ));
        }
        let locator = &self.identity.source.locator;
        if !valid_native_absolute(&self.source_root)
            || !valid_native_absolute(locator)
            || locator == &self.source_root
            || !locator.starts_with(&self.source_root)
            || self.identity.session_id.is_empty()
            || self.identity.session_id.chars().count() > 256
            || self.identity.session_id.chars().any(char::is_control)
        {
            return Err(Self::invalid());
        }
        let compatible = match self.identity.harness {
            Harness::Codex => {
                self.identity.driver == "codex-session-meta-v1"
                    && self.identity.source.kind == SourceKind::Jsonl
                    && locator
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("rollout-"))
                    && locator
                        .extension()
                        .is_some_and(|extension| extension == "jsonl")
            }
            Harness::Grok => {
                self.identity.driver == "grok-session-directory-v1"
                    && self.identity.source.kind == SourceKind::Json
                    && locator
                        .file_name()
                        .is_some_and(|name| name == "summary.json")
                    && locator
                        .strip_prefix(&self.source_root)
                        .is_ok_and(|relative| relative.components().count() == 3)
                    && locator
                        .parent()
                        .and_then(Path::file_name)
                        .and_then(|name| name.to_str())
                        == Some(&self.identity.session_id)
            }
            _ => false,
        };
        if !compatible {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::UnsupportedDriver,
                ObservationOperation::Admit,
                &ObservationWork::default(),
            ));
        }
        let l = self.limits;
        if !(1..=256).contains(&l.max_metadata_reads)
            || !(1..=1_048_576).contains(&l.max_metadata_bytes)
            || !(1..=65_536).contains(&l.max_record_bytes)
            || !(1_024..=1_048_576).contains(&l.max_report_bytes)
            || !(1..=600_000).contains(&l.max_elapsed_ms)
        {
            return Err(Self::invalid());
        }
        Ok(())
    }

    fn invalid() -> RecoveryObservationFailure {
        RecoveryObservationFailure::new(
            ObservationFailureCode::InvalidRequest,
            ObservationOperation::Admit,
            &ObservationWork::default(),
        )
    }
}

fn valid_native_absolute(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    path.is_absolute()
        && !text.is_empty()
        && text.chars().count() <= 4096
        && !path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
        && !has_raw_dot_segment(text)
}

#[cfg(windows)]
fn has_raw_dot_segment(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|part| part == "." || part == "..")
}

#[cfg(not(windows))]
fn has_raw_dot_segment(path: &str) -> bool {
    path.split(std::path::MAIN_SEPARATOR)
        .any(|part| part == "." || part == "..")
}

fn resolve_selected(
    root: &Path,
    path: &Path,
    cancellation: &Cancellation,
    started: Instant,
    limits: ObservationLimits,
    work: &mut ObservationWork,
    after_read: bool,
) -> Result<fs::Metadata, RecoveryObservationFailure> {
    let fail = |code, charged: &ObservationWork| {
        RecoveryObservationFailure::new(code, ObservationOperation::Resolve, charged)
    };
    path.strip_prefix(root)
        .map_err(|_| fail(ObservationFailureCode::Internal, work))?;
    let mut prefix = PathBuf::new();
    let mut final_metadata = None;
    for component in path.components() {
        prefix.push(component.as_os_str());
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        if cancellation.is_cancelled() {
            return Err(fail(ObservationFailureCode::Cancelled, work));
        }
        if started.elapsed() >= Duration::from_millis(limits.max_elapsed_ms)
            || work.metadata_reads >= limits.max_metadata_reads
        {
            return Err(fail(ObservationFailureCode::BudgetExhausted, work));
        }
        work.metadata_reads += 1;
        let metadata = fs::symlink_metadata(&prefix).map_err(|error| {
            let code = if after_read {
                ObservationFailureCode::SourceChanged
            } else if error.kind() == std::io::ErrorKind::NotFound {
                ObservationFailureCode::SourceMissing
            } else {
                ObservationFailureCode::SourceUnreadable
            };
            fail(code, work)
        })?;
        let final_component = prefix == path;
        if metadata.file_type().is_symlink()
            || reparse_point(&metadata)
            || (final_component && !metadata.is_file())
            || (!final_component && !metadata.is_dir())
        {
            let code = if after_read {
                ObservationFailureCode::SourceChanged
            } else {
                ObservationFailureCode::SourceRefused
            };
            return Err(fail(code, work));
        }
        if final_component {
            final_metadata = Some(metadata);
        }
    }
    final_metadata.ok_or_else(|| fail(ObservationFailureCode::Internal, work))
}

impl DriverRegistry {
    /// Observe one selected identity without walking sibling directories or reading a transcript.
    ///
    /// # Errors
    /// Returns a typed, content-free failure with charged metadata work.
    #[allow(clippy::too_many_lines)] // Admission, component debits, and report share one observation.
    pub fn recovery_observe_identity(
        &self,
        request: &RecoveryObservationRequest,
        cancellation: &Cancellation,
    ) -> Result<RecoveryObservationReport, RecoveryObservationFailure> {
        request.validate()?;
        if !self.drivers.iter().any(|driver| {
            let descriptor = driver.descriptor();
            descriptor.harness == request.identity.harness
                && descriptor.id == request.identity.driver
        }) {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::UnsupportedDriver,
                ObservationOperation::Admit,
                &ObservationWork::default(),
            ));
        }
        let started = Instant::now();
        let observed_from = crate::now_rfc3339();
        let mut work = ObservationWork::default();
        let path = &request.identity.source.locator;
        let before = resolve_selected(
            &request.source_root,
            path,
            cancellation,
            started,
            request.limits,
            &mut work,
            false,
        )?;
        if cancellation.is_cancelled() {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::Cancelled,
                ObservationOperation::ReadMetadata,
                &work,
            ));
        }
        if started.elapsed() >= Duration::from_millis(request.limits.max_elapsed_ms) {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::BudgetExhausted,
                ObservationOperation::ReadMetadata,
                &work,
            ));
        }
        let mut record = crate::drivers::recovery_observe_record(
            request.identity.harness,
            path,
            &before,
            request.limits,
            &mut work,
            cancellation,
            started,
        )?;
        if cancellation.is_cancelled() {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::Cancelled,
                ObservationOperation::ReadMetadata,
                &work,
            ));
        }
        if started.elapsed() >= Duration::from_millis(request.limits.max_elapsed_ms) {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::BudgetExhausted,
                ObservationOperation::ReadMetadata,
                &work,
            ));
        }
        let after = resolve_selected(
            &request.source_root,
            path,
            cancellation,
            started,
            request.limits,
            &mut work,
            true,
        )?;
        if !same_file_state(&before, &after) {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::SourceChanged,
                ObservationOperation::ReadMetadata,
                &work,
            ));
        }
        if record.driver != request.identity.driver
            || record.session_id != request.identity.session_id
            || record.harness != request.identity.harness
            || record.source.kind != request.identity.source.kind
            || record.source.locator != request.identity.source.locator
        {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::SourceChanged,
                ObservationOperation::ReadMetadata,
                &work,
            ));
        }
        if record
            .created_at
            .as_deref()
            .is_some_and(|time| crate::parse_timestamp(time).is_none())
        {
            record.created_at = None;
            record.provenance.created_at = None;
        }
        if record
            .updated_at
            .as_deref()
            .is_some_and(|time| crate::parse_timestamp(time).is_none())
        {
            record.updated_at = None;
            record.provenance.updated_at = None;
        }
        if serde_json::to_vec(&record)
            .map_err(|_| {
                RecoveryObservationFailure::new(
                    ObservationFailureCode::Internal,
                    ObservationOperation::Render,
                    &work,
                )
            })?
            .len()
            > request.limits.max_record_bytes
        {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::BudgetExhausted,
                ObservationOperation::Render,
                &work,
            ));
        }
        let mut report = RecoveryObservationReport {
            contract: REPORT_CONTRACT,
            observed_from,
            observed_through: crate::now_rfc3339(),
            record,
            work: ObservationReportWork {
                entries_visited: 0,
                metadata_reads: work.metadata_reads,
                metadata_bytes_read: work.metadata_bytes_read,
                report_bytes: 0,
            },
        };
        for _ in 0..4 {
            let length = serde_json::to_vec(&report)
                .map_err(|_| {
                    RecoveryObservationFailure::new(
                        ObservationFailureCode::Internal,
                        ObservationOperation::Render,
                        &work,
                    )
                })?
                .len();
            if report.work.report_bytes == length {
                break;
            }
            report.work.report_bytes = length;
        }
        if report.work.report_bytes > request.limits.max_report_bytes {
            return Err(RecoveryObservationFailure::new(
                ObservationFailureCode::ReportLimit,
                ObservationOperation::Render,
                &work,
            ));
        }
        Ok(report)
    }
}

pub(crate) fn same_file_state(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    before.len() == after.len()
        && before.modified().ok() == after.modified().ok()
        && same_file_id(before, after)
}

#[cfg(unix)]
fn same_file_id(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev() && before.ino() == after.ino()
}

#[cfg(not(unix))]
fn same_file_id(_before: &fs::Metadata, _after: &fs::Metadata) -> bool {
    true
}

#[cfg(windows)]
pub(crate) fn reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
pub(crate) fn reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::valid_native_absolute;
    use std::path::Path;

    #[test]
    fn native_absolute_rejects_raw_dot_segments_with_either_separator() {
        assert!(!valid_native_absolute(Path::new("C:/root/./leaf")));
        assert!(!valid_native_absolute(Path::new("C:\\root\\..\\leaf")));
        assert!(!valid_native_absolute(Path::new("C:\\root/./leaf")));
        assert!(!valid_native_absolute(Path::new("C:/root\\..\\leaf")));
        assert!(valid_native_absolute(Path::new("C:/root/leaf")));
        assert!(valid_native_absolute(Path::new("C:\\root\\leaf")));
    }
}
