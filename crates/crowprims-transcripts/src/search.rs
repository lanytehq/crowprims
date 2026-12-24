//! Fair-budget, stateless human keyword/phrase search and empty-query browse
//! (`crowprims/session-text-search-report/v0`).
//!
//! Candidate selection delegates 100% to `crowprims-sessions` without divergent
//! filesystem traversal. Text matching normalizes both query terms (`1..=8`
//! terms, `1..=256` UTF-8 bytes each) and searchable session fields with
//! Unicode `18.0.0` Normalization Form C (`icu_normalizer`) followed by
//! locale-independent 1:1 Unicode `18.0.0` Simple Case Folding (`C` + `S`).

use crate::unicode_match::{
    extract_centered_snippet, normalize_for_match, normalize_with_nfc_pair, CASE_FOLD_MODE,
    UNICODE_VERSION,
};
use crate::{
    now_rfc3339, push_warning, PageMode, PageReadStats, PageStop, TranscriptError, TranscriptItem,
    TranscriptLimits, TranscriptPageRequest, TranscriptRoot, TranscriptStatus, TranscriptWarning,
    TranscriptWarningCode, HARD_MAX_ITEMS, HARD_MAX_ITEM_TEXT_BYTES, HARD_MAX_PAGE_BYTES,
    HARD_MAX_SOURCE_SCAN_BYTES,
};
use crowprims_sessions::{
    Cancellation, CensusCwd, CensusCwdMode, CensusLimits, CensusTime, DiscoveryRequest,
    DiscoveryWarning, DriverRegistry, Harness, ObservedProcess, RecoveryCensusRequest,
    RecoveryFailure, SessionRecord, UnknownTimePolicy, WarningCode,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// JSON Schema contract identifier for session text-search and browse reports.
pub const SESSION_TEXT_SEARCH_REPORT_CONTRACT: &str = "crowprims/session-text-search-report/v0";

/// Maximum number of query terms in [`MatchMode::AllTerms`].
pub const MAX_QUERY_TERMS: usize = 8;
/// Maximum UTF-8 byte length of a single query term or phrase.
pub const MAX_QUERY_TERM_BYTES: usize = 256;

/// Default maximum candidate sessions enumerated across requested harnesses.
pub const DEFAULT_SEARCH_MAX_CANDIDATES: usize = 1_000;
/// Hard ceiling on candidate sessions enumerated across requested harnesses.
pub const HARD_SEARCH_MAX_CANDIDATES: usize = 10_000;
/// Default maximum matching (or browse) hits returned.
pub const DEFAULT_SEARCH_MAX_RESULTS: usize = 100;
/// Hard ceiling on hits returned.
pub const HARD_SEARCH_MAX_RESULTS: usize = 1_000;
/// Default maximum candidate sessions whose transcripts are opened and inspected.
pub const DEFAULT_SEARCH_MAX_SESSIONS_INSPECTED: usize = 250;
/// Hard ceiling on candidate sessions inspected.
pub const HARD_SEARCH_MAX_SESSIONS_INSPECTED: usize = 10_000;
/// Default maximum source bytes scanned per inspected session (`4 MiB`).
pub const DEFAULT_SEARCH_MAX_BYTES_PER_SESSION: usize = 4_194_304;
/// Default maximum cumulative source bytes scanned across all sessions (`64 MiB`).
pub const DEFAULT_SEARCH_MAX_TOTAL_SCAN_BYTES: usize = 67_108_864;
/// Hard ceiling on cumulative source bytes scanned across all sessions (`1 GiB`).
pub const HARD_SEARCH_MAX_TOTAL_SCAN_BYTES: usize = 1_073_741_824;
/// Default wall-clock budget for a single [`search_text`] call (`30 s`).
pub const DEFAULT_SEARCH_MAX_ELAPSED_MS: u64 = 30_000;
/// Hard ceiling on wall-clock budget for a single [`search_text`] call (`600 s`).
pub const HARD_SEARCH_MAX_ELAPSED_MS: u64 = 600_000;

/// Admitted root scope for [`TextSearchRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextSearchRoot {
    /// User home directory containing standard harness subdirectories.
    Home(PathBuf),
    /// Explicit per-harness store roots (`DDR-0002` `source_roots` semantics;
    /// keys must match the effective requested harnesses 1:1 and use clean
    /// absolute paths without `.` or `..` segments).
    SourceRoots(BTreeMap<Harness, PathBuf>),
}

/// Working-directory matching mode for [`CwdFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CwdFilterMode {
    /// Match only sessions whose normalized `working_directory` equals `path`.
    Exact,
    /// Match sessions whose normalized `working_directory` equals or descends from `path`.
    Subtree,
}

/// Component-aware working-directory filter for [`TextSearchRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CwdFilter {
    /// Target directory path.
    pub path: PathBuf,
    /// Exact or subtree matching mode.
    pub mode: CwdFilterMode,
}

/// Process-liveness filter applied to candidate sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLivenessFilter {
    /// Include both live and inactive sessions.
    #[default]
    All,
    /// Include only sessions with `observed_live == true`.
    ObservedLiveOnly,
    /// Include only sessions with `observed_live == false`.
    InactiveOnly,
}

impl SessionLivenessFilter {
    const fn matches(self, observed_live: bool) -> bool {
        match self {
            Self::All => true,
            Self::ObservedLiveOnly => observed_live,
            Self::InactiveOnly => !observed_live,
        }
    }
}

/// Query matching strategy when [`TextSearchRequest::query`] is non-empty after trimming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Split query on Unicode whitespace into `1..=8` terms (`1..=256` UTF-8 bytes
    /// each); every normalized term must occur in at least one allowed searchable
    /// field of the session.
    #[default]
    AllTerms,
    /// Treat the trimmed query (`1..=256` UTF-8 bytes) as a single contiguous
    /// normalized substring needle.
    Phrase,
}

/// Executed report mode emitted on [`TextSearchReport::mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextSearchMode {
    /// Query was `None` or empty after trimming.
    Browse,
    /// All query terms were matched across searchable session fields.
    AllTerms,
    /// Contiguous phrase was matched within a searchable session field.
    Phrase,
}

/// Resource bounds for a single [`search_text`] execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextSearchLimits {
    /// Maximum candidate sessions enumerated across requested harnesses (`1..=10_000`).
    pub max_candidates: usize,
    /// Maximum hits returned (`1..=1_000`).
    pub max_results: usize,
    /// Maximum candidate sessions opened for transcript inspection (`1..=10_000`),
    /// including candidates whose transcript resolves to `transcript_unavailable`.
    pub max_sessions_inspected: usize,
    /// Maximum source bytes scanned per inspected session (`1_024..=134_217_728`).
    pub max_bytes_per_session: usize,
    /// Maximum cumulative source bytes scanned across all sessions (`1_024..=1_073_741_824`).
    pub max_total_scan_bytes: usize,
    /// Maximum wall-clock duration in milliseconds (`1..=600_000`).
    pub max_elapsed_ms: u64,
}

impl Default for TextSearchLimits {
    fn default() -> Self {
        Self {
            max_candidates: DEFAULT_SEARCH_MAX_CANDIDATES,
            max_results: DEFAULT_SEARCH_MAX_RESULTS,
            max_sessions_inspected: DEFAULT_SEARCH_MAX_SESSIONS_INSPECTED,
            max_bytes_per_session: DEFAULT_SEARCH_MAX_BYTES_PER_SESSION,
            max_total_scan_bytes: DEFAULT_SEARCH_MAX_TOTAL_SCAN_BYTES,
            max_elapsed_ms: DEFAULT_SEARCH_MAX_ELAPSED_MS,
        }
    }
}

impl TextSearchLimits {
    fn validate(self) -> Result<(), TranscriptError> {
        if !(1..=HARD_SEARCH_MAX_CANDIDATES).contains(&self.max_candidates) {
            return Err(TranscriptError::InvalidRequest(
                "max_candidates must be between 1 and 10000",
            ));
        }
        if !(1..=HARD_SEARCH_MAX_RESULTS).contains(&self.max_results) {
            return Err(TranscriptError::InvalidRequest(
                "max_results must be between 1 and 1000",
            ));
        }
        if !(1..=HARD_SEARCH_MAX_SESSIONS_INSPECTED).contains(&self.max_sessions_inspected) {
            return Err(TranscriptError::InvalidRequest(
                "max_sessions_inspected must be between 1 and 10000",
            ));
        }
        if !(1024..=HARD_MAX_SOURCE_SCAN_BYTES).contains(&self.max_bytes_per_session) {
            return Err(TranscriptError::InvalidRequest(
                "max_bytes_per_session must be between 1024 and 134217728",
            ));
        }
        if !(1024..=HARD_SEARCH_MAX_TOTAL_SCAN_BYTES).contains(&self.max_total_scan_bytes) {
            return Err(TranscriptError::InvalidRequest(
                "max_total_scan_bytes must be between 1024 and 1073741824",
            ));
        }
        if !(1..=HARD_SEARCH_MAX_ELAPSED_MS).contains(&self.max_elapsed_ms) {
            return Err(TranscriptError::InvalidRequest(
                "max_elapsed_ms must be between 1 and 600000",
            ));
        }
        Ok(())
    }
}

/// Request parameters for [`search_text`].
///
/// Both `include_snippets` and `include_tool_payloads` default to `false` so
/// excerpts and tool arguments/outputs are never searched or emitted unless
/// explicitly opted into by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TextSearchRequest {
    /// Admitted user home directory or explicit per-harness store roots.
    pub root: TextSearchRoot,
    /// Optional human query string (`None` or whitespace-only executes `Browse` mode).
    pub query: Option<String>,
    /// Matching mode (`AllTerms` or `Phrase`) when `query` is non-empty after trimming.
    pub match_mode: MatchMode,
    /// Requested harnesses (`empty` selects all five supported harnesses).
    pub harnesses: BTreeSet<Harness>,
    /// Optional working-directory filter (`Exact` or component-aware `Subtree`).
    pub working_directory: Option<CwdFilter>,
    /// Optional inclusive lower timestamp bound (`updated_at` fallback `created_at`).
    pub modified_since: Option<OffsetDateTime>,
    /// Optional exclusive upper timestamp bound (`updated_at` fallback `created_at`).
    pub before_exclusive: Option<OffsetDateTime>,
    /// Liveness filter (`All`, `ObservedLiveOnly`, or `InactiveOnly`).
    pub liveness: SessionLivenessFilter,
    /// Whether to populate single-line scrubbed `snippet` excerpts (default `false`).
    pub include_snippets: bool,
    /// Whether to include `ToolCall.arguments_preview` and `ToolResult` fields in
    /// searchable text (default `false`).
    pub include_tool_payloads: bool,
    /// Optional caller-supplied host process observations for `Home` discovery
    /// (avoids ambient `sysprims_proc::snapshot()` when `Some`).
    pub observed_processes: Option<Vec<ObservedProcess>>,
    /// Per-call candidate, inspection, byte, result, and wall-clock limits.
    pub limits: TextSearchLimits,
}

impl TextSearchRequest {
    /// Construct a default request rooted at `home` (`query: None`,
    /// `include_snippets: false`, `include_tool_payloads: false`).
    #[must_use]
    pub fn from_home(home: PathBuf) -> Self {
        Self {
            root: TextSearchRoot::Home(home),
            query: None,
            match_mode: MatchMode::AllTerms,
            harnesses: BTreeSet::new(),
            working_directory: None,
            modified_since: None,
            before_exclusive: None,
            liveness: SessionLivenessFilter::All,
            include_snippets: false,
            include_tool_payloads: false,
            observed_processes: None,
            limits: TextSearchLimits::default(),
        }
    }

    /// Construct a default request over explicit per-harness `source_roots`
    /// (`harnesses` initialized to the keys of `source_roots`).
    #[must_use]
    pub fn from_source_roots(source_roots: BTreeMap<Harness, PathBuf>) -> Self {
        let harnesses = source_roots.keys().copied().collect();
        Self {
            root: TextSearchRoot::SourceRoots(source_roots),
            query: None,
            match_mode: MatchMode::AllTerms,
            harnesses,
            working_directory: None,
            modified_since: None,
            before_exclusive: None,
            liveness: SessionLivenessFilter::All,
            include_snippets: false,
            include_tool_payloads: false,
            observed_processes: None,
            limits: TextSearchLimits::default(),
        }
    }
}

/// Per-harness store disposition in [`HarnessSearchCoverage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchStoreStatus {
    /// Store was readable (or had at least one readable transcript or zero eligible sessions).
    Ok,
    /// Store root does not exist on disk.
    SourceMissing,
    /// Store root or database could not be read.
    SourceUnreadable,
    /// Symlinked, reparse-point, or non-regular store surface was refused.
    SourceRefused,
    /// Eligible sessions were visited, and every visited session lacked a supported transcript representation.
    TranscriptUnavailable,
}

/// Per-harness search coverage accounting (`crowprims/session-text-search-report/v0`).
///
/// For every harness entry:
/// `eligible_sessions == inspected_sessions + unavailable_sessions + skipped_budget_sessions`,
/// and `bytes_capped_sessions <= inspected_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarnessSearchCoverage {
    /// Target harness.
    pub harness: Harness,
    /// Store health / availability disposition.
    pub store_status: SearchStoreStatus,
    /// Candidate sessions selected by `crowprims-sessions` after filters.
    pub eligible_sessions: usize,
    /// Eligible sessions whose transcripts were readable (`Available`) and inspected.
    pub inspected_sessions: usize,
    /// Eligible sessions skipped due to `max_sessions_inspected`, `max_total_scan_bytes`,
    /// `max_results`, `max_elapsed_ms`, or `Cancellation`.
    pub skipped_budget_sessions: usize,
    /// Subset of `inspected_sessions` whose transcript scan hit a byte, item-text,
    /// sub-item, VDBE, or mid-read cursor bound before reaching session EOF.
    pub bytes_capped_sessions: usize,
    /// Eligible sessions whose transcript representation was absent, unsupported,
    /// unreadable, or refused (`TranscriptUnavailable` or store error).
    pub unavailable_sessions: usize,
    /// True when candidate enumeration for this harness was clipped before visiting the full store.
    pub discovery_truncated: bool,
}

/// Single matching (or browse) session entry in [`TextSearchReport::hits`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TextSearchHit {
    /// Content-free session record produced by `crowprims-sessions`.
    pub session: SessionRecord,
    /// Optional single-line scrubbed session title (`<= 256` scalars).
    pub title: Option<String>,
    /// Transcript store availability (`available` or `transcript_unavailable`).
    pub transcript_status: TranscriptStatus,
    /// Number of matching transcript items (`0` in `Browse` mode or metadata-only hits).
    pub matched_turn_count: usize,
    /// Sequence identifier (`<= 2^53 - 1`) of the first matching transcript item
    /// (`None` iff `matched_turn_count == 0`).
    pub first_match_seq: Option<u64>,
    /// Optional single-line scrubbed excerpt (`<= 240` scalars; always `None`
    /// when `include_snippets` is `false` or `mode` is `Browse`).
    pub snippet: Option<String>,
    /// True when transcript scanning for this hit stopped early on a byte/item/VDBE cap
    /// (always `false` in `Browse` mode or when `transcript_status` is `TranscriptUnavailable`).
    pub scan_truncated: bool,
}

/// Stateless session text-search or browse report (`crowprims/session-text-search-report/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct TextSearchReport {
    /// Wire contract constant (`"crowprims/session-text-search-report/v0"`).
    pub contract: &'static str,
    /// Executed mode (`browse`, `all_terms`, or `phrase`).
    pub mode: TextSearchMode,
    /// Exact Unicode standard version (`"18.0.0"`).
    pub unicode_version: &'static str,
    /// Case-folding algorithm constant (`"unicode_simple"`).
    pub case_fold_mode: &'static str,
    /// Echoed `include_snippets` flag (`false` by default).
    pub include_snippets: bool,
    /// Echoed `include_tool_payloads` flag (`false` by default).
    pub include_tool_payloads: bool,
    /// Ordered hits (recency descending, then harness, then `session_id`).
    pub hits: Vec<TextSearchHit>,
    /// Per-harness coverage accounting (`1..=5` unique harnesses).
    pub coverage: Vec<HarnessSearchCoverage>,
    /// True when candidate discovery or session inspection stopped before visiting all eligible sessions.
    pub sessions_truncated: bool,
    /// True when `hits` reached `limits.max_results` while additional matches or uninspected sessions remained.
    pub results_truncated: bool,
    /// True when `limits.max_elapsed_ms` was reached.
    pub elapsed_limit_reached: bool,
    /// True when cooperative `Cancellation` stopped execution.
    pub cancelled: bool,
    /// Content-free operational warnings.
    pub warnings: Vec<TranscriptWarning>,
    /// True when `warnings` reached [`crate::MAX_PAGE_WARNINGS`].
    pub warnings_truncated: bool,
    /// RFC 3339 UTC timestamp when the report was produced.
    pub observed_at: String,
}

enum CompiledQuery {
    Browse,
    Search {
        mode: TextSearchMode,
        /// `1..=8` non-empty normalized terms (length `1` for `Phrase`).
        folded_terms: Vec<String>,
    },
}

impl CompiledQuery {
    const fn report_mode(&self) -> TextSearchMode {
        match self {
            Self::Browse => TextSearchMode::Browse,
            Self::Search { mode, .. } => *mode,
        }
    }
}

/// Execute a stateless, bounded session text search or empty-query browse across
/// local coding-harness stores.
///
/// # Errors
///
/// Returns [`TranscriptError::InvalidRequest`] when query term counts/lengths,
/// timestamps, `source_roots`, or resource limits violate contract bounds before
/// touching any store on disk.
#[allow(clippy::too_many_lines)]
pub fn search_text(
    request: &TextSearchRequest,
    cancellation: &Cancellation,
) -> Result<TextSearchReport, TranscriptError> {
    request.limits.validate()?;
    if let (Some(since), Some(before)) = (request.modified_since, request.before_exclusive) {
        if since >= before {
            return Err(TranscriptError::InvalidRequest(
                "modified_since must be strictly earlier than before_exclusive",
            ));
        }
    }
    let compiled_query = compile_query(request.query.as_deref(), request.match_mode)?;
    let selected_harnesses = effective_harnesses(&request.harnesses);
    validate_root_scope(&request.root, &selected_harnesses, request.liveness)?;

    let normalized_cwd_filter = match &request.working_directory {
        Some(cwd) => {
            let norm = normalize_lexical(&cwd.path).ok_or(TranscriptError::InvalidRequest(
                "working_directory filter path is empty or climbs above root",
            ))?;
            Some((norm, cwd.mode))
        }
        None => None,
    };

    let deadline = Instant::now()
        .checked_add(Duration::from_millis(request.limits.max_elapsed_ms))
        .ok_or(TranscriptError::InvalidRequest(
            "max_elapsed_ms overflows Instant",
        ))?;

    let mut warnings: Vec<TranscriptWarning> = Vec::new();
    let mut warnings_truncated = false;
    let mut cancelled = false;
    let mut elapsed_limit_reached = false;

    let mut coverage_map: BTreeMap<Harness, HarnessSearchCoverage> = selected_harnesses
        .iter()
        .map(|&h| {
            (
                h,
                HarnessSearchCoverage {
                    harness: h,
                    store_status: SearchStoreStatus::Ok,
                    eligible_sessions: 0,
                    inspected_sessions: 0,
                    skipped_budget_sessions: 0,
                    bytes_capped_sessions: 0,
                    unavailable_sessions: 0,
                    discovery_truncated: false,
                },
            )
        })
        .collect();

    let candidates = enumerate_candidates(
        request,
        &selected_harnesses,
        normalized_cwd_filter.as_ref(),
        deadline,
        cancellation,
        &mut coverage_map,
        &mut warnings,
        &mut warnings_truncated,
        &mut cancelled,
        &mut elapsed_limit_reached,
    )?;

    let mut hits: Vec<TextSearchHit> = Vec::new();
    let mut results_truncated = false;
    let mut sessions_inspected_total: usize = 0;
    let mut total_scanned_bytes: usize = 0;
    let mut agy_summary_batch = crate::drivers::agy::AgySummaryBatch::new();

    for idx in 0..candidates.len() {
        let candidate = candidates[idx].clone();
        let harness = candidate.harness;
        if check_stop(
            cancellation,
            deadline,
            &mut cancelled,
            &mut elapsed_limit_reached,
        ) {
            if let Some(cov) = coverage_map.get_mut(&harness) {
                cov.skipped_budget_sessions += 1;
            }
            continue;
        }
        if hits.len() >= request.limits.max_results {
            results_truncated = true;
            if let Some(cov) = coverage_map.get_mut(&harness) {
                cov.skipped_budget_sessions += 1;
            }
            continue;
        }
        if sessions_inspected_total >= request.limits.max_sessions_inspected {
            if let Some(cov) = coverage_map.get_mut(&harness) {
                cov.skipped_budget_sessions += 1;
            }
            continue;
        }
        let precharged_peek = if harness == Harness::Agy {
            agy_summary_batch.peek_precharged_bytes(&candidate.session_id)
        } else {
            0
        };
        let remaining_total = request
            .limits
            .max_total_scan_bytes
            .saturating_sub(total_scanned_bytes);
        let session_byte_budget = request
            .limits
            .max_bytes_per_session
            .min(remaining_total.saturating_add(precharged_peek));
        if session_byte_budget < 1024 {
            if let Some(cov) = coverage_map.get_mut(&harness) {
                cov.skipped_budget_sessions += 1;
            }
            continue;
        }

        sessions_inspected_total += 1;
        let transcript_root = transcript_root_for_candidate(&request.root, harness)?;
        let mut precharged_for_current: usize = 0;
        let mut effective_session_budget = session_byte_budget;
        if harness == Harness::Agy
            && crowprims_store::is_safe_session_segment(
                &candidate.session_id,
                crate::MAX_SESSION_ID_CHARS,
                true,
            )
        {
            let max_remaining_inspections = request
                .limits
                .max_sessions_inspected
                .saturating_sub(sessions_inspected_total.saturating_sub(1));
            let max_remaining_results = request.limits.max_results.saturating_sub(hits.len());
            let agy_ids: Vec<String> = candidates[idx..]
                .iter()
                .take(max_remaining_inspections)
                .filter(|c| c.harness == Harness::Agy)
                .filter(|c| {
                    crowprims_store::is_safe_session_segment(
                        &c.session_id,
                        crate::MAX_SESSION_ID_CHARS,
                        true,
                    )
                })
                .map(|c| c.session_id.clone())
                .collect();
            let stop = PageStop {
                cancellation,
                deadline: Some(deadline),
            };
            let (fetched_chunk_bytes, batch_stopped) = agy_summary_batch.ensure_session_loaded(
                &transcript_root,
                &candidate.session_id,
                &agy_ids,
                max_remaining_inspections,
                max_remaining_results,
                request.limits.max_bytes_per_session,
                remaining_total,
                &stop,
            );
            total_scanned_bytes = total_scanned_bytes.saturating_add(fetched_chunk_bytes);
            if batch_stopped {
                let _ = check_stop(
                    cancellation,
                    deadline,
                    &mut cancelled,
                    &mut elapsed_limit_reached,
                );
                sessions_inspected_total -= 1;
                if let Some(cov) = coverage_map.get_mut(&harness) {
                    cov.skipped_budget_sessions += 1;
                }
                continue;
            }
            precharged_for_current = agy_summary_batch.take_precharged_bytes(&candidate.session_id);
            let remaining_after_prefetch = request
                .limits
                .max_total_scan_bytes
                .saturating_sub(total_scanned_bytes);
            effective_session_budget = request
                .limits
                .max_bytes_per_session
                .min(remaining_after_prefetch.saturating_add(precharged_for_current));
        }
        let Some(cov) = coverage_map.get_mut(&harness) else {
            continue;
        };
        let inspected_sid = candidate.session_id.clone();
        let total_before_inspect = total_scanned_bytes;

        match &compiled_query {
            CompiledQuery::Browse => {
                inspect_browse_candidate(
                    candidate,
                    transcript_root,
                    (harness == Harness::Agy).then_some(&agy_summary_batch),
                    effective_session_budget,
                    deadline,
                    cancellation,
                    &mut cancelled,
                    &mut elapsed_limit_reached,
                    &mut total_scanned_bytes,
                    &mut hits,
                    cov,
                    &mut warnings,
                    &mut warnings_truncated,
                );
            }
            CompiledQuery::Search { folded_terms, .. } => {
                inspect_search_candidate(
                    candidate,
                    &transcript_root,
                    (harness == Harness::Agy).then_some(&agy_summary_batch),
                    folded_terms,
                    request.include_snippets,
                    request.include_tool_payloads,
                    effective_session_budget,
                    deadline,
                    cancellation,
                    &mut cancelled,
                    &mut elapsed_limit_reached,
                    &mut total_scanned_bytes,
                    &mut hits,
                    cov,
                    &mut warnings,
                    &mut warnings_truncated,
                );
            }
        }
        if precharged_for_current > 0 {
            let added_by_inspect = total_scanned_bytes.saturating_sub(total_before_inspect);
            total_scanned_bytes -= precharged_for_current.min(added_by_inspect);
        }
        if harness == Harness::Agy {
            agy_summary_batch.evict_session(&inspected_sid);
        }
    }

    if let Some(late_agy_err) = agy_summary_batch.take_unreported_terminal_error() {
        if let Some(agy_cov) = coverage_map.get_mut(&Harness::Agy) {
            record_transcript_open_error(
                "agy-sqlite-v1",
                &late_agy_err,
                agy_cov,
                &mut warnings,
                &mut warnings_truncated,
            );
        }
    }

    // Final post-work poll so cancellation or deadline expiry that tripped
    // during the final read (or when zero candidates were inspected) is reported.
    let _ = check_stop(
        cancellation,
        deadline,
        &mut cancelled,
        &mut elapsed_limit_reached,
    );

    for cov in coverage_map.values_mut() {
        debug_assert_eq!(
            cov.eligible_sessions,
            cov.inspected_sessions + cov.unavailable_sessions + cov.skipped_budget_sessions,
            "coverage partition invariant violated for {:?}",
            cov.harness
        );
        debug_assert!(
            cov.bytes_capped_sessions <= cov.inspected_sessions,
            "bytes_capped_sessions exceeded inspected_sessions for {:?}",
            cov.harness
        );
        if cov.store_status == SearchStoreStatus::Ok
            && cov.eligible_sessions > 0
            && cov.inspected_sessions == 0
            && cov.unavailable_sessions > 0
            && cov.skipped_budget_sessions == 0
        {
            cov.store_status = SearchStoreStatus::TranscriptUnavailable;
        }
    }

    let coverage: Vec<HarnessSearchCoverage> = coverage_map.into_values().collect();
    let sessions_truncated = coverage
        .iter()
        .any(|c| c.discovery_truncated || c.skipped_budget_sessions > 0);
    if hits.len() >= request.limits.max_results && sessions_truncated {
        results_truncated = true;
    }

    Ok(TextSearchReport {
        contract: SESSION_TEXT_SEARCH_REPORT_CONTRACT,
        mode: compiled_query.report_mode(),
        unicode_version: UNICODE_VERSION,
        case_fold_mode: CASE_FOLD_MODE,
        include_snippets: request.include_snippets,
        include_tool_payloads: request.include_tool_payloads,
        hits,
        coverage,
        sessions_truncated,
        results_truncated,
        elapsed_limit_reached,
        cancelled,
        warnings,
        warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

fn compile_query(
    raw_query: Option<&str>,
    match_mode: MatchMode,
) -> Result<CompiledQuery, TranscriptError> {
    let Some(raw) = raw_query else {
        return Ok(CompiledQuery::Browse);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(CompiledQuery::Browse);
    }

    match match_mode {
        MatchMode::AllTerms => {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.is_empty() {
                return Ok(CompiledQuery::Browse);
            }
            if parts.len() > MAX_QUERY_TERMS {
                return Err(TranscriptError::InvalidRequest(
                    "query exceeds maximum of 8 terms",
                ));
            }
            let mut folded_terms = Vec::with_capacity(parts.len());
            for part in parts {
                if part.is_empty() || part.len() > MAX_QUERY_TERM_BYTES {
                    return Err(TranscriptError::InvalidRequest(
                        "each query term must contain 1..=256 UTF-8 bytes",
                    ));
                }
                let norm = normalize_for_match(part);
                if norm.is_empty() {
                    return Err(TranscriptError::InvalidRequest(
                        "normalized query term must not be empty",
                    ));
                }
                folded_terms.push(norm);
            }
            Ok(CompiledQuery::Search {
                mode: TextSearchMode::AllTerms,
                folded_terms,
            })
        }
        MatchMode::Phrase => {
            if trimmed.len() > MAX_QUERY_TERM_BYTES {
                return Err(TranscriptError::InvalidRequest(
                    "phrase query must contain 1..=256 UTF-8 bytes",
                ));
            }
            let norm = normalize_for_match(trimmed);
            if norm.is_empty() {
                return Err(TranscriptError::InvalidRequest(
                    "normalized phrase query must not be empty",
                ));
            }
            Ok(CompiledQuery::Search {
                mode: TextSearchMode::Phrase,
                folded_terms: vec![norm],
            })
        }
    }
}

fn effective_harnesses(requested: &BTreeSet<Harness>) -> Vec<Harness> {
    if requested.is_empty() {
        vec![
            Harness::Agy,
            Harness::ClaudeCode,
            Harness::Codex,
            Harness::Grok,
            Harness::OpenCode,
        ]
    } else {
        requested.iter().copied().collect()
    }
}

fn validate_root_scope(
    root: &TextSearchRoot,
    harnesses: &[Harness],
    liveness: SessionLivenessFilter,
) -> Result<(), TranscriptError> {
    match root {
        TextSearchRoot::Home(home) => {
            if home.as_os_str().is_empty() {
                return Err(TranscriptError::InvalidRequest(
                    "home path must not be empty",
                ));
            }
            Ok(())
        }
        TextSearchRoot::SourceRoots(roots) => {
            if liveness != SessionLivenessFilter::All {
                return Err(TranscriptError::InvalidRequest(
                    "source_roots mode uses content-free recovery_census without live process liveness; use Home root or SessionLivenessFilter::All",
                ));
            }
            if roots.len() != harnesses.len() || !harnesses.iter().all(|h| roots.contains_key(h)) {
                return Err(TranscriptError::InvalidRequest(
                    "source_roots keys must match the effective requested harnesses 1:1",
                ));
            }
            for path in roots.values() {
                if !is_clean_absolute_path(path) {
                    return Err(TranscriptError::InvalidRequest(
                        "source_roots entries must be clean absolute paths without '.' or '..'",
                    ));
                }
            }
            Ok(())
        }
    }
}

fn is_clean_absolute_path(path: &Path) -> bool {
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

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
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
    if normalized.as_os_str().is_empty() {
        return None;
    }
    Some(normalized)
}

fn matches_cwd_filter(record: &SessionRecord, filter: Option<&(PathBuf, CwdFilterMode)>) -> bool {
    let Some((expected, mode)) = filter else {
        return true;
    };
    let Some(actual) = record
        .working_directory
        .as_deref()
        .and_then(normalize_lexical)
    else {
        return false;
    };
    match mode {
        CwdFilterMode::Exact => actual == *expected,
        CwdFilterMode::Subtree => actual == *expected || actual.starts_with(expected),
    }
}

fn effective_activity_instant(record: &SessionRecord) -> Option<OffsetDateTime> {
    record
        .updated_at
        .as_deref()
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        .or_else(|| {
            record
                .created_at
                .as_deref()
                .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        })
}

fn matches_before_exclusive(record: &SessionRecord, before: Option<OffsetDateTime>) -> bool {
    let Some(before_dt) = before else {
        return true;
    };
    effective_activity_instant(record).is_some_and(|dt| dt < before_dt)
}

fn share(total: usize, index: usize, count: usize) -> usize {
    total / count + usize::from(index < total % count)
}

fn check_stop(
    cancellation: &Cancellation,
    deadline: Instant,
    cancelled: &mut bool,
    elapsed_limit_reached: &mut bool,
) -> bool {
    if cancellation.is_cancelled() {
        *cancelled = true;
        return true;
    }
    if Instant::now() >= deadline {
        *elapsed_limit_reached = true;
        return true;
    }
    false
}

fn transcript_root_for_candidate(
    root: &TextSearchRoot,
    harness: Harness,
) -> Result<TranscriptRoot, TranscriptError> {
    match root {
        TextSearchRoot::Home(home) => Ok(TranscriptRoot::Home(home.clone())),
        TextSearchRoot::SourceRoots(roots) => roots
            .get(&harness)
            .cloned()
            .map(TranscriptRoot::SourceRoot)
            .ok_or(TranscriptError::InvalidRequest(
                "missing source_root for candidate harness",
            )),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn enumerate_candidates(
    request: &TextSearchRequest,
    harnesses: &[Harness],
    normalized_cwd: Option<&(PathBuf, CwdFilterMode)>,
    deadline: Instant,
    cancellation: &Cancellation,
    coverage_map: &mut BTreeMap<Harness, HarnessSearchCoverage>,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    cancelled: &mut bool,
    elapsed_limit_reached: &mut bool,
) -> Result<Vec<SessionRecord>, TranscriptError> {
    let registry = DriverRegistry::with_default_drivers();
    let mut all_candidates: Vec<SessionRecord> = Vec::new();
    let count = harnesses.len();

    match &request.root {
        TextSearchRoot::Home(home) => {
            for (idx, &harness) in harnesses.iter().enumerate() {
                if check_stop(cancellation, deadline, cancelled, elapsed_limit_reached) {
                    if let Some(cov) = coverage_map.get_mut(&harness) {
                        cov.discovery_truncated = true;
                    }
                    continue;
                }

                let harness_share = share(request.limits.max_candidates, idx, count);
                let probe_cap = harness_share.max(1);

                let mut disc_req = DiscoveryRequest::new(home.clone());
                disc_req.harnesses = BTreeSet::from([harness]);
                disc_req.working_directory =
                    request.working_directory.as_ref().map(|c| c.path.clone());
                disc_req.modified_since = request.modified_since;
                disc_req.max_sessions = probe_cap;

                let report = if let Some(ref procs) = request.observed_processes {
                    registry
                        .discover_with_processes(&disc_req, procs)
                        .map_err(|_| {
                            TranscriptError::InvalidRequest("invalid discovery max_sessions bound")
                        })?
                } else {
                    registry.discover(&disc_req).map_err(|_| {
                        TranscriptError::InvalidRequest("invalid discovery max_sessions bound")
                    })?
                };
                let _ = check_stop(cancellation, deadline, cancelled, elapsed_limit_reached);

                let Some(cov) = coverage_map.get_mut(&harness) else {
                    continue;
                };
                cov.store_status = classify_discovery_store_status(
                    &report.drivers,
                    &report.warnings,
                    report.sessions.len(),
                );
                append_discovery_warnings(&report.warnings, warnings, warnings_truncated);
                if report.warnings_truncated {
                    *warnings_truncated = true;
                }

                let filtered: Vec<SessionRecord> = report
                    .sessions
                    .into_iter()
                    .filter(|rec| {
                        matches_cwd_filter(rec, normalized_cwd)
                            && matches_before_exclusive(rec, request.before_exclusive)
                            && request.liveness.matches(rec.observed_live)
                    })
                    .collect();

                if harness_share == 0 {
                    if !filtered.is_empty() || report.sessions_truncated {
                        cov.discovery_truncated = true;
                    }
                } else {
                    cov.discovery_truncated = report.sessions_truncated;
                    cov.eligible_sessions = filtered.len();
                    all_candidates.extend(filtered);
                }
            }
        }
        TextSearchRoot::SourceRoots(roots) => {
            let cwd_census = normalized_cwd.map(|(p, mode)| CensusCwd {
                path: p.clone(),
                mode: match mode {
                    CwdFilterMode::Exact => CensusCwdMode::Exact,
                    CwdFilterMode::Subtree => CensusCwdMode::Subtree,
                },
            });
            if request.working_directory.is_some()
                && cwd_census
                    .as_ref()
                    .is_some_and(|c| !is_clean_absolute_path(&c.path))
            {
                return Err(TranscriptError::InvalidRequest(
                    "working_directory filter in source_roots mode must be an absolute path",
                ));
            }
            let from_str = request
                .modified_since
                .and_then(|dt| dt.format(&Rfc3339).ok());
            let before_str = request
                .before_exclusive
                .and_then(|dt| dt.format(&Rfc3339).ok());
            let unknown_policy =
                if request.modified_since.is_some() || request.before_exclusive.is_some() {
                    UnknownTimePolicy::Exclude
                } else {
                    UnknownTimePolicy::Include
                };

            for (idx, &harness) in harnesses.iter().enumerate() {
                if check_stop(cancellation, deadline, cancelled, elapsed_limit_reached) {
                    if let Some(cov) = coverage_map.get_mut(&harness) {
                        cov.discovery_truncated = true;
                    }
                    continue;
                }

                let remaining_ms = u64::try_from(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis(),
                )
                .unwrap_or(1)
                .clamp(1, HARD_SEARCH_MAX_ELAPSED_MS);

                let harness_share = share(request.limits.max_candidates, idx, count);
                let result_cap = harness_share.clamp(1, 1_000);
                let Some(root_path) = roots.get(&harness).cloned() else {
                    continue;
                };

                let census_req = RecoveryCensusRequest {
                    contract: "crowprims/recovery-census-request/v0".to_owned(),
                    harnesses: vec![harness],
                    source_roots: BTreeMap::from([(harness, root_path)]),
                    cwd: cwd_census.clone(),
                    time: CensusTime {
                        from_inclusive: from_str.clone(),
                        before_exclusive: before_str.clone(),
                        unknown: unknown_policy,
                    },
                    limits: CensusLimits {
                        max_results: result_cap,
                        max_entries: 100_000,
                        max_metadata_reads: 50_000,
                        max_candidates: 50_000,
                        max_metadata_bytes: 67_108_864,
                        max_record_bytes: 65_536,
                        max_report_bytes: 16_777_216,
                        max_warnings: 64,
                        max_elapsed_ms: remaining_ms,
                    },
                };

                let census = registry
                    .recovery_census(&census_req, cancellation)
                    .map_err(|_| {
                        TranscriptError::InvalidRequest("invalid recovery_census parameters")
                    })?;
                let _ = check_stop(cancellation, deadline, cancelled, elapsed_limit_reached);

                let Some(cov) = coverage_map.get_mut(&harness) else {
                    continue;
                };
                cov.store_status = classify_census_store_status(&census.failures, &census.sessions);
                append_census_failures(&census.failures, warnings, warnings_truncated);
                if census.warnings_truncated {
                    *warnings_truncated = true;
                }
                if census
                    .coverage
                    .iter()
                    .any(|dc| dc.reasons.contains(&"cancelled"))
                {
                    *cancelled = true;
                }
                if census
                    .coverage
                    .iter()
                    .any(|dc| dc.reasons.contains(&"elapsed_limit"))
                {
                    *elapsed_limit_reached = true;
                }

                let records: Vec<SessionRecord> = census
                    .sessions
                    .into_iter()
                    .map(|cs| cs.record)
                    .filter(|rec| request.liveness.matches(rec.observed_live))
                    .collect();

                if harness_share == 0 {
                    if !records.is_empty()
                        || !census.examination_complete
                        || census.results_truncated
                    {
                        cov.discovery_truncated = true;
                    }
                } else {
                    let mut kept = records;
                    if kept.len() > harness_share {
                        kept.truncate(harness_share);
                        cov.discovery_truncated = true;
                    } else {
                        cov.discovery_truncated =
                            !census.examination_complete || census.results_truncated;
                    }
                    cov.eligible_sessions = kept.len();
                    all_candidates.extend(kept);
                }
            }
        }
    }

    // Global effective-activity recency sort (`updated_at` falling back to
    // `created_at` parsed as RFC 3339 instants, unknown timestamps last, then
    // `(harness ASC, session_id ASC)`):
    all_candidates.sort_by(|left, right| {
        effective_activity_instant(right)
            .cmp(&effective_activity_instant(left))
            .then_with(|| left.harness.cmp(&right.harness))
            .then_with(|| left.session_id.cmp(&right.session_id))
    });

    Ok(all_candidates)
}

fn classify_discovery_store_status(
    drivers: &[crowprims_sessions::DriverDescriptor],
    warnings: &[DiscoveryWarning],
    session_count: usize,
) -> SearchStoreStatus {
    if warnings
        .iter()
        .any(|w| w.code == WarningCode::SourceRefusedUnsafe)
    {
        return SearchStoreStatus::SourceRefused;
    }
    if warnings.iter().any(|w| {
        w.driver != "process-evidence"
            && matches!(
                w.code,
                WarningCode::SourceUnreadable | WarningCode::SourceChangedDuringRead
            )
    }) {
        return SearchStoreStatus::SourceUnreadable;
    }
    if session_count == 0 && !drivers.is_empty() {
        let all_missing = drivers.iter().all(|desc| {
            warnings
                .iter()
                .any(|w| w.driver == desc.id && w.code == WarningCode::SourceMissing)
        });
        if all_missing {
            return SearchStoreStatus::SourceMissing;
        }
    }
    SearchStoreStatus::Ok
}

fn failure_code_str(failure: &RecoveryFailure) -> Option<String> {
    serde_json::to_value(failure)
        .ok()?
        .get("code")?
        .as_str()
        .map(str::to_owned)
}

fn classify_census_store_status<T>(
    failures: &[RecoveryFailure],
    sessions: &[T],
) -> SearchStoreStatus {
    let codes: Vec<String> = failures.iter().filter_map(failure_code_str).collect();
    if codes.iter().any(|c| c == "source_refused") {
        return SearchStoreStatus::SourceRefused;
    }
    if codes
        .iter()
        .any(|c| c == "source_unreadable" || c == "source_changed")
    {
        return SearchStoreStatus::SourceUnreadable;
    }
    if sessions.is_empty() && !codes.is_empty() && codes.iter().all(|c| c == "source_missing") {
        return SearchStoreStatus::SourceMissing;
    }
    SearchStoreStatus::Ok
}

fn append_discovery_warnings(
    disc_warnings: &[DiscoveryWarning],
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) {
    for w in disc_warnings {
        let code = match w.code {
            WarningCode::SourceMissing => TranscriptWarningCode::SourceMissing,
            WarningCode::SourceUnreadable => TranscriptWarningCode::SourceUnreadable,
            WarningCode::SourceChangedDuringRead => TranscriptWarningCode::SourceChangedDuringRead,
            WarningCode::SourcePartiallyEnumerated => {
                TranscriptWarningCode::SourcePartiallyEnumerated
            }
            WarningCode::RecordExcludedInvalidTimestamp => {
                TranscriptWarningCode::RecordExcludedInvalidTimestamp
            }
            WarningCode::SourceRefusedUnsafe => TranscriptWarningCode::SourceRefusedUnsafe,
        };
        push_warning(warnings, warnings_truncated, w.driver, code, &w.message);
    }
}

fn append_census_failures(
    failures: &[RecoveryFailure],
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) {
    for f in failures {
        let code = match failure_code_str(f).as_deref() {
            Some("source_missing") => TranscriptWarningCode::SourceMissing,
            Some("source_refused") => TranscriptWarningCode::SourceRefusedUnsafe,
            Some("source_changed") => TranscriptWarningCode::SourceChangedDuringRead,
            Some("invalid_timestamp") => TranscriptWarningCode::RecordExcludedInvalidTimestamp,
            Some("budget_exhausted" | "report_limit" | "cancelled") => {
                TranscriptWarningCode::SourcePartiallyEnumerated
            }
            _ => TranscriptWarningCode::SourceUnreadable,
        };
        let driver = canonical_driver_static(f.driver.as_deref(), f.harness);
        push_warning(warnings, warnings_truncated, driver, code, &f.detail);
    }
}

fn canonical_driver_static(driver: Option<&str>, harness: Option<Harness>) -> &'static str {
    match driver {
        Some("agy-sqlite-v1") => "agy-sqlite-v1",
        Some("claude-code-jsonl-v1") => "claude-code-jsonl-v1",
        Some("codex-session-meta-v1") => "codex-session-meta-v1",
        Some("grok-sqlite-v1") => "grok-sqlite-v1",
        Some("grok-session-directory-v1") => "grok-session-directory-v1",
        Some("opencode-sqlite-v2") => "opencode-sqlite-v2",
        _ => match harness {
            Some(Harness::Agy) => "agy-sqlite-v1",
            Some(Harness::ClaudeCode) => "claude-code-jsonl-v1",
            Some(Harness::Codex) => "codex-session-meta-v1",
            Some(Harness::Grok) => "grok-sqlite-v1",
            Some(Harness::OpenCode) => "opencode-sqlite-v2",
            None => "crowprims-transcripts",
        },
    }
}

fn is_sqlite_interrupted(err: &TranscriptError) -> bool {
    matches!(
        err,
        TranscriptError::Sqlite {
            source: rusqlite::Error::SqliteFailure(ffi_err, _),
            ..
        } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

enum CandidateDisposition {
    Inspected { bytes_capped: bool },
    Unavailable,
}

impl CandidateDisposition {
    fn apply(self, cov: &mut HarnessSearchCoverage) {
        match self {
            Self::Inspected { bytes_capped } => {
                cov.inspected_sessions += 1;
                if bytes_capped {
                    cov.bytes_capped_sessions += 1;
                }
            }
            Self::Unavailable => {
                cov.unavailable_sessions += 1;
            }
        }
    }
}

fn note_post_read_stop(
    stats: &PageReadStats,
    cancellation: &Cancellation,
    deadline: Instant,
    cancelled: &mut bool,
    elapsed_limit_reached: &mut bool,
) -> bool {
    if stats.stopped_by_caller {
        if !check_stop(cancellation, deadline, cancelled, elapsed_limit_reached) {
            if cancellation.is_cancelled() {
                *cancelled = true;
            } else {
                *elapsed_limit_reached = true;
            }
        }
        return true;
    }
    check_stop(cancellation, deadline, cancelled, elapsed_limit_reached)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn inspect_browse_candidate(
    candidate: SessionRecord,
    transcript_root: TranscriptRoot,
    agy_batch: Option<&crate::drivers::agy::AgySummaryBatch>,
    session_byte_budget: usize,
    deadline: Instant,
    cancellation: &Cancellation,
    cancelled: &mut bool,
    elapsed_limit_reached: &mut bool,
    total_scanned_bytes: &mut usize,
    hits: &mut Vec<TextSearchHit>,
    cov: &mut HarnessSearchCoverage,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) {
    let page_req = TranscriptPageRequest {
        root: transcript_root,
        harness: candidate.harness,
        session_id: candidate.session_id.clone(),
        mode: PageMode::Forward { after_cursor: None },
        limits: TranscriptLimits {
            max_items: 1,
            max_item_text_bytes: 1024,
            max_page_bytes: 65_536,
            max_source_scan_bytes: session_byte_budget,
        },
    };
    let stop = PageStop {
        cancellation,
        deadline: Some(deadline),
    };
    let mut stats = PageReadStats::default();
    let read_res =
        crate::read_transcript_page_with_agy_batch(&page_req, Some(&stop), &mut stats, agy_batch);
    let _ = note_post_read_stop(
        &stats,
        cancellation,
        deadline,
        cancelled,
        elapsed_limit_reached,
    );

    match read_res {
        Ok(page) => {
            let cost = if stats.budget_exhausted {
                stats.scanned_source_bytes.max(session_byte_budget)
            } else {
                stats.scanned_source_bytes
            };
            *total_scanned_bytes = total_scanned_bytes.saturating_add(cost);
            merge_page_warnings(
                &page.warnings,
                page.warnings_truncated,
                warnings,
                warnings_truncated,
            );
            let (page_status, disposition) = match page.transcript_status {
                TranscriptStatus::Available => (
                    TranscriptStatus::Available,
                    CandidateDisposition::Inspected {
                        bytes_capped: stats.budget_exhausted,
                    },
                ),
                TranscriptStatus::TranscriptUnavailable | TranscriptStatus::StaleCursor => (
                    TranscriptStatus::TranscriptUnavailable,
                    CandidateDisposition::Unavailable,
                ),
            };
            disposition.apply(cov);
            hits.push(TextSearchHit {
                session: candidate,
                title: page.title,
                transcript_status: page_status,
                matched_turn_count: 0,
                first_match_seq: None,
                snippet: None,
                scan_truncated: false,
            });
        }
        Err(TranscriptError::SessionNotFound { .. }) => {
            let cost = if stats.budget_exhausted {
                stats.scanned_source_bytes.max(session_byte_budget)
            } else {
                stats.scanned_source_bytes
            };
            *total_scanned_bytes = total_scanned_bytes.saturating_add(cost);
            if stats.budget_exhausted {
                push_warning(
                    warnings,
                    warnings_truncated,
                    candidate.driver,
                    TranscriptWarningCode::SourcePartiallyEnumerated,
                    "source scan byte budget reached while inspecting session metadata",
                );
                CandidateDisposition::Inspected { bytes_capped: true }.apply(cov);
            } else {
                // Candidate existed in `crowprims-sessions` discovery (for example a
                // `data.sqlite`-only Grok entry or `conversations/<id>.db`-only Agy entry)
                // without an allowlisted transcript representation.
                CandidateDisposition::Unavailable.apply(cov);
            }
            hits.push(TextSearchHit {
                session: candidate,
                title: None,
                transcript_status: TranscriptStatus::TranscriptUnavailable,
                matched_turn_count: 0,
                first_match_seq: None,
                snippet: None,
                scan_truncated: false,
            });
        }
        Err(ref err) if is_sqlite_interrupted(err) => {
            *total_scanned_bytes = total_scanned_bytes
                .saturating_add(stats.scanned_source_bytes.max(session_byte_budget));
            push_warning(
                warnings,
                warnings_truncated,
                candidate.driver,
                TranscriptWarningCode::SourcePartiallyEnumerated,
                "SQLite VDBE scan budget reached while inspecting session",
            );
            CandidateDisposition::Inspected { bytes_capped: true }.apply(cov);
            hits.push(TextSearchHit {
                session: candidate,
                title: None,
                transcript_status: TranscriptStatus::TranscriptUnavailable,
                matched_turn_count: 0,
                first_match_seq: None,
                snippet: None,
                scan_truncated: false,
            });
        }
        Err(err) => {
            *total_scanned_bytes = total_scanned_bytes.saturating_add(stats.scanned_source_bytes);
            record_transcript_open_error(candidate.driver, &err, cov, warnings, warnings_truncated);
            CandidateDisposition::Unavailable.apply(cov);
            hits.push(TextSearchHit {
                session: candidate,
                title: None,
                transcript_status: TranscriptStatus::TranscriptUnavailable,
                matched_turn_count: 0,
                first_match_seq: None,
                snippet: None,
                scan_truncated: false,
            });
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn inspect_search_candidate(
    candidate: SessionRecord,
    transcript_root: &TranscriptRoot,
    agy_batch: Option<&crate::drivers::agy::AgySummaryBatch>,
    folded_terms: &[String],
    include_snippets: bool,
    include_tool_payloads: bool,
    session_byte_budget: usize,
    deadline: Instant,
    cancellation: &Cancellation,
    cancelled: &mut bool,
    elapsed_limit_reached: &mut bool,
    total_scanned_bytes: &mut usize,
    hits: &mut Vec<TextSearchHit>,
    cov: &mut HarnessSearchCoverage,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) {
    let required_mask: u8 = if folded_terms.len() == 8 {
        u8::MAX
    } else {
        (1_u8 << folded_terms.len()) - 1
    };

    let mut seen_terms_mask: u8 = 0;
    let mut metadata_snippet: Option<String> = None;

    // Check `working_directory` upfront from the discovered `SessionRecord`:
    if let Some(ref cwd) = candidate.working_directory {
        let cwd_str = cwd.to_string_lossy();
        eval_field_match(
            &cwd_str,
            folded_terms,
            include_snippets,
            &mut seen_terms_mask,
            &mut metadata_snippet,
        );
    }

    let mut remaining_session = session_byte_budget;
    let mut prev_cursor: Option<String> = None;
    let mut resolved_title: Option<String> = None;
    let mut transcript_status = TranscriptStatus::Available;
    let mut matched_turn_count: usize = 0;
    let mut first_match_seq: Option<u64> = None;
    let mut turn_snippet: Option<String> = None;
    let mut scan_truncated = false;
    let mut hit_byte_cap = false;
    let mut opened_available = false;

    loop {
        if prev_cursor.is_some()
            && check_stop(cancellation, deadline, cancelled, elapsed_limit_reached)
        {
            scan_truncated = true;
            break;
        }
        if remaining_session < 1024 {
            scan_truncated = true;
            hit_byte_cap = true;
            break;
        }

        let mode = match &prev_cursor {
            None => PageMode::Forward { after_cursor: None },
            Some(cur) => PageMode::After {
                cursor: cur.clone(),
            },
        };
        let page_req = TranscriptPageRequest {
            root: transcript_root.clone(),
            harness: candidate.harness,
            session_id: candidate.session_id.clone(),
            mode,
            limits: TranscriptLimits {
                max_items: HARD_MAX_ITEMS,
                max_item_text_bytes: HARD_MAX_ITEM_TEXT_BYTES,
                max_page_bytes: HARD_MAX_PAGE_BYTES,
                max_source_scan_bytes: remaining_session,
            },
        };
        let stop = PageStop {
            cancellation,
            deadline: Some(deadline),
        };
        let mut stats = PageReadStats::default();
        let read_res = crate::read_transcript_page_with_agy_batch(
            &page_req,
            Some(&stop),
            &mut stats,
            agy_batch,
        );
        let stopped_after_read = note_post_read_stop(
            &stats,
            cancellation,
            deadline,
            cancelled,
            elapsed_limit_reached,
        );

        let page = match read_res {
            Ok(p) => p,
            Err(TranscriptError::SessionNotFound { .. }) if prev_cursor.is_none() => {
                let cost = if stats.budget_exhausted {
                    stats.scanned_source_bytes.max(remaining_session)
                } else {
                    stats.scanned_source_bytes
                };
                *total_scanned_bytes = total_scanned_bytes.saturating_add(cost);
                if stats.budget_exhausted {
                    push_warning(
                        warnings,
                        warnings_truncated,
                        candidate.driver,
                        TranscriptWarningCode::SourcePartiallyEnumerated,
                        "source scan byte budget reached while inspecting session metadata",
                    );
                    opened_available = true;
                    scan_truncated = true;
                    hit_byte_cap = true;
                } else {
                    transcript_status = TranscriptStatus::TranscriptUnavailable;
                }
                break;
            }
            Err(ref err) if is_sqlite_interrupted(err) => {
                push_warning(
                    warnings,
                    warnings_truncated,
                    candidate.driver,
                    TranscriptWarningCode::SourcePartiallyEnumerated,
                    "SQLite VDBE scan budget reached while inspecting session",
                );
                let cost = stats.scanned_source_bytes.max(remaining_session);
                *total_scanned_bytes = total_scanned_bytes.saturating_add(cost);
                opened_available = true;
                scan_truncated = true;
                hit_byte_cap = true;
                break;
            }
            Err(err) => {
                *total_scanned_bytes =
                    total_scanned_bytes.saturating_add(stats.scanned_source_bytes);
                record_transcript_open_error(
                    candidate.driver,
                    &err,
                    cov,
                    warnings,
                    warnings_truncated,
                );
                if opened_available {
                    scan_truncated = true;
                } else {
                    transcript_status = TranscriptStatus::TranscriptUnavailable;
                }
                break;
            }
        };

        merge_page_warnings(
            &page.warnings,
            page.warnings_truncated,
            warnings,
            warnings_truncated,
        );

        let page_cost = if stats.budget_exhausted {
            stats.scanned_source_bytes.max(remaining_session)
        } else {
            stats.scanned_source_bytes
        };
        *total_scanned_bytes = total_scanned_bytes.saturating_add(page_cost);
        remaining_session = remaining_session.saturating_sub(page_cost);

        if prev_cursor.is_none() {
            resolved_title.clone_from(&page.title);
            if let Some(ref title) = resolved_title {
                let mut title_snip: Option<String> = None;
                let mut title_mask: u8 = 0;
                eval_field_match(
                    title,
                    folded_terms,
                    include_snippets && metadata_snippet.is_none(),
                    &mut title_mask,
                    &mut title_snip,
                );
                seen_terms_mask |= title_mask;
                // Prefer `title` snippet over `working_directory` snippet for metadata-only hits.
                if title_snip.is_some() {
                    metadata_snippet = title_snip;
                } else if include_snippets && title_mask != 0 && metadata_snippet.is_some() {
                    let mut preferred = None;
                    let mut dummy = 0_u8;
                    eval_field_match(title, folded_terms, true, &mut dummy, &mut preferred);
                    if preferred.is_some() {
                        metadata_snippet = preferred;
                    }
                }
            }
        }

        match page.transcript_status {
            TranscriptStatus::TranscriptUnavailable => {
                if opened_available {
                    // Earlier page(s) of this session were available and inspected;
                    // keep the session in the `inspected_sessions` partition bucket
                    // and mark the scan truncated rather than double-counting.
                    push_warning(
                        warnings,
                        warnings_truncated,
                        candidate.driver,
                        TranscriptWarningCode::SourcePartiallyEnumerated,
                        "later transcript page became unavailable during multi-page search scan",
                    );
                    scan_truncated = true;
                } else {
                    transcript_status = TranscriptStatus::TranscriptUnavailable;
                }
                break;
            }
            TranscriptStatus::StaleCursor => {
                push_warning(
                    warnings,
                    warnings_truncated,
                    candidate.driver,
                    TranscriptWarningCode::SourceChangedDuringRead,
                    "session store mutated while paginating search scan",
                );
                opened_available = true;
                scan_truncated = true;
                hit_byte_cap = true;
                break;
            }
            TranscriptStatus::Available => {
                opened_available = true;
            }
        }

        for item in &page.items {
            if item_has_searched_truncation(item, include_tool_payloads) {
                scan_truncated = true;
                hit_byte_cap = true;
            }
            let mut item_mask: u8 = 0;
            let mut candidate_snip: Option<String> = None;
            let want_snip = include_snippets && turn_snippet.is_none();
            inspect_transcript_item(
                item,
                folded_terms,
                include_tool_payloads,
                want_snip,
                &mut item_mask,
                &mut candidate_snip,
            );
            if item_mask != 0 {
                seen_terms_mask |= item_mask;
                matched_turn_count += 1;
                if first_match_seq.is_none() {
                    first_match_seq = Some(item.seq());
                    if want_snip {
                        turn_snippet = candidate_snip;
                    }
                }
            }
        }

        if page
            .warnings
            .iter()
            .any(|w| w.code == TranscriptWarningCode::LineItemsTruncated)
        {
            scan_truncated = true;
            hit_byte_cap = true;
        }

        if stats.budget_exhausted {
            scan_truncated = true;
            hit_byte_cap = true;
            break;
        }
        if stats.stopped_by_caller {
            scan_truncated = true;
            break;
        }
        if !page.has_more {
            break;
        }
        if stopped_after_read {
            scan_truncated = true;
            break;
        }

        let Some(next_cur) = page.next_cursor else {
            scan_truncated = true;
            hit_byte_cap = page.page_truncated;
            break;
        };
        if prev_cursor.as_deref() == Some(next_cur.as_str()) {
            scan_truncated = true;
            hit_byte_cap = true;
            break;
        }
        prev_cursor = Some(next_cur);
    }

    let disposition = if opened_available {
        CandidateDisposition::Inspected {
            bytes_capped: hit_byte_cap,
        }
    } else {
        CandidateDisposition::Unavailable
    };
    disposition.apply(cov);

    if seen_terms_mask == required_mask {
        let effective_scan_truncated =
            if transcript_status == TranscriptStatus::TranscriptUnavailable {
                false
            } else {
                scan_truncated
            };
        let effective_matched_turns =
            if transcript_status == TranscriptStatus::TranscriptUnavailable {
                0
            } else {
                matched_turn_count
            };
        let effective_first_seq = if effective_matched_turns == 0 {
            None
        } else {
            first_match_seq
        };
        let effective_snippet = if !include_snippets {
            None
        } else if effective_matched_turns > 0 {
            turn_snippet
        } else {
            metadata_snippet
        };

        hits.push(TextSearchHit {
            session: candidate,
            title: resolved_title,
            transcript_status,
            matched_turn_count: effective_matched_turns,
            first_match_seq: effective_first_seq,
            snippet: effective_snippet,
            scan_truncated: effective_scan_truncated,
        });
    }
}

fn eval_field_match(
    raw: &str,
    folded_terms: &[String],
    want_snippet: bool,
    mask_out: &mut u8,
    snippet_out: &mut Option<String>,
) {
    if raw.is_empty() {
        return;
    }
    if want_snippet && snippet_out.is_none() {
        let (nfc, folded) = normalize_with_nfc_pair(raw);
        let mut first_hit: Option<(usize, &str)> = None;
        for (idx, term) in folded_terms.iter().enumerate() {
            if let Some(pos) = folded.find(term.as_str()) {
                *mask_out |= 1_u8 << idx;
                if first_hit.is_none_or(|(best_pos, _)| pos < best_pos) {
                    first_hit = Some((pos, term.as_str()));
                }
            }
        }
        if let Some((pos, needle)) = first_hit {
            *snippet_out = extract_centered_snippet(&nfc, &folded, pos, needle);
        }
    } else {
        let folded = normalize_for_match(raw);
        for (idx, term) in folded_terms.iter().enumerate() {
            if folded.contains(term.as_str()) {
                *mask_out |= 1_u8 << idx;
            }
        }
    }
}

fn inspect_transcript_item(
    item: &TranscriptItem,
    folded_terms: &[String],
    include_tool_payloads: bool,
    want_snippet: bool,
    mask_out: &mut u8,
    snippet_out: &mut Option<String>,
) {
    match item {
        TranscriptItem::User { text, .. } | TranscriptItem::Assistant { text, .. } => {
            eval_field_match(text, folded_terms, want_snippet, mask_out, snippet_out);
        }
        TranscriptItem::Reasoning {
            summary_text: Some(summary),
            ..
        } => {
            eval_field_match(summary, folded_terms, want_snippet, mask_out, snippet_out);
        }
        TranscriptItem::ToolCall {
            tool_name,
            arguments_preview,
            ..
        } => {
            eval_field_match(tool_name, folded_terms, want_snippet, mask_out, snippet_out);
            if include_tool_payloads {
                if let Some(args) = arguments_preview {
                    eval_field_match(
                        args,
                        folded_terms,
                        want_snippet && snippet_out.is_none(),
                        mask_out,
                        snippet_out,
                    );
                }
            }
        }
        TranscriptItem::ToolResult {
            tool_name,
            output_preview,
            ..
        } => {
            if include_tool_payloads {
                if let Some(name) = tool_name {
                    eval_field_match(name, folded_terms, want_snippet, mask_out, snippet_out);
                }
                if let Some(out) = output_preview {
                    eval_field_match(
                        out,
                        folded_terms,
                        want_snippet && snippet_out.is_none(),
                        mask_out,
                        snippet_out,
                    );
                }
            }
        }
        TranscriptItem::Reasoning {
            summary_text: None, ..
        }
        | TranscriptItem::SystemEvent { .. } => {}
    }
}

const fn item_has_searched_truncation(item: &TranscriptItem, include_tool_payloads: bool) -> bool {
    match item {
        TranscriptItem::User {
            content_truncated, ..
        }
        | TranscriptItem::Assistant {
            content_truncated, ..
        }
        | TranscriptItem::Reasoning {
            summary_text: Some(_),
            content_truncated,
            ..
        } => *content_truncated,
        TranscriptItem::ToolCall {
            content_truncated, ..
        }
        | TranscriptItem::ToolResult {
            content_truncated, ..
        } => include_tool_payloads && *content_truncated,
        TranscriptItem::Reasoning {
            summary_text: None, ..
        }
        | TranscriptItem::SystemEvent { .. } => false,
    }
}

fn merge_page_warnings(
    page_warnings: &[TranscriptWarning],
    page_warnings_truncated: bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) {
    for w in page_warnings {
        push_warning(warnings, warnings_truncated, w.driver, w.code, &w.message);
    }
    if page_warnings_truncated {
        *warnings_truncated = true;
    }
}

fn record_transcript_open_error(
    driver: &'static str,
    err: &TranscriptError,
    cov: &mut HarnessSearchCoverage,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) {
    match err {
        TranscriptError::UnsafeSource { .. } => {
            cov.store_status = SearchStoreStatus::SourceRefused;
            push_warning(
                warnings,
                warnings_truncated,
                driver,
                TranscriptWarningCode::SourceRefusedUnsafe,
                "refused symlinked or non-regular session transcript source",
            );
        }
        TranscriptError::SourceChangedDuringRead { .. } => {
            push_warning(
                warnings,
                warnings_truncated,
                driver,
                TranscriptWarningCode::SourceChangedDuringRead,
                "session transcript source changed during read",
            );
        }
        TranscriptError::Io { .. } | TranscriptError::Sqlite { .. } => {
            if cov.inspected_sessions == 0 && cov.store_status == SearchStoreStatus::Ok {
                cov.store_status = SearchStoreStatus::SourceUnreadable;
            }
            push_warning(
                warnings,
                warnings_truncated,
                driver,
                TranscriptWarningCode::SourceUnreadable,
                "session transcript source unreadable",
            );
        }
        TranscriptError::InvalidRequest(_)
        | TranscriptError::InvalidCursor(_)
        | TranscriptError::SessionNotFound { .. } => {}
    }
}
