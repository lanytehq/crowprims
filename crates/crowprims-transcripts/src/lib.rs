//! Opt-in, stateless, read-only session transcript pagination and text search
//! (`crowprims-transcripts`).
//!
//! Per `DDR-0004`, this crate depends one-way on `crowprims-sessions` and
//! `crowprims-store`, writes zero persisted indexes or sidecars, and enforces
//! strict per-harness file, table, and key allowlists.

mod case_folding_table;
mod cursor;
mod drivers;
mod fs_pinned;
mod jsonl;
pub mod scrub;
mod search;
pub mod unicode_match;

pub use search::{
    search_text, CwdFilter, CwdFilterMode, HarnessSearchCoverage, MatchMode, SearchStoreStatus,
    SessionLivenessFilter, TextSearchHit, TextSearchLimits, TextSearchMode, TextSearchReport,
    TextSearchRequest, TextSearchRoot, DEFAULT_SEARCH_MAX_BYTES_PER_SESSION,
    DEFAULT_SEARCH_MAX_CANDIDATES, DEFAULT_SEARCH_MAX_ELAPSED_MS, DEFAULT_SEARCH_MAX_RESULTS,
    DEFAULT_SEARCH_MAX_SESSIONS_INSPECTED, DEFAULT_SEARCH_MAX_TOTAL_SCAN_BYTES,
    HARD_SEARCH_MAX_CANDIDATES, HARD_SEARCH_MAX_ELAPSED_MS, HARD_SEARCH_MAX_RESULTS,
    HARD_SEARCH_MAX_SESSIONS_INSPECTED, HARD_SEARCH_MAX_TOTAL_SCAN_BYTES, MAX_QUERY_TERMS,
    MAX_QUERY_TERM_BYTES, SESSION_TEXT_SEARCH_REPORT_CONTRACT,
};
pub use unicode_match::{
    normalize_for_match, simple_case_fold, CASE_FOLDING_18_0_0_SHA256, CASE_FOLD_MODE,
    MAX_SNIPPET_SCALARS, UNICODE_VERSION,
};

use crate::cursor::decode_and_validate_cursor;
use crate::scrub::{clamp_non_empty_identifier, clamp_optional_identifier, truncate_utf8_bytes};
use crowprims_sessions::{Harness, SessionRecord, MAX_SESSION_ID_CHARS, MAX_WARNING_CHARS};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// JSON Schema contract identifier for paginated transcript pages.
pub const SESSION_TRANSCRIPT_PAGE_CONTRACT: &str = "crowprims/session-transcript-page/v0";

/// IEEE-754 `MAX_SAFE_INTEGER` (`2^53 - 1`), the hard ceiling for `seq` and `target_seq`.
pub const MAX_SAFE_SEQ: u64 = 9_007_199_254_740_991;
/// Maximum primary position (`2^41 - 1`) before shifting left by 12 sub-item bits.
pub const MAX_PRIMARY_POS: u64 = 2_199_023_255_551;
/// Maximum sub-items emitted for a single line or message (`0..4096`).
pub const MAX_SUB_ITEMS_PER_RECORD: u64 = 4096;

/// Default maximum items per transcript page.
pub const DEFAULT_MAX_ITEMS: usize = 100;
/// Hard ceiling on items per transcript page.
pub const HARD_MAX_ITEMS: usize = 500;
/// Default maximum UTF-8 bytes per item text field (`32 KiB`).
pub const DEFAULT_MAX_ITEM_TEXT_BYTES: usize = 32_768;
/// Hard ceiling on UTF-8 bytes per item text field (`256 KiB`).
pub const HARD_MAX_ITEM_TEXT_BYTES: usize = 262_144;
/// Default maximum approximate serialized page bytes (`512 KiB`).
pub const DEFAULT_MAX_PAGE_BYTES: usize = 524_288;
/// Hard ceiling on approximate serialized page bytes (`4 MiB`).
pub const HARD_MAX_PAGE_BYTES: usize = 4_194_304;
/// Default maximum source bytes scanned per page request (`16 MiB`).
pub const DEFAULT_MAX_SOURCE_SCAN_BYTES: usize = 16_777_216;
/// Hard ceiling on source bytes scanned per page request (`128 MiB`).
pub const HARD_MAX_SOURCE_SCAN_BYTES: usize = 134_217_728;
/// Maximum length of an opaque cursor string.
pub const MAX_CURSOR_CHARS: usize = 2048;
/// Maximum number of warnings retained on a single page response.
pub const MAX_PAGE_WARNINGS: usize = 64;
/// Maximum Unicode scalar values in a scrubbed session title.
pub const MAX_TITLE_SCALARS: usize = 256;

/// Admitted root passed to [`read_transcript_page`]: never a direct transcript
/// file path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptRoot {
    /// Standard user home directory containing harness subdirectories
    /// (`.gemini/antigravity-cli`, `.local/share/opencode/opencode.db`, `.grok`,
    /// `.claude/projects`, `.codex/sessions`).
    Home(PathBuf),
    /// Direct harness store root (`DDR-0002` `source_roots` semantics, e.g.
    /// `~/.gemini/antigravity-cli`, `~/.local/share/opencode/opencode.db`,
    /// `~/.grok/agent-host`, `~/.grok/sessions`, `~/.claude/projects`, or
    /// `~/.codex/sessions`).
    SourceRoot(PathBuf),
}

/// Pagination mode for [`TranscriptPageRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageMode {
    /// Forward pagination from session start (`after_cursor: None`) or resuming
    /// strictly after `after_cursor`.
    Forward {
        /// Optional opaque continuation cursor from a prior page.
        after_cursor: Option<String>,
    },
    /// Incremental live-follow continuation strictly after `cursor`.
    After {
        /// Opaque continuation cursor from a prior page.
        cursor: String,
    },
    /// Centered window around `target_seq` (`0 <= target_seq <= 2^53 - 1`).
    Around {
        /// Target sequence identifier to center around.
        target_seq: u64,
    },
    /// Most recent `last_n` items from the end of the session.
    Tail {
        /// Requested tail item count (`1..=500`).
        last_n: usize,
    },
}

impl Default for PageMode {
    fn default() -> Self {
        Self::Forward { after_cursor: None }
    }
}

/// Resource bounds for a single [`read_transcript_page`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptLimits {
    /// Maximum items returned in one page (`1..=500`, default `100`).
    pub max_items: usize,
    /// Maximum UTF-8 bytes per item text/preview field (`1..=262_144`, default `32_768`).
    pub max_item_text_bytes: usize,
    /// Maximum approximate serialized page bytes (`512..=4_194_304`, default `524_288`).
    pub max_page_bytes: usize,
    /// Maximum source bytes scanned (`1024..=134_217_728`, default `16_777_216`).
    pub max_source_scan_bytes: usize,
}

impl Default for TranscriptLimits {
    fn default() -> Self {
        Self {
            max_items: DEFAULT_MAX_ITEMS,
            max_item_text_bytes: DEFAULT_MAX_ITEM_TEXT_BYTES,
            max_page_bytes: DEFAULT_MAX_PAGE_BYTES,
            max_source_scan_bytes: DEFAULT_MAX_SOURCE_SCAN_BYTES,
        }
    }
}

impl TranscriptLimits {
    fn validate(self) -> Result<(), TranscriptError> {
        if self.max_items == 0 || self.max_items > HARD_MAX_ITEMS {
            return Err(TranscriptError::InvalidRequest(
                "max_items must be between 1 and 500",
            ));
        }
        if self.max_item_text_bytes == 0 || self.max_item_text_bytes > HARD_MAX_ITEM_TEXT_BYTES {
            return Err(TranscriptError::InvalidRequest(
                "max_item_text_bytes must be between 1 and 262144",
            ));
        }
        if self.max_page_bytes < 512 || self.max_page_bytes > HARD_MAX_PAGE_BYTES {
            return Err(TranscriptError::InvalidRequest(
                "max_page_bytes must be between 512 and 4194304",
            ));
        }
        if self.max_source_scan_bytes < 1024
            || self.max_source_scan_bytes > HARD_MAX_SOURCE_SCAN_BYTES
        {
            return Err(TranscriptError::InvalidRequest(
                "max_source_scan_bytes must be between 1024 and 134217728",
            ));
        }
        Ok(())
    }
}

/// Request to read one normalized transcript page for `(root, harness, session_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptPageRequest {
    /// Admitted home directory or harness store root.
    pub root: TranscriptRoot,
    /// Target harness.
    pub harness: Harness,
    /// Validated session identifier.
    pub session_id: String,
    /// Pagination mode.
    pub mode: PageMode,
    /// Per-call resource limits.
    pub limits: TranscriptLimits,
}

impl TranscriptPageRequest {
    /// Construct a forward page request rooted at a user `home` directory.
    #[must_use]
    pub fn from_home(home: PathBuf, harness: Harness, session_id: impl Into<String>) -> Self {
        Self {
            root: TranscriptRoot::Home(home),
            harness,
            session_id: session_id.into(),
            mode: PageMode::default(),
            limits: TranscriptLimits::default(),
        }
    }

    /// Construct a forward page request rooted at a direct harness `source_root`.
    #[must_use]
    pub fn from_source_root(
        source_root: PathBuf,
        harness: Harness,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            root: TranscriptRoot::SourceRoot(source_root),
            harness,
            session_id: session_id.into(),
            mode: PageMode::default(),
            limits: TranscriptLimits::default(),
        }
    }
}

/// Outcome status of a [`TranscriptPage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptStatus {
    /// Supported transcript store was read.
    Available,
    /// Session metadata exists without a present or supported transcript representation.
    TranscriptUnavailable,
    /// Supplied continuation cursor no longer resolves monotonically.
    StaleCursor,
}

/// Closed normalized conversation item union (`crowprims/session-transcript-page/v0`).
///
/// Turn body fields (`text`, `summary_text`, `arguments_preview`, `output_preview`,
/// `detail`) contain untrusted store text and must never be rendered as raw HTML
/// or unescaped terminal control sequences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TranscriptItem {
    /// Human / user prompt turn.
    User {
        /// Unique strictly increasing sequence identifier (`<= 2^53 - 1`).
        seq: u64,
        /// Optional RFC 3339 item timestamp.
        timestamp: Option<String>,
        /// Untrusted user turn text bounded by `max_item_text_bytes`.
        text: String,
        /// True when `text` was truncated by `max_item_text_bytes` or the store.
        content_truncated: bool,
    },
    /// Assistant response turn.
    Assistant {
        /// Unique strictly increasing sequence identifier (`<= 2^53 - 1`).
        seq: u64,
        /// Optional RFC 3339 item timestamp.
        timestamp: Option<String>,
        /// Untrusted assistant turn text bounded by `max_item_text_bytes`.
        text: String,
        /// Optional model identifier (`<= 256` scalars).
        model: Option<String>,
        /// True when `text` was truncated by `max_item_text_bytes` or the store.
        content_truncated: bool,
    },
    /// Visible or redacted reasoning / thinking block.
    Reasoning {
        /// Unique strictly increasing sequence identifier (`<= 2^53 - 1`).
        seq: u64,
        /// Optional RFC 3339 item timestamp.
        timestamp: Option<String>,
        /// Untrusted visible reasoning summary, or `None` when opaque/encrypted.
        summary_text: Option<String>,
        /// True when reasoning content is encrypted or redacted.
        redacted: bool,
        /// True when `summary_text` was truncated (always `false` when `summary_text` is `None`).
        content_truncated: bool,
    },
    /// Tool invocation block.
    ToolCall {
        /// Unique strictly increasing sequence identifier (`<= 2^53 - 1`).
        seq: u64,
        /// Optional RFC 3339 item timestamp.
        timestamp: Option<String>,
        /// Tool name (`1..=256` scalars).
        tool_name: String,
        /// Optional tool call identifier (`<= 256` scalars).
        call_id: Option<String>,
        /// Optional untrusted argument preview bounded by `max_item_text_bytes`.
        arguments_preview: Option<String>,
        /// True when `arguments_preview` was truncated (always `false` when `None`).
        content_truncated: bool,
    },
    /// Tool execution output block.
    ToolResult {
        /// Unique strictly increasing sequence identifier (`<= 2^53 - 1`).
        seq: u64,
        /// Optional RFC 3339 item timestamp.
        timestamp: Option<String>,
        /// Optional tool name (`<= 256` scalars).
        tool_name: Option<String>,
        /// Optional tool call identifier (`<= 256` scalars).
        call_id: Option<String>,
        /// Optional error indicator reported by the store.
        is_error: Option<bool>,
        /// Optional untrusted output preview bounded by `max_item_text_bytes`.
        output_preview: Option<String>,
        /// True when `output_preview` was truncated (always `false` when `None`).
        content_truncated: bool,
    },
    /// Non-prompt lifecycle event marker (raw system prompt scaffolding is excluded).
    SystemEvent {
        /// Unique strictly increasing sequence identifier (`<= 2^53 - 1`).
        seq: u64,
        /// Optional RFC 3339 item timestamp.
        timestamp: Option<String>,
        /// Lifecycle event kind (`1..=128` scalars).
        event_kind: String,
        /// Optional untrusted lifecycle event detail bounded by `max_item_text_bytes`.
        detail: Option<String>,
        /// True when `detail` was truncated (always `false` when `None`).
        content_truncated: bool,
    },
}

impl TranscriptItem {
    /// Return this item's sequence identifier (`0 <= seq <= 2^53 - 1`).
    #[must_use]
    pub const fn seq(&self) -> u64 {
        match self {
            Self::User { seq, .. }
            | Self::Assistant { seq, .. }
            | Self::Reasoning { seq, .. }
            | Self::ToolCall { seq, .. }
            | Self::ToolResult { seq, .. }
            | Self::SystemEvent { seq, .. } => *seq,
        }
    }
}

/// Warning codes emitted on [`TranscriptPage::warnings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptWarningCode {
    /// Expected optional store file was missing.
    SourceMissing,
    /// Store metadata or optional resource could not be read cleanly.
    SourceUnreadable,
    /// Store mutated concurrently during read.
    SourceChangedDuringRead,
    /// Store enumeration stopped partially.
    SourcePartiallyEnumerated,
    /// Record had an invalid timestamp that was omitted.
    RecordExcludedInvalidTimestamp,
    /// Symlinked or non-regular optional file was refused.
    SourceRefusedUnsafe,
    /// Malformed item or oversized line was skipped.
    MalformedItemSkipped,
    /// Single line or message exceeded `4096` sub-items and was truncated.
    LineItemsTruncated,
}

/// Content-free operational warning attached to a [`TranscriptPage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TranscriptWarning {
    /// Driver identifier emitting the warning.
    pub driver: &'static str,
    /// Closed warning classification code.
    pub code: TranscriptWarningCode,
    /// Content-free diagnostic message (`1..=8192` scalars).
    pub message: String,
}

/// Bounded normalized transcript page (`crowprims/session-transcript-page/v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TranscriptPage {
    /// Wire contract constant (`"crowprims/session-transcript-page/v0"`).
    pub contract: &'static str,
    /// Content-free session record matching `crowprims/session-record/v0`.
    pub session: SessionRecord,
    /// Optional single-line scrubbed session title (`<= 256` scalars).
    pub title: Option<String>,
    /// Availability / cursor outcome status.
    pub transcript_status: TranscriptStatus,
    /// Normalized conversation items in ascending `seq` order.
    pub items: Vec<TranscriptItem>,
    /// True when item count, page byte, 4096-sub-item, or scan byte bounds clipped this page.
    pub page_truncated: bool,
    /// True when additional items exist in the traversal direction (or earlier history before `Tail`).
    pub has_more: bool,
    /// Opaque path-free continuation cursor bound to `(driver, session_id)`.
    pub next_cursor: Option<String>,
    /// For `Around` requests, whether `target_seq` matched an exact item (`None` otherwise).
    pub target_seq_matched: Option<bool>,
    /// Content-free warnings collected while reading the page.
    pub warnings: Vec<TranscriptWarning>,
    /// True when `warnings` reached [`MAX_PAGE_WARNINGS`].
    pub warnings_truncated: bool,
    /// RFC 3339 UTC timestamp when the page was observed.
    pub observed_at: String,
}

impl TranscriptPage {
    pub(crate) fn unavailable(
        session: SessionRecord,
        title: Option<String>,
        warnings: Vec<TranscriptWarning>,
        warnings_truncated: bool,
    ) -> Self {
        Self {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session,
            title,
            transcript_status: TranscriptStatus::TranscriptUnavailable,
            items: Vec::new(),
            page_truncated: false,
            has_more: false,
            next_cursor: None,
            target_seq_matched: None,
            warnings,
            warnings_truncated,
            observed_at: now_rfc3339(),
        }
    }

    pub(crate) fn stale_cursor(
        session: SessionRecord,
        title: Option<String>,
        warnings: Vec<TranscriptWarning>,
        warnings_truncated: bool,
    ) -> Self {
        Self {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session,
            title,
            transcript_status: TranscriptStatus::StaleCursor,
            items: Vec::new(),
            page_truncated: false,
            has_more: false,
            next_cursor: None,
            target_seq_matched: None,
            warnings,
            warnings_truncated,
            observed_at: now_rfc3339(),
        }
    }
}

/// Errors returned by [`read_transcript_page`].
#[derive(Debug, thiserror::Error)]
pub enum TranscriptError {
    /// Request parameters failed validation before store access.
    #[error("invalid transcript request: {0}")]
    InvalidRequest(&'static str),
    /// Supplied cursor failed structural, range, driver, or session binding validation.
    #[error("invalid transcript cursor: {0}")]
    InvalidCursor(&'static str),
    /// Target session does not exist in the admitted harness store.
    #[error("session not found for harness {}: {session_id}", harness.as_str())]
    SessionNotFound {
        /// Requested harness.
        harness: Harness,
        /// Requested session identifier.
        session_id: String,
    },
    /// Symlinked, reparse-point, or non-regular path was refused.
    #[error("refusing unsafe transcript source at {path}")]
    UnsafeSource {
        /// Refused path.
        path: PathBuf,
    },
    /// Store file disappeared or mutated incompatibly during read.
    #[error("transcript source changed during read at {path}")]
    SourceChangedDuringRead {
        /// Mutated path.
        path: PathBuf,
    },
    /// Underlying filesystem I/O error.
    #[error("I/O error reading transcript source at {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Underlying `SQLite` error.
    #[error("SQLite error reading transcript source at {path}: {source}")]
    Sqlite {
        /// Database path.
        path: PathBuf,
        /// `rusqlite` error.
        #[source]
        source: rusqlite::Error,
    },
}

impl From<crowprims_store::StoreError> for TranscriptError {
    fn from(err: crowprims_store::StoreError) -> Self {
        match err {
            crowprims_store::StoreError::Io { path, source } => Self::Io { path, source },
            crowprims_store::StoreError::Sqlite { path, source } => Self::Sqlite { path, source },
            crowprims_store::StoreError::UnsafeSource { path } => Self::UnsafeSource { path },
            crowprims_store::StoreError::SourceChangedDuringRead { path } => {
                Self::SourceChangedDuringRead { path }
            }
        }
    }
}

pub(crate) struct PageStop<'a> {
    pub(crate) cancellation: &'a crowprims_sessions::Cancellation,
    pub(crate) deadline: Option<std::time::Instant>,
}

impl PageStop<'_> {
    pub(crate) fn should_stop(&self) -> bool {
        self.cancellation.is_cancelled()
            || self
                .deadline
                .is_some_and(|dl| std::time::Instant::now() >= dl)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct PageReadStats {
    pub(crate) scanned_source_bytes: usize,
    pub(crate) budget_exhausted: bool,
    pub(crate) stopped_by_caller: bool,
}

/// Read one normalized, bounded transcript page for `(root, harness, session_id)`.
///
/// # Errors
///
/// Returns [`TranscriptError::InvalidRequest`] or [`TranscriptError::InvalidCursor`]
/// on invalid caller inputs before seeking, [`TranscriptError::UnsafeSource`] if any
/// store root, intermediate directory, leaf file, or `SQLite` sidecar is a symlink
/// or non-regular file, [`TranscriptError::SessionNotFound`] when the session does
/// not exist in the admitted store, or [`TranscriptError::Io`] /
/// [`TranscriptError::Sqlite`] on underlying store read failures.
pub fn read_transcript_page(
    request: &TranscriptPageRequest,
) -> Result<TranscriptPage, TranscriptError> {
    let mut stats = PageReadStats::default();
    read_transcript_page_with_stats(request, None, &mut stats)
}

pub(crate) fn read_transcript_page_with_stats(
    request: &TranscriptPageRequest,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    request.limits.validate()?;
    // OpenCode session IDs may contain `:` or `-`/`_`; path-segment harnesses forbid `:`.
    let forbid_colon = request.harness != Harness::OpenCode;
    if !crowprims_store::is_safe_session_segment(
        &request.session_id,
        MAX_SESSION_ID_CHARS,
        forbid_colon,
    ) {
        return Err(TranscriptError::InvalidRequest(
            "session_id is empty, oversized, or contains forbidden path/control characters",
        ));
    }

    let validated_cursor = match &request.mode {
        PageMode::Forward {
            after_cursor: Some(raw),
        }
        | PageMode::After { cursor: raw } => Some(decode_and_validate_cursor(
            raw,
            request.harness,
            &request.session_id,
        )?),
        PageMode::Forward { after_cursor: None } => None,
        PageMode::Around { target_seq } => {
            if *target_seq > MAX_SAFE_SEQ {
                return Err(TranscriptError::InvalidRequest(
                    "target_seq exceeds IEEE-754 safe integer maximum (2^53 - 1)",
                ));
            }
            None
        }
        PageMode::Tail { last_n } => {
            if *last_n == 0 || *last_n > HARD_MAX_ITEMS {
                return Err(TranscriptError::InvalidRequest(
                    "tail last_n must be between 1 and 500",
                ));
            }
            None
        }
    };

    drivers::dispatch_read_page(request, validated_cursor.as_ref(), stop, stats, None)
}

pub(crate) fn read_transcript_page_with_agy_batch(
    request: &TranscriptPageRequest,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
    agy_batch: Option<&drivers::agy::AgySummaryBatch>,
) -> Result<TranscriptPage, TranscriptError> {
    request.limits.validate()?;
    let forbid_colon = request.harness != Harness::OpenCode;
    if !crowprims_store::is_safe_session_segment(
        &request.session_id,
        MAX_SESSION_ID_CHARS,
        forbid_colon,
    ) {
        return Err(TranscriptError::InvalidRequest(
            "session_id is empty, oversized, or contains forbidden path/control characters",
        ));
    }

    let validated_cursor = match &request.mode {
        PageMode::Forward {
            after_cursor: Some(raw),
        }
        | PageMode::After { cursor: raw } => Some(decode_and_validate_cursor(
            raw,
            request.harness,
            &request.session_id,
        )?),
        PageMode::Forward { after_cursor: None } => None,
        PageMode::Around { target_seq } => {
            if *target_seq > MAX_SAFE_SEQ {
                return Err(TranscriptError::InvalidRequest(
                    "target_seq exceeds IEEE-754 safe integer maximum (2^53 - 1)",
                ));
            }
            None
        }
        PageMode::Tail { last_n } => {
            if *last_n == 0 || *last_n > HARD_MAX_ITEMS {
                return Err(TranscriptError::InvalidRequest(
                    "tail last_n must be between 1 and 500",
                ));
            }
            None
        }
    };

    drivers::dispatch_read_page(request, validated_cursor.as_ref(), stop, stats, agy_batch)
}

pub(crate) const fn encode_seq(primary_pos: u64, sub_item_ordinal: u64) -> Option<u64> {
    if primary_pos > MAX_PRIMARY_POS || sub_item_ordinal >= MAX_SUB_ITEMS_PER_RECORD {
        return None;
    }
    let seq = (primary_pos << 12) | sub_item_ordinal;
    if seq > MAX_SAFE_SEQ {
        return None;
    }
    Some(seq)
}

pub(crate) enum RawTurnBlock {
    User {
        timestamp: Option<String>,
        text: String,
        pre_truncated: bool,
    },
    Assistant {
        timestamp: Option<String>,
        text: String,
        model: Option<String>,
        pre_truncated: bool,
    },
    Reasoning {
        timestamp: Option<String>,
        summary_text: Option<String>,
        redacted: bool,
        pre_truncated: bool,
    },
    ToolCall {
        timestamp: Option<String>,
        tool_name: String,
        call_id: Option<String>,
        arguments_preview: Option<String>,
        pre_truncated: bool,
    },
    ToolResult {
        timestamp: Option<String>,
        tool_name: Option<String>,
        call_id: Option<String>,
        is_error: Option<bool>,
        output_preview: Option<String>,
        pre_truncated: bool,
    },
    SystemEvent {
        timestamp: Option<String>,
        event_kind: String,
        detail: Option<String>,
        pre_truncated: bool,
    },
}

#[allow(clippy::too_many_lines)]
pub(crate) fn materialize_raw_block(
    block: RawTurnBlock,
    seq: u64,
    max_item_text_bytes: usize,
) -> TranscriptItem {
    let valid_ts = |ts: Option<String>| ts.filter(|s| parse_rfc3339_normalized(s).is_some());
    match block {
        RawTurnBlock::User {
            timestamp,
            text,
            pre_truncated,
        } => {
            let (bounded, cut) = truncate_utf8_bytes(&text, max_item_text_bytes);
            TranscriptItem::User {
                seq,
                timestamp: valid_ts(timestamp),
                text: bounded,
                content_truncated: pre_truncated || cut,
            }
        }
        RawTurnBlock::Assistant {
            timestamp,
            text,
            model,
            pre_truncated,
        } => {
            let (bounded, cut) = truncate_utf8_bytes(&text, max_item_text_bytes);
            TranscriptItem::Assistant {
                seq,
                timestamp: valid_ts(timestamp),
                text: bounded,
                model: clamp_optional_identifier(model.as_deref(), 256),
                content_truncated: pre_truncated || cut,
            }
        }
        RawTurnBlock::Reasoning {
            timestamp,
            summary_text,
            redacted,
            pre_truncated,
        } => match summary_text {
            Some(s) if !s.is_empty() => {
                let (bounded, cut) = truncate_utf8_bytes(&s, max_item_text_bytes);
                TranscriptItem::Reasoning {
                    seq,
                    timestamp: valid_ts(timestamp),
                    summary_text: Some(bounded),
                    redacted,
                    content_truncated: pre_truncated || cut,
                }
            }
            _ => TranscriptItem::Reasoning {
                seq,
                timestamp: valid_ts(timestamp),
                summary_text: None,
                redacted: true,
                content_truncated: false,
            },
        },
        RawTurnBlock::ToolCall {
            timestamp,
            tool_name,
            call_id,
            arguments_preview,
            pre_truncated,
        } => {
            let (preview, truncated) = match arguments_preview {
                Some(s) => {
                    let (b, cut) = truncate_utf8_bytes(&s, max_item_text_bytes);
                    (Some(b), pre_truncated || cut)
                }
                None => (None, false),
            };
            TranscriptItem::ToolCall {
                seq,
                timestamp: valid_ts(timestamp),
                tool_name: clamp_non_empty_identifier(&tool_name, 256, "unknown_tool"),
                call_id: clamp_optional_identifier(call_id.as_deref(), 256),
                arguments_preview: preview,
                content_truncated: truncated,
            }
        }
        RawTurnBlock::ToolResult {
            timestamp,
            tool_name,
            call_id,
            is_error,
            output_preview,
            pre_truncated,
        } => {
            let (preview, truncated) = match output_preview {
                Some(s) => {
                    let (b, cut) = truncate_utf8_bytes(&s, max_item_text_bytes);
                    (Some(b), pre_truncated || cut)
                }
                None => (None, false),
            };
            TranscriptItem::ToolResult {
                seq,
                timestamp: valid_ts(timestamp),
                tool_name: clamp_optional_identifier(tool_name.as_deref(), 256),
                call_id: clamp_optional_identifier(call_id.as_deref(), 256),
                is_error,
                output_preview: preview,
                content_truncated: truncated,
            }
        }
        RawTurnBlock::SystemEvent {
            timestamp,
            event_kind,
            detail,
            pre_truncated,
        } => {
            let (bounded_detail, truncated) = match detail {
                Some(s) if !s.is_empty() => {
                    let (b, cut) = truncate_utf8_bytes(&s, max_item_text_bytes);
                    (Some(b), pre_truncated || cut)
                }
                _ => (None, false),
            };
            TranscriptItem::SystemEvent {
                seq,
                timestamp: valid_ts(timestamp),
                event_kind: clamp_non_empty_identifier(&event_kind, 128, "event"),
                detail: bounded_detail,
                content_truncated: truncated,
            }
        }
    }
}

pub(crate) fn estimate_item_json_bytes(item: &TranscriptItem) -> usize {
    serde_json::to_vec(item).map_or(128, |v| v.len() + 2)
}

pub(crate) fn select_around_window<T, F>(
    all: &[T],
    target_seq: u64,
    limits: TranscriptLimits,
    get_item: F,
) -> (Vec<T>, bool, bool, bool)
where
    T: Clone,
    F: Fn(&T) -> &TranscriptItem,
{
    if all.is_empty() {
        return (Vec::new(), false, false, false);
    }
    let mut center_idx = 0_usize;
    let mut exact = false;
    let mut best_dist = u64::MAX;
    for (idx, entry) in all.iter().enumerate() {
        let seq = get_item(entry).seq();
        if seq == target_seq {
            center_idx = idx;
            exact = true;
            break;
        }
        let dist = seq.abs_diff(target_seq);
        if dist < best_dist {
            best_dist = dist;
            center_idx = idx;
        }
    }

    // Center the byte and item-count budget on `center_idx` first, then expand
    // outward alternating older and newer neighbors so `max_page_bytes` never
    // discards the target item in favor of older prefix items.
    let mut page_bytes: usize = 256;
    let center_bytes = estimate_item_json_bytes(get_item(&all[center_idx]));
    if page_bytes.saturating_add(center_bytes) > limits.max_page_bytes {
        return (Vec::new(), exact, true, true);
    }
    page_bytes += center_bytes;

    let mut left = center_idx;
    let mut right = center_idx;
    let mut window_clipped = false;
    let mut can_go_left = left > 0;
    let mut can_go_right = right + 1 < all.len();

    while (right - left + 1) < limits.max_items && (can_go_left || can_go_right) {
        let mut progressed = false;
        if can_go_left {
            let cand = left - 1;
            let b = estimate_item_json_bytes(get_item(&all[cand]));
            if page_bytes.saturating_add(b) <= limits.max_page_bytes {
                page_bytes += b;
                left = cand;
                can_go_left = left > 0;
                progressed = true;
            } else {
                can_go_left = false;
                window_clipped = true;
            }
        }
        if (right - left + 1) >= limits.max_items {
            break;
        }
        if can_go_right {
            let cand = right + 1;
            let b = estimate_item_json_bytes(get_item(&all[cand]));
            if page_bytes.saturating_add(b) <= limits.max_page_bytes {
                page_bytes += b;
                right = cand;
                can_go_right = right + 1 < all.len();
                progressed = true;
            } else {
                can_go_right = false;
                window_clipped = true;
            }
        }
        if !progressed {
            break;
        }
    }

    if left > 0 || right + 1 < all.len() {
        window_clipped = true;
    }
    let selected = all[left..=right].to_vec();
    let has_more_after = right + 1 < all.len();
    (selected, exact, window_clipped, has_more_after)
}

pub(crate) fn push_warning(
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    driver: &'static str,
    code: TranscriptWarningCode,
    message: &str,
) {
    if warnings.len() >= MAX_PAGE_WARNINGS {
        *warnings_truncated = true;
        return;
    }
    let clean = scrub::scrub_display_text(message, MAX_WARNING_CHARS);
    let msg = if clean.is_empty() {
        "transcript warning".to_owned()
    } else {
        clean
    };
    warnings.push(TranscriptWarning {
        driver,
        code,
        message: msg,
    });
}

pub(crate) fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

pub(crate) fn parse_rfc3339_normalized(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    OffsetDateTime::parse(trimmed, &Rfc3339)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
}

pub(crate) fn epoch_ms_to_rfc3339(ms: i64) -> Option<String> {
    let nanos = i128::from(ms).checked_mul(1_000_000)?;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
}

pub(crate) fn system_time_to_rfc3339(st: std::time::SystemTime) -> Option<String> {
    OffsetDateTime::from(st).format(&Rfc3339).ok()
}

/// Hook function type used by internal concurrent-ancestor-replacement tests.
#[doc(hidden)]
pub type PostAdmitHook = Box<dyn Fn(&Path) + Send + Sync>;

static TEST_POST_ADMIT_HOOK: std::sync::Mutex<Option<PostAdmitHook>> = std::sync::Mutex::new(None);
static TEST_PRE_SQLITE_OPEN_HOOK: std::sync::Mutex<Option<PostAdmitHook>> =
    std::sync::Mutex::new(None);

/// Install or clear an internal test hook invoked immediately after ancestor
/// directory admission and immediately before leaf file / `SQLite` opening, used
/// by integration tests to simulate concurrent ancestor directory replacement.
#[doc(hidden)]
pub fn set_test_post_admit_hook(hook: Option<PostAdmitHook>) {
    let mut slot = TEST_POST_ADMIT_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = hook;
}

/// Install or clear an internal test hook invoked immediately after pre-open
/// directory/sidecar verification and before `SQLite` connection opening.
#[doc(hidden)]
pub fn set_test_pre_sqlite_open_hook(hook: Option<PostAdmitHook>) {
    let mut slot = TEST_PRE_SQLITE_OPEN_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = hook;
}

pub(crate) fn run_post_admit_hook(target: &Path) {
    let slot = TEST_POST_ADMIT_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(ref hook) = *slot {
        hook(target);
    }
}

pub(crate) fn run_pre_sqlite_open_hook(target: &Path) {
    let slot = TEST_PRE_SQLITE_OPEN_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(ref hook) = *slot {
        hook(target);
    }
}
