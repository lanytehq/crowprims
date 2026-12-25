//! Agy transcript reader (`agy-sqlite-v1`).
//!
//! Strict `DDR-0004` allowlist:
//! - Opens **only** `conversation_summaries.db` (top-level row lookup + `title`)
//!   and `brain/<validated_id>/.system_generated/logs/transcript.jsonl` via
//!   directory-fd-bound `AdmittedDir` resolution.
//! - Never stats or opens `conversations/<id>.db`, `transcript_full.jsonl`,
//!   `antigravity-oauth-token-unified`, `daemon/*`, `history.jsonl`, or `settings.json`.

use crate::cursor::CursorPayload;
use crate::drivers::{
    build_session_record, is_not_found_err, json_value_to_preview, sanitize_working_directory,
    scrub_optional_title,
};
use crate::fs_pinned::AdmittedDir;
use crate::jsonl::{paginate_jsonl_file, JsonlToolPairing, ParsedJsonlLine};
use crate::scrub::decode_utf8_byte_prefix;
use crate::{
    now_rfc3339, parse_rfc3339_normalized, system_time_to_rfc3339, PageMode, PageReadStats,
    PageStop, RawTurnBlock, TranscriptError, TranscriptPage, TranscriptPageRequest, TranscriptRoot,
    TranscriptStatus, SESSION_TRANSCRIPT_PAGE_CONTRACT,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SourceKind};
use percent_encoding::percent_decode_str;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const DRIVER_ID: &str = "agy-sqlite-v1";
const MAX_SUMMARY_FIELD_BYTES: usize = 65_536;
const MIN_SQLITE_ROW_OVERHEAD: usize = 32;
const AGY_BATCH_CHUNK_SESSIONS: usize = 32;
/// All 25 Unicode `White_Space` scalar values matched by Rust `str::trim()`.
const UNICODE_WHITESPACE_CHARS: &str = "\t\n\x0B\x0C\r \u{0085}\u{00A0}\u{1680}\u{2000}\u{2001}\
\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200A}\u{2028}\u{2029}\
\u{202F}\u{205F}\u{3000}";
const SQL_LOOKUP_AGY_SUMMARY: &str = "SELECT COALESCE(length(CAST(title AS BLOB)), 0), \
            substr(CAST(title AS BLOB), 1, ?1), \
            COALESCE(length(CAST(workspace_uris AS BLOB)), 0), \
            substr(CAST(workspace_uris AS BLOB), 1, ?2), \
            COALESCE(length(CAST(last_modified_time AS BLOB)), 0), \
            substr(CAST(last_modified_time AS BLOB), 1, ?3), \
            typeof(nesting_depth), \
            CASE WHEN typeof(nesting_depth) = 'integer' THEN nesting_depth ELSE -1 END, \
            COALESCE(length(TRIM(CAST(COALESCE(parent_conversation_id, '') AS TEXT), ?5)), 0), \
            COALESCE(length(CAST(COALESCE(parent_conversation_id, '') AS BLOB)), 0) \
     FROM conversation_summaries \
     WHERE conversation_id = ?4 \
     LIMIT 1";
type AgySummaryRow = (
    usize,
    Option<Vec<u8>>,
    usize,
    Option<Vec<u8>>,
    usize,
    Option<Vec<u8>>,
    String,
    i64,
    usize,
    usize,
);

#[derive(Clone, Copy)]
enum TerminalAgyOpenError {
    UnsafeSource,
    SourceChangedDuringRead,
    IoOther,
    SqliteOther,
}

impl TerminalAgyOpenError {
    fn from_err(err: &TranscriptError) -> Option<(PathBuf, Self)> {
        match err {
            TranscriptError::UnsafeSource { path } => Some((path.clone(), Self::UnsafeSource)),
            TranscriptError::SourceChangedDuringRead { path } => {
                Some((path.clone(), Self::SourceChangedDuringRead))
            }
            TranscriptError::Io { path, .. } => Some((path.clone(), Self::IoOther)),
            TranscriptError::Sqlite { path, .. } => Some((path.clone(), Self::SqliteOther)),
            TranscriptError::InvalidRequest(_)
            | TranscriptError::InvalidCursor(_)
            | TranscriptError::SessionNotFound { .. } => None,
        }
    }

    fn to_transcript_error(self, path: &Path) -> TranscriptError {
        match self {
            Self::UnsafeSource => TranscriptError::UnsafeSource {
                path: path.to_path_buf(),
            },
            Self::SourceChangedDuringRead => TranscriptError::SourceChangedDuringRead {
                path: path.to_path_buf(),
            },
            Self::IoOther => TranscriptError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::other("Agy summary store unreadable"),
            },
            Self::SqliteOther => TranscriptError::Sqlite {
                path: path.to_path_buf(),
                source: rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
                    Some("Agy summary store unreadable".to_owned()),
                ),
            },
        }
    }
}

enum AgyCachedLookup {
    Present(AgySummaryRow),
    Missing,
    SqliteInterrupted,
    TerminalError {
        path: PathBuf,
        kind: TerminalAgyOpenError,
    },
}

struct AgyCachedEntry {
    lookup: AgyCachedLookup,
    precharged_bytes: usize,
}

enum AgyBatchState {
    Uninitialized,
    MissingStoreDir,
    MissingSummariesOrTable {
        store_dir: AdmittedDir,
    },
    TerminalError {
        path: PathBuf,
        kind: TerminalAgyOpenError,
    },
    Ready {
        store_dir: AdmittedDir,
        rows: HashMap<String, AgyCachedEntry>,
        pending_terminal_error: Option<(PathBuf, TerminalAgyOpenError)>,
        unreported_late_error: Option<(String, PathBuf, TerminalAgyOpenError)>,
    },
}

/// Bounded, short-lived per-`search_text` cache of read-only Agy
/// `conversation_summaries.db` rows (`<= 32` candidates per chunk, column
/// projections capped by `min(max_bytes_per_session, remaining_row_budget)`,
/// VDBE and cumulative row bytes bounded strictly by `remaining_total`,
/// immediately returning fetched chunk bytes for aggregate charging, polling
/// `PageStop` before and during fetch, and recording terminal errors so
/// refused/broken stores are never re-opened `N` times).
pub(crate) struct AgySummaryBatch {
    state: AgyBatchState,
}

impl AgySummaryBatch {
    pub(crate) const fn new() -> Self {
        Self {
            state: AgyBatchState::Uninitialized,
        }
    }

    pub(crate) fn peek_precharged_bytes(&self, session_id: &str) -> usize {
        if let AgyBatchState::Ready { ref rows, .. } = self.state {
            if let Some(entry) = rows.get(session_id) {
                return entry.precharged_bytes;
            }
        }
        0
    }

    pub(crate) fn take_precharged_bytes(&mut self, session_id: &str) -> usize {
        if let AgyBatchState::Ready { ref mut rows, .. } = self.state {
            if let Some(entry) = rows.get_mut(session_id) {
                return std::mem::take(&mut entry.precharged_bytes);
            }
        }
        0
    }

    pub(crate) fn evict_session(&mut self, session_id: &str) {
        if let AgyBatchState::Ready {
            ref mut rows,
            ref mut unreported_late_error,
            ..
        } = self.state
        {
            rows.remove(session_id);
            if unreported_late_error
                .as_ref()
                .is_some_and(|(sid, _, _)| sid == session_id)
            {
                *unreported_late_error = None;
            }
        }
    }

    pub(crate) fn take_unreported_terminal_error(&mut self) -> Option<TranscriptError> {
        if let AgyBatchState::Ready {
            ref mut unreported_late_error,
            ..
        } = self.state
        {
            return unreported_late_error
                .take()
                .map(|(_, path, kind)| kind.to_transcript_error(&path));
        }
        None
    }

    /// Ensure `current_session_id`'s summary metadata is cached (plus bounded
    /// lookahead drawn strictly from `remaining_total_bytes - current_session_budget`
    /// so lookahead rows never cannibalize the current candidate's scan budget).
    /// Returns `(fetched_chunk_bytes, stopped_before_current)`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn ensure_session_loaded(
        &mut self,
        root: &TranscriptRoot,
        current_session_id: &str,
        upcoming_agy_ids: &[String],
        max_remaining_inspections: usize,
        max_remaining_results: usize,
        max_bytes_per_session: usize,
        remaining_total_bytes: usize,
        stop: &PageStop<'_>,
    ) -> (usize, bool) {
        match &self.state {
            AgyBatchState::MissingStoreDir
            | AgyBatchState::MissingSummariesOrTable { .. }
            | AgyBatchState::TerminalError { .. } => return (0, false),
            AgyBatchState::Ready { rows, .. } if rows.contains_key(current_session_id) => {
                return (0, false);
            }
            AgyBatchState::Ready {
                pending_terminal_error: Some((path, kind)),
                ..
            } => {
                self.state = AgyBatchState::TerminalError {
                    path: path.clone(),
                    kind: *kind,
                };
                return (0, false);
            }
            AgyBatchState::Uninitialized | AgyBatchState::Ready { .. } => {}
        }
        if stop.should_stop() {
            return (0, true);
        }

        if matches!(self.state, AgyBatchState::Uninitialized) {
            let store_dir = match open_agy_store_dir(root) {
                Ok(Some(d)) => d,
                Ok(None) => {
                    self.state = AgyBatchState::MissingStoreDir;
                    return (0, false);
                }
                Err(err) => {
                    if let Some((path, kind)) = TerminalAgyOpenError::from_err(&err) {
                        self.state = AgyBatchState::TerminalError { path, kind };
                    }
                    return (0, false);
                }
            };
            match store_dir.check_optional_regular_leaf("conversation_summaries.db") {
                Ok(true) => {
                    self.state = AgyBatchState::Ready {
                        store_dir,
                        rows: HashMap::new(),
                        pending_terminal_error: None,
                        unreported_late_error: None,
                    };
                }
                Ok(false) => {
                    self.state = AgyBatchState::MissingSummariesOrTable { store_dir };
                    return (0, false);
                }
                Err(err) => {
                    if let Some((path, kind)) = TerminalAgyOpenError::from_err(&err) {
                        self.state = AgyBatchState::TerminalError { path, kind };
                    }
                    return (0, false);
                }
            }
        }
        if stop.should_stop() {
            return (0, true);
        }

        let AgyBatchState::Ready {
            ref store_dir,
            ref mut rows,
            ref mut pending_terminal_error,
            ref mut unreported_late_error,
        } = self.state
        else {
            return (0, false);
        };
        rows.clear();

        let summaries_db = store_dir.path().join("conversation_summaries.db");
        if remaining_total_bytes < MIN_SQLITE_ROW_OVERHEAD {
            rows.insert(
                current_session_id.to_owned(),
                AgyCachedEntry {
                    lookup: AgyCachedLookup::SqliteInterrupted,
                    precharged_bytes: remaining_total_bytes,
                },
            );
            return (remaining_total_bytes, false);
        }

        let mut conn = match store_dir.open_sqlite_leaf_250ms("conversation_summaries.db") {
            Ok(c) => c,
            Err(err) => {
                if let Some((path, kind)) = TerminalAgyOpenError::from_err(&err) {
                    self.state = AgyBatchState::TerminalError { path, kind };
                }
                return (0, false);
            }
        };
        conn.install_scan_budget(remaining_total_bytes);

        let has_table: bool = match conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'conversation_summaries')",
            [],
            |r| r.get(0),
        ) {
            Ok(v) => v,
            Err(source) => {
                drop(conn);
                if is_sqlite_interrupt_source(&source) {
                    let charge = MIN_SQLITE_ROW_OVERHEAD.min(remaining_total_bytes);
                    rows.insert(
                        current_session_id.to_owned(),
                        AgyCachedEntry {
                            lookup: AgyCachedLookup::SqliteInterrupted,
                            precharged_bytes: charge,
                        },
                    );
                    return (charge, false);
                }
                self.state = AgyBatchState::TerminalError {
                    path: summaries_db,
                    kind: TerminalAgyOpenError::SqliteOther,
                };
                return (0, false);
            }
        };
        if !has_table {
            drop(conn);
            let prev = std::mem::replace(&mut self.state, AgyBatchState::MissingStoreDir);
            if let AgyBatchState::Ready { store_dir: dir, .. } = prev {
                self.state = AgyBatchState::MissingSummariesOrTable { store_dir: dir };
            }
            return (MIN_SQLITE_ROW_OVERHEAD.min(remaining_total_bytes), false);
        }

        let current_session_budget = max_bytes_per_session.min(remaining_total_bytes);
        let lookahead_pool = remaining_total_bytes.saturating_sub(current_session_budget);
        let max_lookahead_by_pool = lookahead_pool / 1024;
        let chunk_cap = AGY_BATCH_CHUNK_SESSIONS
            .min(max_remaining_inspections.max(1))
            .min(max_remaining_results.max(1))
            .min(1_usize.saturating_add(max_lookahead_by_pool));

        let mut chunk_bytes_accum: usize = 0;
        let mut first_row_bytes: usize = 0;
        let mut stopped_before_current = false;
        {
            let mut stmt = match conn.prepare(SQL_LOOKUP_AGY_SUMMARY) {
                Ok(s) => s,
                Err(source) => {
                    if is_sqlite_interrupt_source(&source) {
                        let charge = MIN_SQLITE_ROW_OVERHEAD.min(remaining_total_bytes);
                        rows.insert(
                            current_session_id.to_owned(),
                            AgyCachedEntry {
                                lookup: AgyCachedLookup::SqliteInterrupted,
                                precharged_bytes: charge,
                            },
                        );
                        return (charge, false);
                    }
                    self.state = AgyBatchState::TerminalError {
                        path: summaries_db,
                        kind: TerminalAgyOpenError::SqliteOther,
                    };
                    return (0, false);
                }
            };

            let mut loaded_count: usize = 0;
            for sid in upcoming_agy_ids {
                if loaded_count >= chunk_cap {
                    break;
                }
                if rows.contains_key(sid) {
                    continue;
                }
                if stop.should_stop() {
                    if loaded_count == 0 {
                        stopped_before_current = true;
                    }
                    break;
                }
                let row_rem_total = if loaded_count == 0 {
                    current_session_budget
                } else {
                    let lookahead_spent = chunk_bytes_accum.saturating_sub(first_row_bytes);
                    lookahead_pool.saturating_sub(lookahead_spent)
                };
                if row_rem_total < MIN_SQLITE_ROW_OVERHEAD {
                    if loaded_count == 0 {
                        rows.insert(
                            sid.clone(),
                            AgyCachedEntry {
                                lookup: AgyCachedLookup::SqliteInterrupted,
                                precharged_bytes: row_rem_total,
                            },
                        );
                        chunk_bytes_accum = chunk_bytes_accum.saturating_add(row_rem_total);
                    }
                    break;
                }
                let effective_row_budget = max_bytes_per_session.min(row_rem_total);
                let per_row_rem = effective_row_budget.saturating_sub(MIN_SQLITE_ROW_OVERHEAD);
                let modified_cap = 128_usize.min(per_row_rem);
                let rem_after_mod = per_row_rem.saturating_sub(modified_cap);
                let title_cap = MAX_SUMMARY_FIELD_BYTES.min(rem_after_mod / 2);
                let workspace_cap =
                    MAX_SUMMARY_FIELD_BYTES.min(rem_after_mod.saturating_sub(title_cap));

                let fetched = stmt
                    .query_row(
                        params![
                            i64::try_from(title_cap).unwrap_or(0),
                            i64::try_from(workspace_cap).unwrap_or(0),
                            i64::try_from(modified_cap).unwrap_or(0),
                            sid,
                            UNICODE_WHITESPACE_CHARS
                        ],
                        read_agy_summary_row_tuple,
                    )
                    .optional();
                match fetched {
                    Ok(Some(row)) => {
                        let row_bytes = MIN_SQLITE_ROW_OVERHEAD
                            .saturating_add(row.0)
                            .saturating_add(row.2)
                            .saturating_add(row.4)
                            .saturating_add(row.9)
                            .min(effective_row_budget);
                        if loaded_count == 0 {
                            first_row_bytes = row_bytes;
                        }
                        chunk_bytes_accum = chunk_bytes_accum.saturating_add(row_bytes);
                        rows.insert(
                            sid.clone(),
                            AgyCachedEntry {
                                lookup: AgyCachedLookup::Present(row),
                                precharged_bytes: row_bytes,
                            },
                        );
                        loaded_count += 1;
                    }
                    Ok(None) => {
                        let row_bytes = MIN_SQLITE_ROW_OVERHEAD.min(effective_row_budget);
                        if loaded_count == 0 {
                            first_row_bytes = row_bytes;
                        }
                        chunk_bytes_accum = chunk_bytes_accum.saturating_add(row_bytes);
                        rows.insert(
                            sid.clone(),
                            AgyCachedEntry {
                                lookup: AgyCachedLookup::Missing,
                                precharged_bytes: row_bytes,
                            },
                        );
                        loaded_count += 1;
                    }
                    Err(source) => {
                        if is_sqlite_interrupt_source(&source) {
                            if loaded_count == 0 {
                                rows.insert(
                                    sid.clone(),
                                    AgyCachedEntry {
                                        lookup: AgyCachedLookup::SqliteInterrupted,
                                        precharged_bytes: effective_row_budget,
                                    },
                                );
                                chunk_bytes_accum =
                                    chunk_bytes_accum.saturating_add(effective_row_budget);
                            }
                        } else if loaded_count == 0 {
                            drop(stmt);
                            drop(conn);
                            self.state = AgyBatchState::TerminalError {
                                path: summaries_db,
                                kind: TerminalAgyOpenError::SqliteOther,
                            };
                            return (chunk_bytes_accum, false);
                        } else {
                            *pending_terminal_error =
                                Some((summaries_db.clone(), TerminalAgyOpenError::SqliteOther));
                            *unreported_late_error = Some((
                                sid.clone(),
                                summaries_db.clone(),
                                TerminalAgyOpenError::SqliteOther,
                            ));
                            rows.insert(
                                sid.clone(),
                                AgyCachedEntry {
                                    lookup: AgyCachedLookup::TerminalError {
                                        path: summaries_db,
                                        kind: TerminalAgyOpenError::SqliteOther,
                                    },
                                    precharged_bytes: 0,
                                },
                            );
                        }
                        break;
                    }
                }
            }
        }
        drop(conn);
        (chunk_bytes_accum, stopped_before_current)
    }
}

fn is_sqlite_interrupt_source(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

fn sqlite_interrupt_err(path: &Path) -> TranscriptError {
    TranscriptError::Sqlite {
        path: path.to_path_buf(),
        source: rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
            Some("source scan byte budget insufficient for SQLite catalog probe".to_owned()),
        ),
    }
}

fn read_agy_summary_row_tuple(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgySummaryRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    ))
}

struct AgySummaryMeta {
    title: Option<String>,
    working_directory: Option<PathBuf>,
    updated_at: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
    batch: Option<&AgySummaryBatch>,
) -> Result<TranscriptPage, TranscriptError> {
    if let Some(c) = validated_cursor {
        if c.driver != DRIVER_ID {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match agy-sqlite-v1",
            ));
        }
    }

    let owned_store_dir;
    let store_dir = if let Some(b) = batch {
        match &b.state {
            AgyBatchState::MissingStoreDir => {
                return Err(TranscriptError::SessionNotFound {
                    harness: Harness::Agy,
                    session_id: request.session_id.clone(),
                });
            }
            AgyBatchState::TerminalError { path, kind } => {
                return Err(kind.to_transcript_error(path));
            }
            AgyBatchState::MissingSummariesOrTable { store_dir }
            | AgyBatchState::Ready { store_dir, .. } => store_dir,
            AgyBatchState::Uninitialized => {
                let Some(d) = open_agy_store_dir(&request.root)? else {
                    return Err(TranscriptError::SessionNotFound {
                        harness: Harness::Agy,
                        session_id: request.session_id.clone(),
                    });
                };
                owned_store_dir = d;
                &owned_store_dir
            }
        }
    } else {
        let Some(d) = open_agy_store_dir(&request.root)? else {
            return Err(TranscriptError::SessionNotFound {
                harness: Harness::Agy,
                session_id: request.session_id.clone(),
            });
        };
        owned_store_dir = d;
        &owned_store_dir
    };

    let initial_budget = request.limits.max_source_scan_bytes;
    let mut remaining_scan = initial_budget;
    let summaries_db_path = store_dir.path().join("conversation_summaries.db");
    let lookup_res = match batch.map(|b| &b.state) {
        Some(AgyBatchState::MissingSummariesOrTable { .. }) => Ok(None),
        Some(AgyBatchState::Ready { rows, .. }) if rows.contains_key(&request.session_id) => {
            lookup_batched_top_level_summary(
                rows,
                &summaries_db_path,
                &request.session_id,
                initial_budget,
                &mut remaining_scan,
                stats,
            )
        }
        _ => lookup_top_level_summary(
            store_dir,
            &request.session_id,
            initial_budget,
            &mut remaining_scan,
            stats,
        ),
    };
    let meta = match lookup_res {
        Ok(Some(m)) => m,
        Ok(None) => {
            return Err(TranscriptError::SessionNotFound {
                harness: Harness::Agy,
                session_id: request.session_id.clone(),
            });
        }
        Err(err) => {
            if matches!(
                &err,
                TranscriptError::Sqlite {
                    source: rusqlite::Error::SqliteFailure(ffi_err, _),
                    ..
                } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
            ) {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = initial_budget;
            }
            return Err(err);
        }
    };

    let updated = meta
        .updated_at
        .map(|ts| (ts, MetadataProvenance::HarnessMetadata));
    let session = build_session_record(
        DRIVER_ID,
        Harness::Agy,
        &request.session_id,
        None,
        meta.working_directory
            .map(|p| (p, MetadataProvenance::HarnessMetadata)),
        None,
        updated,
        SourceKind::Sqlite,
        &summaries_db_path,
        Compatibility::UnknownVersion,
    )?;

    let rel_logs = Path::new("brain")
        .join(&request.session_id)
        .join(".system_generated")
        .join("logs");
    let logs_dir = match store_dir.open_relative_dir(&rel_logs) {
        Ok(d) => d,
        Err(err) if is_not_found_err(&err) => {
            return Ok(TranscriptPage::unavailable(
                session,
                meta.title,
                Vec::new(),
                false,
            ));
        }
        Err(err) => return Err(err),
    };

    let file = match logs_dir.open_regular_leaf("transcript.jsonl") {
        Ok(f) => f,
        Err(err) if is_not_found_err(&err) => {
            return Ok(TranscriptPage::unavailable(
                session,
                meta.title,
                Vec::new(),
                false,
            ));
        }
        Err(err) => return Err(err),
    };

    let mut session_with_fs_time = session;
    if session_with_fs_time.updated_at.is_none() {
        if let Some(ts) = file
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(system_time_to_rfc3339)
        {
            session_with_fs_time.updated_at = Some(ts);
            session_with_fs_time.provenance.updated_at =
                Some(MetadataProvenance::FilesystemMetadata);
        }
    }

    if remaining_scan == 0 {
        return Ok(TranscriptPage {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session: session_with_fs_time,
            title: meta.title,
            transcript_status: TranscriptStatus::Available,
            items: Vec::new(),
            page_truncated: true,
            has_more: true,
            next_cursor: None,
            target_seq_matched: matches!(request.mode, PageMode::Around { .. }).then_some(false),
            warnings: Vec::new(),
            warnings_truncated: false,
            observed_at: now_rfc3339(),
        });
    }

    let transcript_path = logs_dir.path().join("transcript.jsonl");
    let mut res = paginate_jsonl_file(
        file,
        &transcript_path,
        &[],
        &mut remaining_scan,
        stop,
        stats,
        session_with_fs_time,
        meta.title,
        &request.mode,
        validated_cursor,
        request.limits,
        |line, _| parse_agy_transcript_line(line),
    );
    if stats.budget_exhausted {
        if let Ok(ref mut page) = res {
            page.page_truncated = true;
        }
    }
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);
    res
}

fn open_agy_store_dir(root: &TranscriptRoot) -> Result<Option<AdmittedDir>, TranscriptError> {
    match root {
        TranscriptRoot::Home(home) => {
            let home_dir = match AdmittedDir::open_root(home, false) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            match home_dir.open_relative_dir(Path::new(".gemini/antigravity-cli")) {
                Ok(d) => Ok(Some(d)),
                Err(err) if is_not_found_err(&err) => Ok(None),
                Err(err) => Err(err),
            }
        }
        TranscriptRoot::SourceRoot(src) => match AdmittedDir::open_root(src, true) {
            Ok(d) => Ok(Some(d)),
            Err(err) if is_not_found_err(&err) => Ok(None),
            Err(err) => Err(err),
        },
    }
}

fn lookup_batched_top_level_summary(
    rows: &HashMap<String, AgyCachedEntry>,
    summaries_db_path: &Path,
    session_id: &str,
    initial_budget: usize,
    remaining_scan: &mut usize,
    stats: &mut PageReadStats,
) -> Result<Option<AgySummaryMeta>, TranscriptError> {
    if initial_budget < MIN_SQLITE_ROW_OVERHEAD {
        *remaining_scan = 0;
        stats.budget_exhausted = true;
        stats.scanned_source_bytes = initial_budget;
        return Err(sqlite_interrupt_err(summaries_db_path));
    }
    let Some(entry) = rows.get(session_id) else {
        return Ok(None);
    };
    let cached = match &entry.lookup {
        AgyCachedLookup::Missing => {
            *remaining_scan = remaining_scan.saturating_sub(MIN_SQLITE_ROW_OVERHEAD);
            stats.scanned_source_bytes = initial_budget.saturating_sub(*remaining_scan);
            return Ok(None);
        }
        AgyCachedLookup::SqliteInterrupted => {
            *remaining_scan = 0;
            stats.budget_exhausted = true;
            stats.scanned_source_bytes = initial_budget;
            return Err(sqlite_interrupt_err(summaries_db_path));
        }
        AgyCachedLookup::TerminalError { path, kind } => {
            return Err(kind.to_transcript_error(path));
        }
        AgyCachedLookup::Present(row) => row,
    };

    *remaining_scan = remaining_scan.saturating_sub(MIN_SQLITE_ROW_OVERHEAD);
    stats.scanned_source_bytes = initial_budget.saturating_sub(*remaining_scan);

    let modified_cap = 128_usize.min(*remaining_scan);
    let rem_after_modified = remaining_scan.saturating_sub(modified_cap);
    let title_cap = MAX_SUMMARY_FIELD_BYTES.min(rem_after_modified / 2);
    let workspace_cap = MAX_SUMMARY_FIELD_BYTES.min(rem_after_modified.saturating_sub(title_cap));

    let clipped_row: AgySummaryRow = (
        cached.0,
        cached
            .1
            .as_ref()
            .map(|b| b[..b.len().min(title_cap)].to_vec()),
        cached.2,
        cached
            .3
            .as_ref()
            .map(|b| b[..b.len().min(workspace_cap)].to_vec()),
        cached.4,
        cached
            .5
            .as_ref()
            .map(|b| b[..b.len().min(modified_cap)].to_vec()),
        cached.6.clone(),
        cached.7,
        cached.8,
        cached.9,
    );
    Ok(decode_agy_summary_row(
        clipped_row,
        title_cap,
        workspace_cap,
        modified_cap,
        initial_budget,
        remaining_scan,
        stats,
    ))
}

fn lookup_top_level_summary(
    store_dir: &AdmittedDir,
    session_id: &str,
    initial_budget: usize,
    remaining_scan: &mut usize,
    stats: &mut PageReadStats,
) -> Result<Option<AgySummaryMeta>, TranscriptError> {
    if !store_dir.check_optional_regular_leaf("conversation_summaries.db")? {
        return Ok(None);
    }
    let summaries_db = store_dir.path().join("conversation_summaries.db");
    let mut conn = store_dir.open_sqlite_leaf_250ms("conversation_summaries.db")?;
    if initial_budget < MIN_SQLITE_ROW_OVERHEAD {
        *remaining_scan = 0;
        stats.budget_exhausted = true;
        stats.scanned_source_bytes = initial_budget;
        return Err(sqlite_interrupt_err(&summaries_db));
    }
    conn.install_scan_budget(initial_budget);
    *remaining_scan = remaining_scan.saturating_sub(MIN_SQLITE_ROW_OVERHEAD);
    stats.scanned_source_bytes = initial_budget.saturating_sub(*remaining_scan);
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'conversation_summaries')",
            [],
            |r| r.get(0),
        )
        .map_err(|source| TranscriptError::Sqlite {
            path: summaries_db.clone(),
            source,
        })?;
    if !has_table {
        return Ok(None);
    }

    let modified_cap = 128_usize.min(*remaining_scan);
    let rem_after_modified = remaining_scan.saturating_sub(modified_cap);
    let title_cap = MAX_SUMMARY_FIELD_BYTES.min(rem_after_modified / 2);
    let workspace_cap = MAX_SUMMARY_FIELD_BYTES.min(rem_after_modified.saturating_sub(title_cap));

    let row: Option<AgySummaryRow> = conn
        .query_row(
            SQL_LOOKUP_AGY_SUMMARY,
            params![
                i64::try_from(title_cap).unwrap_or(0),
                i64::try_from(workspace_cap).unwrap_or(0),
                i64::try_from(modified_cap).unwrap_or(0),
                session_id,
                UNICODE_WHITESPACE_CHARS
            ],
            read_agy_summary_row_tuple,
        )
        .optional()
        .map_err(|source| TranscriptError::Sqlite {
            path: summaries_db,
            source,
        })?;
    drop(conn);
    Ok(row.and_then(|summary_row| {
        decode_agy_summary_row(
            summary_row,
            title_cap,
            workspace_cap,
            modified_cap,
            initial_budget,
            remaining_scan,
            stats,
        )
    }))
}

#[allow(clippy::too_many_arguments)]
fn decode_agy_summary_row(
    row: AgySummaryRow,
    title_cap: usize,
    workspace_cap: usize,
    modified_cap: usize,
    initial_budget: usize,
    remaining_scan: &mut usize,
    stats: &mut PageReadStats,
) -> Option<AgySummaryMeta> {
    let (
        title_raw_len,
        title_bytes,
        workspace_raw_len,
        workspace_bytes,
        modified_raw_len,
        modified_bytes,
        depth_type,
        nesting_depth,
        trimmed_parent_len,
        parent_raw_len,
    ) = row;

    let raw_row_bytes = title_raw_len
        .saturating_add(workspace_raw_len)
        .saturating_add(modified_raw_len)
        .saturating_add(parent_raw_len);
    if raw_row_bytes > *remaining_scan {
        *remaining_scan = 0;
        stats.scanned_source_bytes = initial_budget;
        stats.budget_exhausted = true;
    } else {
        *remaining_scan -= raw_row_bytes;
        stats.scanned_source_bytes = initial_budget.saturating_sub(*remaining_scan);
    }
    if title_raw_len > title_cap
        || workspace_raw_len > workspace_cap
        || modified_raw_len > modified_cap
    {
        stats.budget_exhausted = true;
    }

    let is_top_level_depth =
        depth_type == "null" || (depth_type == "integer" && nesting_depth == 0);
    if !is_top_level_depth || trimmed_parent_len > 0 {
        return None;
    }
    let title_str = title_bytes.as_deref().and_then(decode_utf8_byte_prefix);
    let working_directory = if workspace_raw_len <= workspace_cap {
        workspace_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(parse_first_workspace_uri)
    } else {
        None
    };
    let updated_at = if modified_raw_len <= modified_cap {
        modified_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(parse_rfc3339_normalized)
    } else {
        None
    };
    Some(AgySummaryMeta {
        title: scrub_optional_title(title_str),
        working_directory,
        updated_at,
    })
}

fn parse_first_workspace_uri(raw_json: &str) -> Option<PathBuf> {
    let parsed: Value = serde_json::from_str(raw_json).ok()?;
    let arr = parsed.as_array()?;
    let first = arr.first()?.as_str()?.trim();
    if let Some(rest) = first.strip_prefix("file://") {
        let decoded = percent_decode_str(rest).decode_utf8().ok()?;
        sanitize_working_directory(Some(decoded.as_ref()))
    } else {
        sanitize_working_directory(Some(first))
    }
}

fn has_truncated_field(obj: &serde_json::Map<String, Value>, field_name: &str) -> bool {
    let Some(tf) = obj.get("truncated_fields") else {
        return false;
    };
    match tf {
        Value::Array(items) => {
            !items.is_empty()
                && (items.iter().any(|v| v.as_str() == Some(field_name))
                    || items.iter().any(|v| v.as_str().is_none()))
        }
        Value::Object(map) => !map.is_empty(),
        Value::Bool(b) => *b,
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
fn parse_agy_transcript_line(line: &[u8]) -> ParsedJsonlLine {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return ParsedJsonlLine {
            malformed: true,
            tool_pairing: JsonlToolPairing::Reset,
            ..ParsedJsonlLine::default()
        };
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        return ParsedJsonlLine {
            malformed: true,
            tool_pairing: JsonlToolPairing::Reset,
            ..ParsedJsonlLine::default()
        };
    };
    let timestamp = obj
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);
    let mut blocks = Vec::new();
    let mut tool_pairing = JsonlToolPairing::Reset;

    match kind {
        "USER_INPUT" => {
            if let Some(text) = obj.get("content").and_then(Value::as_str) {
                blocks.push(RawTurnBlock::User {
                    timestamp,
                    text: text.to_owned(),
                    pre_truncated: has_truncated_field(&obj, "content"),
                });
            }
        }
        "PLANNER_RESPONSE" => {
            let model = obj.get("model").and_then(Value::as_str).map(str::to_owned);
            if let Some(thinking) = obj
                .get("thinking")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                blocks.push(RawTurnBlock::Reasoning {
                    timestamp: timestamp.clone(),
                    summary_text: Some(thinking.to_owned()),
                    redacted: false,
                    pre_truncated: has_truncated_field(&obj, "thinking"),
                });
            }
            if let Some(content) = obj
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                blocks.push(RawTurnBlock::Assistant {
                    timestamp: timestamp.clone(),
                    text: content.to_owned(),
                    model,
                    pre_truncated: has_truncated_field(&obj, "content"),
                });
            }
            let mut offered_tool_names = Vec::new();
            if let Some(calls) = obj.get("tool_calls").and_then(Value::as_array) {
                let tc_trunc = has_truncated_field(&obj, "tool_calls");
                for call in calls {
                    if let Some(call_obj) = call.as_object() {
                        let explicit_name = call_obj
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let name = explicit_name.unwrap_or("tool");
                        offered_tool_names.push(name.to_owned());
                        let call_id = call_obj
                            .get("id")
                            .or_else(|| call_obj.get("call_id"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let args_preview = call_obj
                            .get("args")
                            .or_else(|| call_obj.get("arguments"))
                            .and_then(json_value_to_preview);
                        blocks.push(RawTurnBlock::ToolCall {
                            timestamp: timestamp.clone(),
                            tool_name: name.to_owned(),
                            call_id,
                            arguments_preview: args_preview,
                            pre_truncated: tc_trunc,
                        });
                    }
                }
            }
            if !offered_tool_names.is_empty() {
                tool_pairing = JsonlToolPairing::OfferToolCalls(offered_tool_names);
            }
        }
        "GENERIC" => {
            let status_err = obj.get("status").and_then(Value::as_str).is_some_and(|st| {
                st.eq_ignore_ascii_case("error")
                    || st.eq_ignore_ascii_case("failed")
                    || st.eq_ignore_ascii_case("failure")
                    || st.eq_ignore_ascii_case("cancelled")
                    || st.eq_ignore_ascii_case("canceled")
                    || st.eq_ignore_ascii_case("aborted")
                    || st.eq_ignore_ascii_case("timeout")
                    || st.eq_ignore_ascii_case("timed_out")
            });
            let has_error_field = obj
                .get("error")
                .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
            let non_zero_exit = obj.get("exit_code").is_some_and(|v| {
                v.as_i64().is_some_and(|c| c != 0) || v.as_u64().is_some_and(|c| c != 0)
            });
            let is_error = if obj.contains_key("status")
                || obj.contains_key("error")
                || obj.contains_key("exit_code")
            {
                Some(status_err || has_error_field || non_zero_exit)
            } else {
                None
            };
            let output = obj
                .get("content")
                .or_else(|| obj.get("output"))
                .and_then(json_value_to_preview);
            let tool_name = obj
                .get("tool_name")
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let call_id = obj
                .get("call_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let source_eligible_for_pairing =
                obj.get("source").and_then(Value::as_str).is_none_or(|src| {
                    src.eq_ignore_ascii_case("TOOL") || src.eq_ignore_ascii_case("MODEL")
                });
            if source_eligible_for_pairing {
                tool_pairing = JsonlToolPairing::ConsumeNextToolCall;
            }
            blocks.push(RawTurnBlock::ToolResult {
                timestamp,
                tool_name,
                call_id,
                is_error,
                output_preview: output,
                pre_truncated: has_truncated_field(&obj, "content")
                    || has_truncated_field(&obj, "output"),
            });
        }
        "CHECKPOINT" => {
            blocks.push(RawTurnBlock::SystemEvent {
                timestamp,
                event_kind: "checkpoint".to_owned(),
                detail: None,
                pre_truncated: false,
            });
        }
        "SYSTEM_MESSAGE" => {
            blocks.push(RawTurnBlock::SystemEvent {
                timestamp,
                event_kind: "system_message".to_owned(),
                detail: None,
                pre_truncated: false,
            });
        }
        _ => {}
    }

    ParsedJsonlLine {
        discovered_title: None,
        blocks,
        malformed: false,
        tool_pairing,
    }
}
