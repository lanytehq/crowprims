//! `OpenCode` `SQLite` transcript reader (`opencode-sqlite-v2`).
//!
//! Strict `DDR-0004` allowlist:
//! - Opens `opencode.db` strictly via directory-fd-bound `AdmittedDir` resolution.
//! - Parameterized `SELECT` statements reference **only** the six session/turn
//!   tables (`session_v2`, `session_message`, `session_part`, `session`,
//!   `message`, `part`) and `sqlite_master` filtered explicitly to those six
//!   names.
//! - Prompt-scaffolding rows (`type == 'system'` / `role == 'system'` and
//!   non-`text` / `system` parts) are excluded from emitted dialogue items.

use crate::cursor::{
    encode_cursor, is_valid_opencode_msg_id, sha256_hex, CursorAnchor, CursorPayload,
    OpenCodeGeneration, MAX_OPENCODE_MSG_ID_BYTES,
};
use crate::drivers::{
    build_session_record, is_not_found_err, json_value_to_preview, sanitize_harness_version,
    sanitize_working_directory, scrub_optional_title,
};
use crate::fs_pinned::{AdmittedDir, DirEntryKind};
use crate::scrub::decode_utf8_byte_prefix;
use crate::{
    encode_seq, epoch_ms_to_rfc3339, estimate_item_json_bytes, materialize_raw_block, now_rfc3339,
    push_warning, select_around_window, system_time_to_rfc3339, PageMode, PageReadStats, PageStop,
    RawTurnBlock, TranscriptError, TranscriptItem, TranscriptLimits, TranscriptPage,
    TranscriptPageRequest, TranscriptRoot, TranscriptStatus, TranscriptWarning,
    TranscriptWarningCode, MAX_PRIMARY_POS, MAX_SUB_ITEMS_PER_RECORD,
    SESSION_TRANSCRIPT_PAGE_CONTRACT,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SessionRecord, SourceKind};
use rusqlite::{params, Connection, OptionalExtension, Statement};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DRIVER_ID: &str = "opencode-sqlite-v2";
const MAX_SQLITE_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_SESSION_FIELD_BYTES: usize = 65_536;
/// Minimum per-row metadata scan accounting so even 0-byte rows/parts cannot
/// traverse or allocate unbounded metadata under a bounded `max_source_scan_bytes`.
const MIN_SQLITE_ROW_OVERHEAD: usize = 32;

pub(crate) const SQL_CHECK_OPENCODE_TABLES: &str =
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('session_v2', 'session_message', 'session_part', 'session', 'message', 'part')";

const SQL_LOOKUP_SESSION_V2: &str = concat!(
    "SELECT COALESCE(length(CAST(directory AS BLOB)), 0), ",
    "substr(CAST(directory AS BLOB), 1, ?1), ",
    "COALESCE(length(CAST(version AS BLOB)), 0), ",
    "substr(CAST(version AS BLOB), 1, ?2), ",
    "time_created, time_updated ",
    "FROM session_v2 WHERE id = ?3 LIMIT 1"
);

const SQL_LOOKUP_SESSION_V2_TITLE: &str =
    "SELECT COALESCE(length(CAST(title AS BLOB)), 0), substr(CAST(title AS BLOB), 1, ?1) FROM session_v2 WHERE id = ?2 LIMIT 1";

const SQL_LOOKUP_SESSION_V2_MODEL: &str =
    "SELECT COALESCE(length(CAST(model AS BLOB)), 0), substr(CAST(model AS BLOB), 1, ?1) FROM session_v2 WHERE id = ?2 LIMIT 1";

const SQL_PRAGMA_COLS_V2: &str = "PRAGMA table_info(session_v2)";

const SQL_LOOKUP_SESSION_V1: &str = concat!(
    "SELECT COALESCE(length(CAST(directory AS BLOB)), 0), ",
    "substr(CAST(directory AS BLOB), 1, ?1), ",
    "COALESCE(length(CAST(version AS BLOB)), 0), ",
    "substr(CAST(version AS BLOB), 1, ?2), ",
    "time_created, time_updated ",
    "FROM session WHERE id = ?3 LIMIT 1"
);

const SQL_LOOKUP_SESSION_V1_TITLE: &str =
    "SELECT COALESCE(length(CAST(title AS BLOB)), 0), substr(CAST(title AS BLOB), 1, ?1) FROM session WHERE id = ?2 LIMIT 1";

const SQL_LOOKUP_SESSION_V1_MODEL: &str =
    "SELECT COALESCE(length(CAST(model AS BLOB)), 0), substr(CAST(model AS BLOB), 1, ?1) FROM session WHERE id = ?2 LIMIT 1";

const SQL_PRAGMA_COLS_V1: &str = "PRAGMA table_info(session)";

const SQL_CHECK_V2_AMBIGUOUS_SEQ: &str = "SELECT EXISTS( \
        SELECT 1 FROM session_message \
        WHERE session_id = ?1 \
        GROUP BY seq \
        HAVING COUNT(*) > 1 OR typeof(seq) != 'integer' OR seq < 0 \
     )";

const SQL_VERIFY_V2_ANCHOR: &str = "SELECT typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END \
     FROM session_message WHERE session_id = ?1 AND seq = ?2 LIMIT 1";

const SQL_STREAM_V2_META_FORWARD: &str = "SELECT rowid, \
            typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END, \
            substr(CAST(type AS TEXT), 1, 128), \
            seq, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM session_message \
     WHERE session_id = ?1 AND seq >= ?2 \
     ORDER BY seq ASC, id ASC";

const SQL_STREAM_V2_META_BEFORE_DESC: &str = "SELECT rowid, \
            typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END, \
            substr(CAST(type AS TEXT), 1, 128), \
            seq, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM session_message \
     WHERE session_id = ?1 AND seq < ?2 \
     ORDER BY seq DESC, id DESC";

const SQL_STREAM_V2_META_REVERSE: &str = "SELECT rowid, \
            typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END, \
            substr(CAST(type AS TEXT), 1, 128), \
            seq, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM session_message \
     WHERE session_id = ?1 \
     ORDER BY seq DESC, id DESC";

const SQL_FETCH_V2_MSG_DATA: &str =
    "SELECT CAST(data AS BLOB) FROM session_message WHERE rowid = ?1 LIMIT 1";

const SQL_STREAM_V2_PART_META: &str = "SELECT rowid, \
            substr(CAST(type AS TEXT), 1, 128), \
            substr(CAST(call_id AS TEXT), 1, 256), \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM session_part \
     WHERE session_id = ?1 AND message_id = ?2 \
     ORDER BY ordinal ASC, rowid ASC";

const SQL_FETCH_V2_PART_DATA: &str =
    "SELECT CAST(data AS BLOB) FROM session_part WHERE rowid = ?1 LIMIT 1";

const SQL_VERIFY_V1_ANCHOR: &str = "SELECT typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END \
     FROM message WHERE session_id = ?1 ORDER BY time_created ASC, id ASC LIMIT 1 OFFSET ?2";

const SQL_COUNT_V1_MESSAGES: &str = "SELECT COUNT(*) FROM message WHERE session_id = ?1";

const SQL_STREAM_V1_META_FORWARD: &str = "SELECT rowid, \
            typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM message \
     WHERE session_id = ?1 \
     ORDER BY time_created ASC, id ASC \
     LIMIT -1 OFFSET ?2";

const SQL_STREAM_V1_META_REVERSE: &str = "SELECT rowid, \
            typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM message \
     WHERE session_id = ?1 \
     ORDER BY time_created DESC, id DESC";

const SQL_STREAM_V1_META_REVERSE_OFFSET: &str = "SELECT rowid, \
            typeof(id), \
            COALESCE(length(CAST(id AS BLOB)), 0), \
            CASE WHEN typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 256 THEN id ELSE '' END, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM message \
     WHERE session_id = ?1 \
     ORDER BY time_created DESC, id DESC \
     LIMIT -1 OFFSET ?2";

const SQL_FETCH_V1_MSG_DATA: &str =
    "SELECT CAST(data AS BLOB) FROM message WHERE rowid = ?1 LIMIT 1";

const SQL_STREAM_V1_PART_META: &str = "SELECT rowid, \
            time_created, \
            COALESCE(length(CAST(data AS BLOB)), 0) \
     FROM part \
     WHERE session_id = ?1 AND message_id = ?2 \
     ORDER BY time_created ASC, id ASC";

const SQL_FETCH_V1_PART_DATA: &str = "SELECT CAST(data AS BLOB) FROM part WHERE rowid = ?1 LIMIT 1";

struct OpenCodeSessionMeta {
    generation: OpenCodeGeneration,
    working_directory: Option<PathBuf>,
    title: Option<String>,
    version: Option<String>,
    default_model: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

#[derive(Clone)]
struct EmittedOpenCodeItem {
    item: TranscriptItem,
    generation: OpenCodeGeneration,
    primary_pos: u64,
    sub_ordinal: u16,
    has_more_on_same_msg: bool,
    msg_id: String,
}

enum PartsFetch<T> {
    Complete(Vec<T>),
    BudgetExceeded,
}

enum MsgLoadOutcome {
    Items(Vec<EmittedOpenCodeItem>),
    SkippedInvalid,
    BudgetExceeded,
}

fn is_sqlite_interrupted_err(err: &TranscriptError) -> bool {
    matches!(
        err,
        TranscriptError::Sqlite {
            source: rusqlite::Error::SqliteFailure(ffi_err, _),
            ..
        } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

fn is_sqlite_interrupted_rusqlite(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

fn empty_budget_truncated_page(
    session: SessionRecord,
    title: Option<String>,
    mode: &PageMode,
    warnings: Vec<TranscriptWarning>,
    warnings_truncated: bool,
) -> TranscriptPage {
    TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title,
        transcript_status: TranscriptStatus::Available,
        items: Vec::new(),
        page_truncated: true,
        has_more: true,
        next_cursor: None,
        target_seq_matched: matches!(mode, PageMode::Around { .. }).then_some(false),
        warnings,
        warnings_truncated,
        observed_at: now_rfc3339(),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    if let Some(c) = validated_cursor {
        if c.driver != DRIVER_ID {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match opencode-sqlite-v2",
            ));
        }
    }

    let Some((oc_dir, db_filename)) = open_opencode_dir_and_name(&request.root)? else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::OpenCode,
            session_id: request.session_id.clone(),
        });
    };

    let initial_budget = request.limits.max_source_scan_bytes;
    let db_path = oc_dir.path().join(&db_filename);
    let mut conn = oc_dir.open_sqlite_leaf_250ms(&db_filename)?;
    if initial_budget < MIN_SQLITE_ROW_OVERHEAD {
        stats.budget_exhausted = true;
        stats.scanned_source_bytes = initial_budget;
        return Err(TranscriptError::Sqlite {
            path: db_path,
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
                Some("source scan byte budget insufficient for SQLite catalog probe".to_owned()),
            ),
        });
    }
    conn.install_scan_budget(initial_budget);
    stats.scanned_source_bytes = MIN_SQLITE_ROW_OVERHEAD;
    let present_tables = match query_allowlisted_tables(&conn, &db_path) {
        Ok(t) => t,
        Err(err) => {
            if is_sqlite_interrupted_err(&err) {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = initial_budget;
            }
            return Err(err);
        }
    };
    let meta = match lookup_opencode_session(
        &conn,
        &db_path,
        &present_tables,
        &request.session_id,
        initial_budget,
        stats,
    ) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return Err(TranscriptError::SessionNotFound {
                harness: Harness::OpenCode,
                session_id: request.session_id.clone(),
            });
        }
        Err(err) => {
            if is_sqlite_interrupted_err(&err) {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = initial_budget;
            }
            return Err(err);
        }
    };

    let fs_updated = oc_dir
        .leaf_modified_time(&db_filename)
        .and_then(system_time_to_rfc3339);
    let created = meta
        .created_at
        .map(|ts| (ts, MetadataProvenance::HarnessMetadata));
    let updated = meta
        .updated_at
        .map(|ts| (ts, MetadataProvenance::HarnessMetadata))
        .or_else(|| fs_updated.map(|ts| (ts, MetadataProvenance::FilesystemMetadata)));
    let compatibility = match meta.version.as_deref() {
        Some(_) => Compatibility::UntestedVersion,
        None => Compatibility::UnknownVersion,
    };
    let session = build_session_record(
        DRIVER_ID,
        Harness::OpenCode,
        &request.session_id,
        meta.version,
        meta.working_directory
            .map(|p| (p, MetadataProvenance::HarnessMetadata)),
        created,
        updated,
        SourceKind::Sqlite,
        &db_path,
        compatibility,
    )?;

    let has_required_tables = match meta.generation {
        OpenCodeGeneration::V2 => present_tables.contains("session_message"),
        // OpenCode v1 stores message envelope metadata in `message` and all
        // turn content blocks in `part`; a v1 store missing `part` lacks its
        // transcript representation and must report `transcript_unavailable`.
        OpenCodeGeneration::V1 => {
            present_tables.contains("message") && present_tables.contains("part")
        }
    };
    if !has_required_tables {
        return Ok(TranscriptPage::unavailable(
            session,
            meta.title,
            Vec::new(),
            false,
        ));
    }
    if stats.budget_exhausted {
        return Ok(empty_budget_truncated_page(
            session,
            meta.title,
            &request.mode,
            Vec::new(),
            false,
        ));
    }

    let page = match meta.generation {
        OpenCodeGeneration::V2 => paginate_v2(
            &conn,
            &db_path,
            present_tables.contains("session_part"),
            session,
            meta.title,
            meta.default_model.as_deref(),
            &request.mode,
            validated_cursor,
            request.limits,
            stop,
            stats,
        )?,
        OpenCodeGeneration::V1 => paginate_v1(
            &conn,
            &db_path,
            session,
            meta.title,
            meta.default_model.as_deref(),
            &request.mode,
            validated_cursor,
            request.limits,
            stop,
            stats,
        )?,
    };
    Ok(page)
}

fn open_opencode_dir_and_name(
    root: &TranscriptRoot,
) -> Result<Option<(AdmittedDir, String)>, TranscriptError> {
    match root {
        TranscriptRoot::Home(home) => {
            let home_dir = match AdmittedDir::open_root(home, false) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let oc_dir = match home_dir.open_relative_dir(Path::new(".local/share/opencode")) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            if !oc_dir.check_optional_regular_leaf("opencode.db")? {
                return Ok(None);
            }
            Ok(Some((oc_dir, "opencode.db".to_owned())))
        }
        TranscriptRoot::SourceRoot(src) => {
            let Some(fname_os) = src.file_name() else {
                let dir = match AdmittedDir::open_root(src, true) {
                    Ok(d) => d,
                    Err(err) if is_not_found_err(&err) => return Ok(None),
                    Err(err) => return Err(err),
                };
                if !dir.check_optional_regular_leaf("opencode.db")? {
                    return Ok(None);
                }
                return Ok(Some((dir, "opencode.db".to_owned())));
            };
            let Some(fname) = fname_os.to_str() else {
                return Err(TranscriptError::UnsafeSource { path: src.clone() });
            };
            let parent = src.parent().unwrap_or_else(|| Path::new("."));
            let parent_base = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let parent_dir = match AdmittedDir::open_root(parent_base, true) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            match parent_dir.classify_child(fname)? {
                None => Ok(None),
                Some(DirEntryKind::RegularFile) => Ok(Some((parent_dir, fname.to_owned()))),
                Some(DirEntryKind::Directory) => {
                    let dir = parent_dir.open_relative_dir(Path::new(fname))?;
                    if !dir.check_optional_regular_leaf("opencode.db")? {
                        return Ok(None);
                    }
                    Ok(Some((dir, "opencode.db".to_owned())))
                }
                Some(DirEntryKind::Other) => {
                    Err(TranscriptError::UnsafeSource { path: src.clone() })
                }
            }
        }
    }
}

fn query_allowlisted_tables(
    conn: &Connection,
    db_path: &Path,
) -> Result<BTreeSet<String>, TranscriptError> {
    let mut stmt =
        conn.prepare(SQL_CHECK_OPENCODE_TABLES)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut rows = stmt.query([]).map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })?;
    let mut set = BTreeSet::new();
    while let Some(row) = rows.next().map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })? {
        let name: String = row.get(0).map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
        set.insert(name);
    }
    Ok(set)
}

fn lookup_opencode_session(
    conn: &Connection,
    db_path: &Path,
    tables: &BTreeSet<String>,
    session_id: &str,
    initial_budget: usize,
    stats: &mut PageReadStats,
) -> Result<Option<OpenCodeSessionMeta>, TranscriptError> {
    if tables.contains("session_v2") {
        if let Some(meta) = query_one_session(
            conn,
            db_path,
            SQL_LOOKUP_SESSION_V2,
            SQL_PRAGMA_COLS_V2,
            SQL_LOOKUP_SESSION_V2_TITLE,
            SQL_LOOKUP_SESSION_V2_MODEL,
            OpenCodeGeneration::V2,
            session_id,
            initial_budget,
            stats,
        )? {
            return Ok(Some(meta));
        }
    }
    if tables.contains("session") {
        if let Some(meta) = query_one_session(
            conn,
            db_path,
            SQL_LOOKUP_SESSION_V1,
            SQL_PRAGMA_COLS_V1,
            SQL_LOOKUP_SESSION_V1_TITLE,
            SQL_LOOKUP_SESSION_V1_MODEL,
            OpenCodeGeneration::V1,
            session_id,
            initial_budget,
            stats,
        )? {
            return Ok(Some(meta));
        }
    }
    Ok(None)
}

type BaseSessionRow = (
    usize,
    Option<Vec<u8>>,
    usize,
    Option<Vec<u8>>,
    Option<i64>,
    Option<i64>,
);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn query_one_session(
    conn: &Connection,
    db_path: &Path,
    sql_base: &str,
    sql_pragma_cols: &str,
    sql_title: &str,
    sql_model: &str,
    generation: OpenCodeGeneration,
    session_id: &str,
    initial_budget: usize,
    stats: &mut PageReadStats,
) -> Result<Option<OpenCodeSessionMeta>, TranscriptError> {
    let avail_before = initial_budget.saturating_sub(stats.scanned_source_bytes);
    if avail_before < MIN_SQLITE_ROW_OVERHEAD {
        stats.scanned_source_bytes = initial_budget;
        stats.budget_exhausted = true;
        return Err(TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source: rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
                None,
            ),
        });
    }
    stats.scanned_source_bytes += MIN_SQLITE_ROW_OVERHEAD;

    let rem_base = initial_budget.saturating_sub(stats.scanned_source_bytes);
    let ver_cap = 256_usize.min(rem_base);
    let dir_cap = MAX_SESSION_FIELD_BYTES.min(rem_base.saturating_sub(ver_cap));
    let row: Option<BaseSessionRow> = conn
        .query_row(
            sql_base,
            params![
                i64::try_from(dir_cap).unwrap_or(0),
                i64::try_from(ver_cap).unwrap_or(0),
                session_id
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4).ok(),
                    r.get(5).ok(),
                ))
            },
        )
        .optional()
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let Some((raw_dir_len, raw_dir_bytes, raw_ver_len, raw_ver_bytes, t_created, t_updated)) = row
    else {
        return Ok(None);
    };

    let raw_base_bytes = raw_dir_len.saturating_add(raw_ver_len);
    if raw_base_bytes > rem_base {
        stats.scanned_source_bytes = initial_budget;
        stats.budget_exhausted = true;
    } else {
        stats.scanned_source_bytes += raw_base_bytes;
    }

    let working_directory = if raw_dir_len <= dir_cap {
        raw_dir_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| sanitize_working_directory(Some(s)))
    } else {
        None
    };
    let version = if raw_ver_len <= ver_cap {
        raw_ver_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| sanitize_harness_version(Some(s)))
    } else {
        None
    };

    stats.scanned_source_bytes = stats
        .scanned_source_bytes
        .saturating_add(MIN_SQLITE_ROW_OVERHEAD)
        .min(initial_budget);
    let (has_title, has_model) = session_optional_columns(conn, db_path, sql_pragma_cols)?;

    let title = if has_title {
        let rem_title = initial_budget.saturating_sub(stats.scanned_source_bytes);
        if rem_title == 0 {
            stats.budget_exhausted = true;
            None
        } else {
            let title_cap = MAX_SESSION_FIELD_BYTES.min(rem_title);
            let title_row: Option<(usize, Option<Vec<u8>>)> = conn
                .query_row(
                    sql_title,
                    params![i64::try_from(title_cap).unwrap_or(0), session_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|source| TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                })?;
            if let Some((raw_title_len, raw_title_bytes)) = title_row {
                if raw_title_len > rem_title {
                    stats.scanned_source_bytes = initial_budget;
                    stats.budget_exhausted = true;
                } else {
                    stats.scanned_source_bytes += raw_title_len;
                }
                scrub_optional_title(raw_title_bytes.as_deref().and_then(decode_utf8_byte_prefix))
            } else {
                None
            }
        }
    } else {
        None
    };

    let default_model = if has_model {
        let rem_model = initial_budget.saturating_sub(stats.scanned_source_bytes);
        if rem_model == 0 {
            stats.budget_exhausted = true;
            None
        } else {
            let model_cap = 256_usize.min(rem_model);
            let model_row: Option<(usize, Option<Vec<u8>>)> = conn
                .query_row(
                    sql_model,
                    params![i64::try_from(model_cap).unwrap_or(0), session_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|source| TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                })?;
            if let Some((raw_model_len, raw_model_bytes)) = model_row {
                if raw_model_len > rem_model {
                    stats.scanned_source_bytes = initial_budget;
                    stats.budget_exhausted = true;
                    None
                } else {
                    stats.scanned_source_bytes += raw_model_len;
                    if raw_model_len <= model_cap {
                        raw_model_bytes
                            .as_deref()
                            .and_then(|b| std::str::from_utf8(b).ok())
                            .filter(|s| !s.trim().is_empty())
                            .map(str::to_owned)
                    } else {
                        None
                    }
                }
            } else {
                None
            }
        }
    } else {
        None
    };

    Ok(Some(OpenCodeSessionMeta {
        generation,
        working_directory,
        title,
        version,
        default_model,
        created_at: t_created.and_then(epoch_ms_to_rfc3339),
        updated_at: t_updated.and_then(epoch_ms_to_rfc3339),
    }))
}

fn session_optional_columns(
    conn: &Connection,
    db_path: &Path,
    sql_pragma_cols: &str,
) -> Result<(bool, bool), TranscriptError> {
    let mut stmt = conn
        .prepare(sql_pragma_cols)
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut rows = stmt.query([]).map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })?;
    let mut has_title = false;
    let mut has_model = false;
    while let Some(row) = rows.next().map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })? {
        if let Ok(col_name) = row.get::<_, String>(1) {
            if col_name == "title" {
                has_title = true;
            } else if col_name == "model" {
                has_model = true;
            }
        }
    }
    Ok((has_title, has_model))
}

fn fetch_rowid_blob_stmt(
    stmt: &mut Statement<'_>,
    db_path: &Path,
    rowid: i64,
) -> Result<Vec<u8>, TranscriptError> {
    let val: Option<Vec<u8>> = stmt
        .query_row(params![rowid], |r| r.get(0))
        .optional()
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?
        .flatten();
    Ok(val.unwrap_or_default())
}

fn fetch_rowid_blob(
    conn: &Connection,
    db_path: &Path,
    sql: &str,
    rowid: i64,
) -> Result<Vec<u8>, TranscriptError> {
    let val: Option<Vec<u8>> = conn
        .query_row(sql, params![rowid], |r| r.get(0))
        .optional()
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?
        .flatten();
    Ok(val.unwrap_or_default())
}

fn mint_opencode_cursor(
    session_id: &str,
    last: &EmittedOpenCodeItem,
) -> Result<String, TranscriptError> {
    encode_cursor(&CursorPayload {
        v: 0,
        driver: DRIVER_ID.to_owned(),
        session_id_sha256: sha256_hex(session_id.as_bytes()),
        seq: last.item.seq(),
        sub_item_ordinal: last.sub_ordinal,
        anchor: CursorAnchor::OpenCode {
            generation: last.generation,
            primary_pos: last.primary_pos,
            resume_same_record: last.has_more_on_same_msg,
            anchored_msg_id: last.msg_id.clone(),
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn load_v2_message_items(
    conn: &Connection,
    db_path: &Path,
    session_id: &str,
    has_part_table: bool,
    default_model: Option<&str>,
    rowid: i64,
    msg_id_valid_exact: Option<&str>,
    msg_type: &str,
    raw_seq: i64,
    time_created: Option<i64>,
    data_len: usize,
    limits: TranscriptLimits,
    scanned_bytes: &mut usize,
    page_truncated: &mut bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Result<MsgLoadOutcome, TranscriptError> {
    if scanned_bytes.saturating_add(MIN_SQLITE_ROW_OVERHEAD) > limits.max_source_scan_bytes {
        return Ok(MsgLoadOutcome::BudgetExceeded);
    }
    let Ok(primary_pos) = u64::try_from(raw_seq) else {
        *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
        return Ok(MsgLoadOutcome::SkippedInvalid);
    };
    if primary_pos > MAX_PRIMARY_POS {
        return Ok(MsgLoadOutcome::BudgetExceeded);
    }
    let Some(msg_id) = msg_id_valid_exact else {
        *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped OpenCode v2 message with invalid or overlong message identifier",
        );
        return Ok(MsgLoadOutcome::SkippedInvalid);
    };
    if data_len > MAX_SQLITE_JSON_BYTES {
        *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped OpenCode v2 message exceeding 8 MiB payload cap",
        );
        return Ok(MsgLoadOutcome::SkippedInvalid);
    }
    let msg_cost = MIN_SQLITE_ROW_OVERHEAD.saturating_add(data_len);
    if scanned_bytes.saturating_add(msg_cost) > limits.max_source_scan_bytes {
        return Ok(MsgLoadOutcome::BudgetExceeded);
    }
    *scanned_bytes += msg_cost;
    let data_bytes = fetch_rowid_blob(conn, db_path, SQL_FETCH_V2_MSG_DATA, rowid)?;

    let parts = if has_part_table {
        match fetch_v2_parts(
            conn,
            db_path,
            session_id,
            msg_id,
            scanned_bytes,
            limits.max_source_scan_bytes,
            warnings,
            warnings_truncated,
        )? {
            PartsFetch::Complete(p) => p,
            PartsFetch::BudgetExceeded => return Ok(MsgLoadOutcome::BudgetExceeded),
        }
    } else {
        Vec::new()
    };

    let blocks = parse_v2_message(
        msg_type,
        time_created,
        &data_bytes,
        &parts,
        default_model,
        warnings,
        warnings_truncated,
    );
    let total = blocks.len();
    let capped = total.min(usize::try_from(MAX_SUB_ITEMS_PER_RECORD).unwrap_or(4096));
    if total > capped {
        *page_truncated = true;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::LineItemsTruncated,
            "truncated OpenCode v2 message exceeding 4096 sub-items",
        );
    }
    let mut items = Vec::with_capacity(capped);
    for (ord, block) in blocks.into_iter().take(capped).enumerate() {
        let Ok(sub_ord) = u16::try_from(ord) else {
            break;
        };
        let Some(seq) = encode_seq(primary_pos, u64::from(sub_ord)) else {
            *page_truncated = true;
            break;
        };
        items.push(EmittedOpenCodeItem {
            item: materialize_raw_block(block, seq, limits.max_item_text_bytes),
            generation: OpenCodeGeneration::V2,
            primary_pos,
            sub_ordinal: sub_ord,
            has_more_on_same_msg: (ord + 1) < capped,
            msg_id: msg_id.to_owned(),
        });
    }
    Ok(MsgLoadOutcome::Items(items))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_v2(
    conn: &Connection,
    db_path: &Path,
    has_part_table: bool,
    session: SessionRecord,
    title: Option<String>,
    default_model: Option<&str>,
    mode: &PageMode,
    validated_cursor: Option<&CursorPayload>,
    limits: TranscriptLimits,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    let mut warnings: Vec<TranscriptWarning> = Vec::new();
    let mut warnings_truncated = false;

    // Fail closed consistently across Forward, After, Tail, and
    // Around if the v2 session has duplicate, non-integer, or negative
    // `session_message.seq` values, and convert VDBE budget interruption on huge
    // unindexed stores cleanly into an empty truncated page.
    let has_ambiguous_seq: bool = match conn.query_row(
        SQL_CHECK_V2_AMBIGUOUS_SEQ,
        params![&session.session_id],
        |r| r.get(0),
    ) {
        Ok(flag) => flag,
        Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
            stats.budget_exhausted = true;
            stats.scanned_source_bytes = limits.max_source_scan_bytes;
            return Ok(empty_budget_truncated_page(
                session,
                title,
                mode,
                warnings,
                warnings_truncated,
            ));
        }
        Err(source) => {
            return Err(TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            });
        }
    };
    if has_ambiguous_seq {
        push_warning(
            &mut warnings,
            &mut warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "OpenCode v2 session contains duplicate or invalid message sequence positions",
        );
        return Ok(TranscriptPage::unavailable(
            session,
            title,
            warnings,
            warnings_truncated,
        ));
    }

    let mut start_seq_i64: i64 = 0;
    let mut skip_through_seq: Option<u64> = None;
    let mut cursor_at_i64_max = false;
    if let Some(cursor) = validated_cursor {
        let CursorAnchor::OpenCode {
            generation,
            primary_pos,
            resume_same_record,
            anchored_msg_id,
        } = &cursor.anchor
        else {
            return Err(TranscriptError::InvalidCursor(
                "cursor anchor kind does not match opencode-sqlite-v2",
            ));
        };
        if *generation != OpenCodeGeneration::V2 {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        let Ok(seq_i64) = i64::try_from(*primary_pos) else {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        };
        let actual_anchor: Option<(String, usize, String)> = match conn
            .query_row(
                SQL_VERIFY_V2_ANCHOR,
                params![&session.session_id, seq_i64],
                |r| {
                    Ok((
                        r.get::<_, String>(0).unwrap_or_default(),
                        r.get::<_, usize>(1).unwrap_or(usize::MAX),
                        r.get::<_, String>(2).unwrap_or_default(),
                    ))
                },
            )
            .optional()
        {
            Ok(anchor) => anchor,
            Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                return Ok(empty_budget_truncated_page(
                    session,
                    title,
                    mode,
                    warnings,
                    warnings_truncated,
                ));
            }
            Err(source) => {
                return Err(TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                });
            }
        };
        let anchor_matches = actual_anchor.is_some_and(|(id_ty, id_len, id_str)| {
            id_ty == "text"
                && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                && is_valid_opencode_msg_id(&id_str)
                && id_str == *anchored_msg_id
        });
        if !anchor_matches {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        // Skip re-reading and charging the completed anchor message when
        // all sub-items on that message were already emitted.
        if *resume_same_record {
            start_seq_i64 = seq_i64;
            skip_through_seq = Some(cursor.seq);
        } else if let Some(next_seq) = seq_i64.checked_add(1) {
            start_seq_i64 = next_seq;
            skip_through_seq = None;
        } else {
            cursor_at_i64_max = true;
        }
    }

    match mode {
        PageMode::Forward { .. } | PageMode::After { .. } => {
            if cursor_at_i64_max {
                return Ok(TranscriptPage {
                    contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
                    session,
                    title,
                    transcript_status: TranscriptStatus::Available,
                    items: Vec::new(),
                    page_truncated: false,
                    has_more: false,
                    next_cursor: None,
                    target_seq_matched: None,
                    warnings,
                    warnings_truncated,
                    observed_at: now_rfc3339(),
                });
            }

            let mut emitted: Vec<EmittedOpenCodeItem> = Vec::new();
            let mut page_bytes: usize = 256;
            let mut page_truncated = false;
            let mut has_more = false;

            let mut stmt = match conn.prepare(SQL_STREAM_V2_META_FORWARD) {
                Ok(s) => s,
                Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                    stats.budget_exhausted = true;
                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                    return Ok(empty_budget_truncated_page(
                        session,
                        title,
                        mode,
                        warnings,
                        warnings_truncated,
                    ));
                }
                Err(source) => {
                    return Err(TranscriptError::Sqlite {
                        path: db_path.to_path_buf(),
                        source,
                    });
                }
            };
            let mut rows = match stmt.query(params![&session.session_id, start_seq_i64]) {
                Ok(r) => r,
                Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                    stats.budget_exhausted = true;
                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                    return Ok(empty_budget_truncated_page(
                        session,
                        title,
                        mode,
                        warnings,
                        warnings_truncated,
                    ));
                }
                Err(source) => {
                    return Err(TranscriptError::Sqlite {
                        path: db_path.to_path_buf(),
                        source,
                    });
                }
            };

            'msgs: loop {
                if stop.is_some_and(PageStop::should_stop) {
                    stats.stopped_by_caller = true;
                    page_truncated = true;
                    has_more = true;
                    break 'msgs;
                }
                let row = match rows.next() {
                    Ok(Some(row)) => row,
                    Ok(None) => break,
                    Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        page_truncated = true;
                        has_more = true;
                        break 'msgs;
                    }
                    Err(source) => {
                        return Err(TranscriptError::Sqlite {
                            path: db_path.to_path_buf(),
                            source,
                        });
                    }
                };
                let rowid: i64 = row.get(0).unwrap_or(0);
                let id_ty: String = row.get(1).unwrap_or_default();
                let id_len: usize = row.get(2).unwrap_or(usize::MAX);
                let raw_msg_id: String = row.get(3).unwrap_or_default();
                let msg_type: String = row.get(4).unwrap_or_default();
                let raw_seq: i64 = row.get(5).unwrap_or(-1);
                let time_created: Option<i64> = row.get(6).ok();
                let data_len: usize = row.get(7).unwrap_or(0);
                let valid_msg_id = (id_ty == "text"
                    && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                    && is_valid_opencode_msg_id(&raw_msg_id))
                .then_some(raw_msg_id.as_str());

                let msg_items = match load_v2_message_items(
                    conn,
                    db_path,
                    &session.session_id,
                    has_part_table,
                    default_model,
                    rowid,
                    valid_msg_id,
                    &msg_type,
                    raw_seq,
                    time_created,
                    data_len,
                    limits,
                    &mut stats.scanned_source_bytes,
                    &mut page_truncated,
                    &mut warnings,
                    &mut warnings_truncated,
                ) {
                    Ok(MsgLoadOutcome::Items(items)) => items,
                    Ok(MsgLoadOutcome::SkippedInvalid) => continue,
                    Ok(MsgLoadOutcome::BudgetExceeded) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        page_truncated = true;
                        has_more = true;
                        break 'msgs;
                    }
                    Err(ref err) if is_sqlite_interrupted_err(err) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        page_truncated = true;
                        has_more = true;
                        break 'msgs;
                    }
                    Err(err) => return Err(err),
                };

                for entry in msg_items {
                    if skip_through_seq.is_some_and(|floor| entry.item.seq() <= floor) {
                        continue;
                    }
                    let b = estimate_item_json_bytes(&entry.item);
                    if emitted.len() >= limits.max_items
                        || page_bytes.saturating_add(b) > limits.max_page_bytes
                    {
                        page_truncated = true;
                        has_more = true;
                        break 'msgs;
                    }
                    page_bytes += b;
                    emitted.push(entry);
                }
            }

            let next_cursor = if let Some(last) = emitted.last() {
                Some(mint_opencode_cursor(&session.session_id, last)?)
            } else {
                None
            };
            Ok(TranscriptPage {
                contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
                session,
                title,
                transcript_status: TranscriptStatus::Available,
                items: emitted.into_iter().map(|e| e.item).collect(),
                page_truncated,
                has_more,
                next_cursor,
                target_seq_matched: None,
                warnings,
                warnings_truncated,
                observed_at: now_rfc3339(),
            })
        }
        PageMode::Tail { last_n } => {
            let effective_n = (*last_n).min(limits.max_items);
            let mut page_truncated = *last_n > limits.max_items;
            let mut rev_items: Vec<EmittedOpenCodeItem> = Vec::new();
            let mut earlier_exists = false;

            let mut stmt = conn.prepare(SQL_STREAM_V2_META_REVERSE).map_err(|source| {
                TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                }
            })?;
            let mut rows = stmt.query(params![&session.session_id]).map_err(|source| {
                TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                }
            })?;

            loop {
                let row = match rows.next() {
                    Ok(Some(row)) => row,
                    Ok(None) => break,
                    Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        earlier_exists = true;
                        if rev_items.len() < *last_n {
                            page_truncated = true;
                        }
                        break;
                    }
                    Err(source) => {
                        return Err(TranscriptError::Sqlite {
                            path: db_path.to_path_buf(),
                            source,
                        });
                    }
                };
                let rowid: i64 = row.get(0).unwrap_or(0);
                let id_ty: String = row.get(1).unwrap_or_default();
                let id_len: usize = row.get(2).unwrap_or(usize::MAX);
                let raw_msg_id: String = row.get(3).unwrap_or_default();
                let msg_type: String = row.get(4).unwrap_or_default();
                let raw_seq: i64 = row.get(5).unwrap_or(-1);
                let time_created: Option<i64> = row.get(6).ok();
                let data_len: usize = row.get(7).unwrap_or(0);
                let valid_msg_id = (id_ty == "text"
                    && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                    && is_valid_opencode_msg_id(&raw_msg_id))
                .then_some(raw_msg_id.as_str());

                if u64::try_from(raw_seq).is_ok_and(|pos| pos > MAX_PRIMARY_POS) {
                    if stats
                        .scanned_source_bytes
                        .saturating_add(MIN_SQLITE_ROW_OVERHEAD)
                        > limits.max_source_scan_bytes
                    {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        earlier_exists = true;
                        if rev_items.len() < *last_n {
                            page_truncated = true;
                        }
                        break;
                    }
                    stats.scanned_source_bytes += MIN_SQLITE_ROW_OVERHEAD;
                    page_truncated = true;
                    continue;
                }
                let msg_items = match load_v2_message_items(
                    conn,
                    db_path,
                    &session.session_id,
                    has_part_table,
                    default_model,
                    rowid,
                    valid_msg_id,
                    &msg_type,
                    raw_seq,
                    time_created,
                    data_len,
                    limits,
                    &mut stats.scanned_source_bytes,
                    &mut page_truncated,
                    &mut warnings,
                    &mut warnings_truncated,
                ) {
                    Ok(MsgLoadOutcome::Items(items)) => items,
                    Ok(MsgLoadOutcome::SkippedInvalid) => continue,
                    Ok(MsgLoadOutcome::BudgetExceeded) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        earlier_exists = true;
                        if rev_items.len() < *last_n {
                            page_truncated = true;
                        }
                        break;
                    }
                    Err(ref err) if is_sqlite_interrupted_err(err) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        earlier_exists = true;
                        if rev_items.len() < *last_n {
                            page_truncated = true;
                        }
                        break;
                    }
                    Err(err) => return Err(err),
                };
                for entry in msg_items.into_iter().rev() {
                    rev_items.push(entry);
                }
                if rev_items.len() > effective_n {
                    earlier_exists = true;
                    break;
                }
            }

            finalize_tail_items(
                session,
                title,
                rev_items,
                effective_n,
                page_truncated,
                earlier_exists,
                limits,
                warnings,
                warnings_truncated,
            )
        }
        PageMode::Around { target_seq } => {
            // Bidirectional bounded scan centered on `target_seq >> 12`
            // so earlier history never starves a later target record.
            let target_primary = (*target_seq >> 12).min(MAX_PRIMARY_POS);
            let target_seq_i64 = i64::try_from(target_primary).unwrap_or(i64::MAX);

            let mut right_stmt = conn.prepare(SQL_STREAM_V2_META_FORWARD).map_err(|source| {
                TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                }
            })?;
            let mut left_stmt = conn
                .prepare(SQL_STREAM_V2_META_BEFORE_DESC)
                .map_err(|source| TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                })?;
            let mut right_rows = right_stmt
                .query(params![&session.session_id, target_seq_i64])
                .map_err(|source| TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                })?;
            let mut left_rows = left_stmt
                .query(params![&session.session_id, target_seq_i64])
                .map_err(|source| TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                })?;

            let mut page_truncated = false;
            let mut left_msgs_rev: Vec<Vec<EmittedOpenCodeItem>> = Vec::new();
            let mut right_msgs: Vec<Vec<EmittedOpenCodeItem>> = Vec::new();
            let mut left_count: usize = 0;
            let mut right_count: usize = 0;
            let mut right_after_target: usize = 0;
            let mut right_exhausted = false;
            let mut left_exhausted = false;
            let mut hit_budget_right = false;
            let mut hit_budget_left = false;

            while (!right_exhausted
                && !hit_budget_right
                && (right_count <= limits.max_items || right_after_target <= limits.max_items))
                || (!left_exhausted && !hit_budget_left && left_count <= limits.max_items)
            {
                if !right_exhausted
                    && !hit_budget_right
                    && (right_count <= limits.max_items || right_after_target <= limits.max_items)
                {
                    match right_rows.next() {
                        Ok(Some(row)) => {
                            let rowid: i64 = row.get(0).unwrap_or(0);
                            let id_ty: String = row.get(1).unwrap_or_default();
                            let id_len: usize = row.get(2).unwrap_or(usize::MAX);
                            let raw_msg_id: String = row.get(3).unwrap_or_default();
                            let msg_type: String = row.get(4).unwrap_or_default();
                            let raw_seq: i64 = row.get(5).unwrap_or(-1);
                            let time_created: Option<i64> = row.get(6).ok();
                            let data_len: usize = row.get(7).unwrap_or(0);
                            let valid_msg_id = (id_ty == "text"
                                && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                                && is_valid_opencode_msg_id(&raw_msg_id))
                            .then_some(raw_msg_id.as_str());

                            match load_v2_message_items(
                                conn,
                                db_path,
                                &session.session_id,
                                has_part_table,
                                default_model,
                                rowid,
                                valid_msg_id,
                                &msg_type,
                                raw_seq,
                                time_created,
                                data_len,
                                limits,
                                &mut stats.scanned_source_bytes,
                                &mut page_truncated,
                                &mut warnings,
                                &mut warnings_truncated,
                            ) {
                                Ok(MsgLoadOutcome::Items(items)) => {
                                    right_count += items.len();
                                    right_after_target +=
                                        items.iter().filter(|e| e.item.seq() > *target_seq).count();
                                    right_msgs.push(items);
                                }
                                Ok(MsgLoadOutcome::SkippedInvalid) => {}
                                Ok(MsgLoadOutcome::BudgetExceeded) => {
                                    stats.budget_exhausted = true;
                                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                    hit_budget_right = true;
                                    page_truncated = true;
                                }
                                Err(ref err) if is_sqlite_interrupted_err(err) => {
                                    stats.budget_exhausted = true;
                                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                    hit_budget_right = true;
                                    page_truncated = true;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                        Ok(None) => {
                            right_exhausted = true;
                        }
                        Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                            stats.budget_exhausted = true;
                            stats.scanned_source_bytes = limits.max_source_scan_bytes;
                            hit_budget_right = true;
                            page_truncated = true;
                        }
                        Err(source) => {
                            return Err(TranscriptError::Sqlite {
                                path: db_path.to_path_buf(),
                                source,
                            });
                        }
                    }
                }

                if !left_exhausted && !hit_budget_left && left_count <= limits.max_items {
                    match left_rows.next() {
                        Ok(Some(row)) => {
                            let rowid: i64 = row.get(0).unwrap_or(0);
                            let id_ty: String = row.get(1).unwrap_or_default();
                            let id_len: usize = row.get(2).unwrap_or(usize::MAX);
                            let raw_msg_id: String = row.get(3).unwrap_or_default();
                            let msg_type: String = row.get(4).unwrap_or_default();
                            let raw_seq: i64 = row.get(5).unwrap_or(-1);
                            let time_created: Option<i64> = row.get(6).ok();
                            let data_len: usize = row.get(7).unwrap_or(0);
                            let valid_msg_id = (id_ty == "text"
                                && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                                && is_valid_opencode_msg_id(&raw_msg_id))
                            .then_some(raw_msg_id.as_str());

                            match load_v2_message_items(
                                conn,
                                db_path,
                                &session.session_id,
                                has_part_table,
                                default_model,
                                rowid,
                                valid_msg_id,
                                &msg_type,
                                raw_seq,
                                time_created,
                                data_len,
                                limits,
                                &mut stats.scanned_source_bytes,
                                &mut page_truncated,
                                &mut warnings,
                                &mut warnings_truncated,
                            ) {
                                Ok(MsgLoadOutcome::Items(items)) => {
                                    left_count += items.len();
                                    left_msgs_rev.push(items);
                                }
                                Ok(MsgLoadOutcome::SkippedInvalid) => {}
                                Ok(MsgLoadOutcome::BudgetExceeded) => {
                                    stats.budget_exhausted = true;
                                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                    hit_budget_left = true;
                                    page_truncated = true;
                                }
                                Err(ref err) if is_sqlite_interrupted_err(err) => {
                                    stats.budget_exhausted = true;
                                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                    hit_budget_left = true;
                                    page_truncated = true;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                        Ok(None) => {
                            left_exhausted = true;
                        }
                        Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                            stats.budget_exhausted = true;
                            stats.scanned_source_bytes = limits.max_source_scan_bytes;
                            hit_budget_left = true;
                            page_truncated = true;
                        }
                        Err(source) => {
                            return Err(TranscriptError::Sqlite {
                                path: db_path.to_path_buf(),
                                source,
                            });
                        }
                    }
                }
            }

            let mut all = Vec::with_capacity(left_count + right_count);
            for msg in left_msgs_rev.into_iter().rev() {
                all.extend(msg);
            }
            for msg in right_msgs {
                all.extend(msg);
            }

            finalize_around_items(
                session,
                title,
                &all,
                *target_seq,
                page_truncated || hit_budget_left || hit_budget_right,
                hit_budget_right || !right_exhausted,
                limits,
                warnings,
                warnings_truncated,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn load_v1_message_items(
    conn: &Connection,
    db_path: &Path,
    session_id: &str,
    default_model: Option<&str>,
    rowid: i64,
    msg_id_valid_exact: Option<&str>,
    primary_pos: u64,
    time_created: Option<i64>,
    data_len: usize,
    limits: TranscriptLimits,
    scanned_bytes: &mut usize,
    page_truncated: &mut bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Result<MsgLoadOutcome, TranscriptError> {
    if scanned_bytes.saturating_add(MIN_SQLITE_ROW_OVERHEAD) > limits.max_source_scan_bytes {
        return Ok(MsgLoadOutcome::BudgetExceeded);
    }
    if primary_pos > MAX_PRIMARY_POS {
        return Ok(MsgLoadOutcome::BudgetExceeded);
    }
    let Some(msg_id) = msg_id_valid_exact else {
        *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped OpenCode v1 message with invalid or overlong message identifier",
        );
        return Ok(MsgLoadOutcome::SkippedInvalid);
    };
    if data_len > MAX_SQLITE_JSON_BYTES {
        *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped OpenCode v1 message exceeding 8 MiB payload cap",
        );
        return Ok(MsgLoadOutcome::SkippedInvalid);
    }
    let msg_cost = MIN_SQLITE_ROW_OVERHEAD.saturating_add(data_len);
    if scanned_bytes.saturating_add(msg_cost) > limits.max_source_scan_bytes {
        return Ok(MsgLoadOutcome::BudgetExceeded);
    }
    *scanned_bytes += msg_cost;
    let data_bytes = fetch_rowid_blob(conn, db_path, SQL_FETCH_V1_MSG_DATA, rowid)?;

    let parts = match fetch_v1_parts(
        conn,
        db_path,
        session_id,
        msg_id,
        scanned_bytes,
        limits.max_source_scan_bytes,
        warnings,
        warnings_truncated,
    )? {
        PartsFetch::Complete(p) => p,
        PartsFetch::BudgetExceeded => return Ok(MsgLoadOutcome::BudgetExceeded),
    };

    let blocks = parse_v1_message(
        time_created,
        &data_bytes,
        &parts,
        default_model,
        warnings,
        warnings_truncated,
    );
    let total = blocks.len();
    let capped = total.min(usize::try_from(MAX_SUB_ITEMS_PER_RECORD).unwrap_or(4096));
    if total > capped {
        *page_truncated = true;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::LineItemsTruncated,
            "truncated OpenCode v1 message exceeding 4096 sub-items",
        );
    }
    let mut items = Vec::with_capacity(capped);
    for (ord, block) in blocks.into_iter().take(capped).enumerate() {
        let Ok(sub_ord) = u16::try_from(ord) else {
            break;
        };
        let Some(seq) = encode_seq(primary_pos, u64::from(sub_ord)) else {
            *page_truncated = true;
            break;
        };
        items.push(EmittedOpenCodeItem {
            item: materialize_raw_block(block, seq, limits.max_item_text_bytes),
            generation: OpenCodeGeneration::V1,
            primary_pos,
            sub_ordinal: sub_ord,
            has_more_on_same_msg: (ord + 1) < capped,
            msg_id: msg_id.to_owned(),
        });
    }
    Ok(MsgLoadOutcome::Items(items))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_v1(
    conn: &Connection,
    db_path: &Path,
    session: SessionRecord,
    title: Option<String>,
    default_model: Option<&str>,
    mode: &PageMode,
    validated_cursor: Option<&CursorPayload>,
    limits: TranscriptLimits,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    let mut warnings: Vec<TranscriptWarning> = Vec::new();
    let mut warnings_truncated = false;

    // Newest-first stream for OpenCode v1 Tail while preserving
    // global ascending rank `msg_ordinal = total_msgs - 1 - rev_idx`.
    if let PageMode::Tail { last_n } = mode {
        let total_i64: i64 =
            match conn.query_row(SQL_COUNT_V1_MESSAGES, params![&session.session_id], |r| {
                r.get(0)
            }) {
                Ok(n) => n,
                Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                    stats.budget_exhausted = true;
                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                    return Ok(empty_budget_truncated_page(
                        session,
                        title,
                        mode,
                        warnings,
                        warnings_truncated,
                    ));
                }
                Err(source) => {
                    return Err(TranscriptError::Sqlite {
                        path: db_path.to_path_buf(),
                        source,
                    });
                }
            };
        let total_msgs = u64::try_from(total_i64).unwrap_or(0);
        return paginate_v1_tail_with_total(
            conn,
            db_path,
            total_msgs,
            *last_n,
            session,
            title,
            default_model,
            limits,
            stats,
            warnings,
            warnings_truncated,
        );
    }

    // Bidirectional bounded scan centered on `target_seq >> 12` for OpenCode v1.
    if let PageMode::Around { target_seq } = mode {
        let total_i64: i64 =
            match conn.query_row(SQL_COUNT_V1_MESSAGES, params![&session.session_id], |r| {
                r.get(0)
            }) {
                Ok(n) => n,
                Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                    stats.budget_exhausted = true;
                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                    return Ok(empty_budget_truncated_page(
                        session,
                        title,
                        mode,
                        warnings,
                        warnings_truncated,
                    ));
                }
                Err(source) => {
                    return Err(TranscriptError::Sqlite {
                        path: db_path.to_path_buf(),
                        source,
                    });
                }
            };
        let total_msgs = u64::try_from(total_i64).unwrap_or(0);
        if total_msgs == 0 {
            return Ok(TranscriptPage {
                contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
                session,
                title,
                transcript_status: TranscriptStatus::Available,
                items: Vec::new(),
                page_truncated: false,
                has_more: false,
                next_cursor: None,
                target_seq_matched: Some(false),
                warnings,
                warnings_truncated,
                observed_at: now_rfc3339(),
            });
        }

        let center_ord = (*target_seq >> 12).min(total_msgs - 1);
        let right_offset_i64 = i64::try_from(center_ord).unwrap_or(i64::MAX);
        let left_offset_i64 = i64::try_from(total_msgs - center_ord).unwrap_or(i64::MAX);

        let mut right_stmt =
            conn.prepare(SQL_STREAM_V1_META_FORWARD)
                .map_err(|source| TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                })?;
        let mut left_stmt = conn
            .prepare(SQL_STREAM_V1_META_REVERSE_OFFSET)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
        let mut right_rows = right_stmt
            .query(params![&session.session_id, right_offset_i64])
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
        let mut left_rows = left_stmt
            .query(params![&session.session_id, left_offset_i64])
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;

        let mut page_truncated = false;
        let mut left_msgs_rev: Vec<Vec<EmittedOpenCodeItem>> = Vec::new();
        let mut right_msgs: Vec<Vec<EmittedOpenCodeItem>> = Vec::new();
        let mut left_count: usize = 0;
        let mut right_count: usize = 0;
        let mut right_after_target: usize = 0;
        let mut cur_right_ord: u64 = center_ord;
        let mut left_step: u64 = 0;
        let mut right_exhausted = false;
        let mut left_exhausted = center_ord == 0;
        let mut hit_budget_right = false;
        let mut hit_budget_left = false;

        while (!right_exhausted
            && !hit_budget_right
            && (right_count <= limits.max_items || right_after_target <= limits.max_items))
            || (!left_exhausted && !hit_budget_left && left_count <= limits.max_items)
        {
            if !right_exhausted
                && !hit_budget_right
                && (right_count <= limits.max_items || right_after_target <= limits.max_items)
            {
                match right_rows.next() {
                    Ok(Some(row)) => {
                        let rowid: i64 = row.get(0).unwrap_or(0);
                        let id_ty: String = row.get(1).unwrap_or_default();
                        let id_len: usize = row.get(2).unwrap_or(usize::MAX);
                        let raw_msg_id: String = row.get(3).unwrap_or_default();
                        let time_created: Option<i64> = row.get(4).ok();
                        let data_len: usize = row.get(5).unwrap_or(0);
                        let valid_msg_id = (id_ty == "text"
                            && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                            && is_valid_opencode_msg_id(&raw_msg_id))
                        .then_some(raw_msg_id.as_str());
                        let primary_pos = cur_right_ord;
                        cur_right_ord = cur_right_ord.saturating_add(1);

                        match load_v1_message_items(
                            conn,
                            db_path,
                            &session.session_id,
                            default_model,
                            rowid,
                            valid_msg_id,
                            primary_pos,
                            time_created,
                            data_len,
                            limits,
                            &mut stats.scanned_source_bytes,
                            &mut page_truncated,
                            &mut warnings,
                            &mut warnings_truncated,
                        ) {
                            Ok(MsgLoadOutcome::Items(items)) => {
                                right_count += items.len();
                                right_after_target +=
                                    items.iter().filter(|e| e.item.seq() > *target_seq).count();
                                right_msgs.push(items);
                            }
                            Ok(MsgLoadOutcome::SkippedInvalid) => {}
                            Ok(MsgLoadOutcome::BudgetExceeded) => {
                                stats.budget_exhausted = true;
                                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                hit_budget_right = true;
                                page_truncated = true;
                            }
                            Err(ref err) if is_sqlite_interrupted_err(err) => {
                                stats.budget_exhausted = true;
                                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                hit_budget_right = true;
                                page_truncated = true;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    Ok(None) => {
                        right_exhausted = true;
                    }
                    Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        hit_budget_right = true;
                        page_truncated = true;
                    }
                    Err(source) => {
                        return Err(TranscriptError::Sqlite {
                            path: db_path.to_path_buf(),
                            source,
                        });
                    }
                }
            }

            if !left_exhausted && !hit_budget_left && left_count <= limits.max_items {
                let Some(primary_pos) = center_ord.checked_sub(1 + left_step) else {
                    left_exhausted = true;
                    continue;
                };
                match left_rows.next() {
                    Ok(Some(row)) => {
                        left_step += 1;
                        let rowid: i64 = row.get(0).unwrap_or(0);
                        let id_ty: String = row.get(1).unwrap_or_default();
                        let id_len: usize = row.get(2).unwrap_or(usize::MAX);
                        let raw_msg_id: String = row.get(3).unwrap_or_default();
                        let time_created: Option<i64> = row.get(4).ok();
                        let data_len: usize = row.get(5).unwrap_or(0);
                        let valid_msg_id = (id_ty == "text"
                            && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                            && is_valid_opencode_msg_id(&raw_msg_id))
                        .then_some(raw_msg_id.as_str());

                        match load_v1_message_items(
                            conn,
                            db_path,
                            &session.session_id,
                            default_model,
                            rowid,
                            valid_msg_id,
                            primary_pos,
                            time_created,
                            data_len,
                            limits,
                            &mut stats.scanned_source_bytes,
                            &mut page_truncated,
                            &mut warnings,
                            &mut warnings_truncated,
                        ) {
                            Ok(MsgLoadOutcome::Items(items)) => {
                                left_count += items.len();
                                left_msgs_rev.push(items);
                            }
                            Ok(MsgLoadOutcome::SkippedInvalid) => {}
                            Ok(MsgLoadOutcome::BudgetExceeded) => {
                                stats.budget_exhausted = true;
                                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                hit_budget_left = true;
                                page_truncated = true;
                            }
                            Err(ref err) if is_sqlite_interrupted_err(err) => {
                                stats.budget_exhausted = true;
                                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                                hit_budget_left = true;
                                page_truncated = true;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    Ok(None) => {
                        left_exhausted = true;
                    }
                    Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        hit_budget_left = true;
                        page_truncated = true;
                    }
                    Err(source) => {
                        return Err(TranscriptError::Sqlite {
                            path: db_path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
        }

        let mut all = Vec::with_capacity(left_count + right_count);
        for msg in left_msgs_rev.into_iter().rev() {
            all.extend(msg);
        }
        for msg in right_msgs {
            all.extend(msg);
        }

        return finalize_around_items(
            session,
            title,
            &all,
            *target_seq,
            page_truncated || hit_budget_left || hit_budget_right,
            hit_budget_right || !right_exhausted,
            limits,
            warnings,
            warnings_truncated,
        );
    }

    let mut start_ordinal: u64 = 0;
    let mut skip_through_seq: Option<u64> = None;
    if let Some(cursor) = validated_cursor {
        let CursorAnchor::OpenCode {
            generation,
            primary_pos,
            resume_same_record,
            anchored_msg_id,
        } = &cursor.anchor
        else {
            return Err(TranscriptError::InvalidCursor(
                "cursor anchor kind does not match opencode-sqlite-v2",
            ));
        };
        if *generation != OpenCodeGeneration::V1 {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        let Ok(offset_i64) = i64::try_from(*primary_pos) else {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        };
        let actual_anchor: Option<(String, usize, String)> = match conn
            .query_row(
                SQL_VERIFY_V1_ANCHOR,
                params![&session.session_id, offset_i64],
                |r| {
                    Ok((
                        r.get::<_, String>(0).unwrap_or_default(),
                        r.get::<_, usize>(1).unwrap_or(usize::MAX),
                        r.get::<_, String>(2).unwrap_or_default(),
                    ))
                },
            )
            .optional()
        {
            Ok(anchor) => anchor,
            Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                return Ok(empty_budget_truncated_page(
                    session,
                    title,
                    mode,
                    warnings,
                    warnings_truncated,
                ));
            }
            Err(source) => {
                return Err(TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                });
            }
        };
        let anchor_matches = actual_anchor.is_some_and(|(id_ty, id_len, id_str)| {
            id_ty == "text"
                && id_len <= MAX_OPENCODE_MSG_ID_BYTES
                && is_valid_opencode_msg_id(&id_str)
                && id_str == *anchored_msg_id
        });
        if !anchor_matches {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        // Advance past completed anchor messages without re-reading them.
        if *resume_same_record {
            start_ordinal = *primary_pos;
            skip_through_seq = Some(cursor.seq);
        } else {
            start_ordinal = primary_pos.saturating_add(1);
            skip_through_seq = None;
        }
    }

    let offset_i64 = i64::try_from(start_ordinal).unwrap_or(i64::MAX);
    let mut stmt =
        conn.prepare(SQL_STREAM_V1_META_FORWARD)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut rows = stmt
        .query(params![&session.session_id, offset_i64])
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;

    let mut emitted: Vec<EmittedOpenCodeItem> = Vec::new();
    let mut page_bytes: usize = 256;
    let mut page_truncated = false;
    let mut stopped_early = false;

    let mut current_ordinal = start_ordinal;
    'v1_loop: loop {
        if stop.is_some_and(PageStop::should_stop) {
            stats.stopped_by_caller = true;
            page_truncated = true;
            stopped_early = true;
            break 'v1_loop;
        }
        let row = match rows.next() {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                page_truncated = true;
                stopped_early = true;
                break 'v1_loop;
            }
            Err(source) => {
                return Err(TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                });
            }
        };
        let rowid: i64 = row.get(0).unwrap_or(0);
        let id_ty: String = row.get(1).unwrap_or_default();
        let id_len: usize = row.get(2).unwrap_or(usize::MAX);
        let raw_msg_id: String = row.get(3).unwrap_or_default();
        let time_created: Option<i64> = row.get(4).ok();
        let data_len: usize = row.get(5).unwrap_or(0);
        let valid_msg_id = (id_ty == "text"
            && id_len <= MAX_OPENCODE_MSG_ID_BYTES
            && is_valid_opencode_msg_id(&raw_msg_id))
        .then_some(raw_msg_id.as_str());
        let primary_pos = current_ordinal;
        current_ordinal = current_ordinal.saturating_add(1);

        let msg_items = match load_v1_message_items(
            conn,
            db_path,
            &session.session_id,
            default_model,
            rowid,
            valid_msg_id,
            primary_pos,
            time_created,
            data_len,
            limits,
            &mut stats.scanned_source_bytes,
            &mut page_truncated,
            &mut warnings,
            &mut warnings_truncated,
        ) {
            Ok(MsgLoadOutcome::Items(items)) => items,
            Ok(MsgLoadOutcome::SkippedInvalid) => continue,
            Ok(MsgLoadOutcome::BudgetExceeded) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                page_truncated = true;
                stopped_early = true;
                break 'v1_loop;
            }
            Err(ref err) if is_sqlite_interrupted_err(err) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                page_truncated = true;
                stopped_early = true;
                break 'v1_loop;
            }
            Err(err) => return Err(err),
        };

        for entry in msg_items {
            if skip_through_seq.is_some_and(|floor| entry.item.seq() <= floor) {
                continue;
            }
            let b = estimate_item_json_bytes(&entry.item);
            if emitted.len() >= limits.max_items
                || page_bytes.saturating_add(b) > limits.max_page_bytes
            {
                page_truncated = true;
                stopped_early = true;
                break 'v1_loop;
            }
            page_bytes += b;
            emitted.push(entry);
        }
    }

    let next_cursor = if let Some(last) = emitted.last() {
        Some(mint_opencode_cursor(&session.session_id, last)?)
    } else {
        None
    };
    Ok(TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title,
        transcript_status: TranscriptStatus::Available,
        items: emitted.into_iter().map(|e| e.item).collect(),
        page_truncated,
        has_more: stopped_early,
        next_cursor,
        target_seq_matched: None,
        warnings,
        warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

#[allow(clippy::too_many_arguments)]
fn finalize_tail_items(
    session: SessionRecord,
    title: Option<String>,
    mut rev_items: Vec<EmittedOpenCodeItem>,
    effective_n: usize,
    mut page_truncated: bool,
    mut earlier_exists: bool,
    limits: TranscriptLimits,
    warnings: Vec<TranscriptWarning>,
    warnings_truncated: bool,
) -> Result<TranscriptPage, TranscriptError> {
    if rev_items.len() > effective_n {
        earlier_exists = true;
        rev_items.truncate(effective_n);
    }
    let mut kept_rev = Vec::with_capacity(rev_items.len());
    let mut page_bytes: usize = 256;
    for entry in rev_items {
        let b = estimate_item_json_bytes(&entry.item);
        if page_bytes.saturating_add(b) > limits.max_page_bytes {
            page_truncated = true;
            earlier_exists = true;
            break;
        }
        page_bytes += b;
        kept_rev.push(entry);
    }
    kept_rev.reverse();
    let next_cursor = if let Some(last) = kept_rev.last() {
        Some(mint_opencode_cursor(&session.session_id, last)?)
    } else {
        None
    };
    Ok(TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title,
        transcript_status: TranscriptStatus::Available,
        items: kept_rev.into_iter().map(|e| e.item).collect(),
        page_truncated,
        has_more: earlier_exists,
        next_cursor,
        target_seq_matched: None,
        warnings,
        warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

#[allow(clippy::too_many_arguments)]
fn finalize_around_items(
    session: SessionRecord,
    title: Option<String>,
    all: &[EmittedOpenCodeItem],
    target_seq: u64,
    mut page_truncated: bool,
    stopped_early: bool,
    limits: TranscriptLimits,
    warnings: Vec<TranscriptWarning>,
    warnings_truncated: bool,
) -> Result<TranscriptPage, TranscriptError> {
    let (selected, exact_match, window_clipped, has_more_after) =
        select_around_window(all, target_seq, limits, |e| &e.item);
    if window_clipped {
        page_truncated = true;
    }
    let has_more = has_more_after || stopped_early;
    let next_cursor = if let Some(last) = selected.last() {
        Some(mint_opencode_cursor(&session.session_id, last)?)
    } else {
        None
    };
    let target_seq_matched = Some(!selected.is_empty() && exact_match);
    Ok(TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title,
        transcript_status: TranscriptStatus::Available,
        items: selected.into_iter().map(|e| e.item).collect(),
        page_truncated,
        has_more,
        next_cursor,
        target_seq_matched,
        warnings,
        warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

struct V2PartRow {
    part_type: String,
    call_id: Option<String>,
    time_created: Option<i64>,
    data: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn fetch_v2_parts(
    conn: &Connection,
    db_path: &Path,
    session_id: &str,
    msg_id: &str,
    scanned_bytes: &mut usize,
    max_scan_bytes: usize,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Result<PartsFetch<V2PartRow>, TranscriptError> {
    // Stream part metadata and data concurrently with explicit per-row
    // overhead accounting (`MIN_SQLITE_ROW_OVERHEAD + len`) inside the loop so
    // even 0-byte parts cannot traverse or allocate past `max_scan_bytes`.
    let mut meta_stmt =
        conn.prepare(SQL_STREAM_V2_PART_META)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut data_stmt =
        conn.prepare(SQL_FETCH_V2_PART_DATA)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut rows = meta_stmt
        .query(params![session_id, msg_id])
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })? {
        let rowid: i64 = row.get(0).unwrap_or(0);
        let part_type: String = row.get(1).unwrap_or_default();
        let call_id: Option<String> = row.get(2).ok();
        let time_created: Option<i64> = row.get(3).ok();
        let len: usize = row.get(4).unwrap_or(0);

        if scanned_bytes.saturating_add(MIN_SQLITE_ROW_OVERHEAD) > max_scan_bytes {
            return Ok(PartsFetch::BudgetExceeded);
        }
        if len > MAX_SQLITE_JSON_BYTES {
            *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
            push_warning(
                warnings,
                warnings_truncated,
                DRIVER_ID,
                TranscriptWarningCode::MalformedItemSkipped,
                "skipped OpenCode v2 part exceeding 8 MiB payload cap",
            );
            continue;
        }
        let row_cost = MIN_SQLITE_ROW_OVERHEAD.saturating_add(len);
        if scanned_bytes.saturating_add(row_cost) > max_scan_bytes {
            return Ok(PartsFetch::BudgetExceeded);
        }
        *scanned_bytes += row_cost;
        let data = fetch_rowid_blob_stmt(&mut data_stmt, db_path, rowid)?;
        out.push(V2PartRow {
            part_type,
            call_id,
            time_created,
            data,
        });
    }
    Ok(PartsFetch::Complete(out))
}

struct V1PartRow {
    time_created: Option<i64>,
    data: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn fetch_v1_parts(
    conn: &Connection,
    db_path: &Path,
    session_id: &str,
    msg_id: &str,
    scanned_bytes: &mut usize,
    max_scan_bytes: usize,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Result<PartsFetch<V1PartRow>, TranscriptError> {
    // Stream part metadata and data concurrently with explicit per-row
    // overhead accounting (`MIN_SQLITE_ROW_OVERHEAD + len`) inside the loop.
    let mut meta_stmt =
        conn.prepare(SQL_STREAM_V1_PART_META)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut data_stmt =
        conn.prepare(SQL_FETCH_V1_PART_DATA)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut rows = meta_stmt
        .query(params![session_id, msg_id])
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })? {
        let rowid: i64 = row.get(0).unwrap_or(0);
        let time_created: Option<i64> = row.get(1).ok();
        let len: usize = row.get(2).unwrap_or(0);

        if scanned_bytes.saturating_add(MIN_SQLITE_ROW_OVERHEAD) > max_scan_bytes {
            return Ok(PartsFetch::BudgetExceeded);
        }
        if len > MAX_SQLITE_JSON_BYTES {
            *scanned_bytes += MIN_SQLITE_ROW_OVERHEAD;
            push_warning(
                warnings,
                warnings_truncated,
                DRIVER_ID,
                TranscriptWarningCode::MalformedItemSkipped,
                "skipped OpenCode v1 part exceeding 8 MiB payload cap",
            );
            continue;
        }
        let row_cost = MIN_SQLITE_ROW_OVERHEAD.saturating_add(len);
        if scanned_bytes.saturating_add(row_cost) > max_scan_bytes {
            return Ok(PartsFetch::BudgetExceeded);
        }
        *scanned_bytes += row_cost;
        let data = fetch_rowid_blob_stmt(&mut data_stmt, db_path, rowid)?;
        out.push(V1PartRow { time_created, data });
    }
    Ok(PartsFetch::Complete(out))
}

fn extract_model_string(val: Option<&Value>, fallback: Option<&str>) -> Option<String> {
    if let Some(v) = val {
        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
            return Some(s.to_owned());
        }
        if let Some(obj) = v.as_object() {
            if let Some(mid) = obj
                .get("modelID")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Some(mid.to_owned());
            }
        }
    }
    fallback.map(str::to_owned)
}

#[allow(clippy::too_many_lines)]
fn parse_v2_message(
    msg_type: &str,
    time_created: Option<i64>,
    data_bytes: &[u8],
    parts: &[V2PartRow],
    default_model: Option<&str>,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Vec<RawTurnBlock> {
    // DDR-0004: exclude prompt-scaffolding & idle/synthetic rows.
    if matches!(msg_type, "system" | "idle" | "synthetic") {
        return Vec::new();
    }
    let timestamp = time_created.and_then(epoch_ms_to_rfc3339);
    let obj = if data_bytes.is_empty() {
        serde_json::Map::new()
    } else if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(data_bytes) {
        map
    } else {
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped malformed OpenCode v2 message JSON",
        );
        return Vec::new();
    };

    let mut blocks = Vec::new();
    match msg_type {
        "user" => {
            let inline_text = obj
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if let Some(text) = inline_text {
                blocks.push(RawTurnBlock::User {
                    timestamp: timestamp.clone(),
                    text: text.to_owned(),
                    pre_truncated: false,
                });
            } else {
                // Only accept externalized parts whose column `part_type` AND
                // JSON `"type"` (when present) equal `"text"`; strictly exclude
                // `"system"`, `"synthetic"`, or any non-`"text"` part.
                for part in parts {
                    if part.part_type != "text" {
                        continue;
                    }
                    if let Ok(Value::Object(pobj)) = serde_json::from_slice::<Value>(&part.data) {
                        let json_ptype = pobj.get("type").and_then(Value::as_str).unwrap_or("text");
                        if json_ptype != "text" {
                            continue;
                        }
                        if let Some(text) = pobj
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            blocks.push(RawTurnBlock::User {
                                timestamp: part
                                    .time_created
                                    .and_then(epoch_ms_to_rfc3339)
                                    .or_else(|| timestamp.clone()),
                                text: text.to_owned(),
                                pre_truncated: false,
                            });
                        }
                    }
                }
            }
        }
        "assistant" => {
            let model = extract_model_string(obj.get("model"), default_model);
            if let Some(content_arr) = obj.get("content").and_then(Value::as_array) {
                for item in content_arr {
                    if let Some(b) = item.as_object() {
                        append_opencode_part_blocks(
                            b,
                            "assistant",
                            model.as_deref(),
                            timestamp.as_deref(),
                            None,
                            &mut blocks,
                        );
                    }
                }
            } else if let Some(text) = obj
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                blocks.push(RawTurnBlock::Assistant {
                    timestamp: timestamp.clone(),
                    text: text.to_owned(),
                    model: model.clone(),
                    pre_truncated: false,
                });
            }
            for part in parts {
                if matches!(part.part_type.as_str(), "system" | "synthetic" | "idle") {
                    continue;
                }
                if let Ok(Value::Object(pobj)) = serde_json::from_slice::<Value>(&part.data) {
                    let pts = part
                        .time_created
                        .and_then(epoch_ms_to_rfc3339)
                        .or_else(|| timestamp.clone());
                    append_opencode_part_blocks(
                        &pobj,
                        "assistant",
                        model.as_deref(),
                        pts.as_deref(),
                        part.call_id.as_deref(),
                        &mut blocks,
                    );
                }
            }
        }
        "shell" => {
            let call_id = obj
                .get("shellID")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let cmd = obj
                .get("command")
                .and_then(Value::as_str)
                .map(str::to_owned);
            blocks.push(RawTurnBlock::ToolCall {
                timestamp: timestamp.clone(),
                tool_name: "shell".to_owned(),
                call_id: call_id.clone(),
                arguments_preview: cmd,
                pre_truncated: false,
            });
            let output = obj.get("output").and_then(json_value_to_preview);
            let exit = obj.get("exit").and_then(Value::as_i64);
            if output.is_some() || exit.is_some() {
                blocks.push(RawTurnBlock::ToolResult {
                    timestamp,
                    tool_name: Some("shell".to_owned()),
                    call_id,
                    is_error: exit.map(|c| c != 0),
                    output_preview: output,
                    pre_truncated: false,
                });
            }
        }
        "compaction" | "model-switched" | "location-switched" => {
            let detail = obj
                .get("summary")
                .or_else(|| obj.get("location"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| extract_model_string(obj.get("model"), None));
            blocks.push(RawTurnBlock::SystemEvent {
                timestamp,
                event_kind: msg_type.to_owned(),
                detail,
                pre_truncated: false,
            });
        }
        _ => {}
    }
    blocks
}

fn parse_v1_message(
    time_created: Option<i64>,
    data_bytes: &[u8],
    parts: &[V1PartRow],
    default_model: Option<&str>,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Vec<RawTurnBlock> {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(data_bytes) else {
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped malformed OpenCode v1 message JSON",
        );
        return Vec::new();
    };
    let role = obj.get("role").and_then(Value::as_str).unwrap_or("");
    if role == "system" || (role != "user" && role != "assistant") {
        return Vec::new();
    }
    let timestamp = time_created.and_then(epoch_ms_to_rfc3339);
    let model = obj
        .get("modelID")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(default_model)
        .map(str::to_owned);

    let mut blocks = Vec::new();
    for part in parts {
        let Ok(Value::Object(pobj)) = serde_json::from_slice::<Value>(&part.data) else {
            push_warning(
                warnings,
                warnings_truncated,
                DRIVER_ID,
                TranscriptWarningCode::MalformedItemSkipped,
                "skipped malformed OpenCode v1 part JSON",
            );
            continue;
        };
        let pts = part
            .time_created
            .and_then(epoch_ms_to_rfc3339)
            .or_else(|| timestamp.clone());
        append_opencode_part_blocks(
            &pobj,
            role,
            model.as_deref(),
            pts.as_deref(),
            None,
            &mut blocks,
        );
    }
    blocks
}

fn append_opencode_part_blocks(
    pobj: &serde_json::Map<String, Value>,
    role: &str,
    model: Option<&str>,
    timestamp: Option<&str>,
    fallback_call_id: Option<&str>,
    blocks: &mut Vec<RawTurnBlock>,
) {
    let ts = timestamp.map(str::to_owned);
    match pobj.get("type").and_then(Value::as_str) {
        Some("text") => {
            if let Some(text) = pobj
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                if role == "user" {
                    blocks.push(RawTurnBlock::User {
                        timestamp: ts,
                        text: text.to_owned(),
                        pre_truncated: false,
                    });
                } else {
                    blocks.push(RawTurnBlock::Assistant {
                        timestamp: ts,
                        text: text.to_owned(),
                        model: model.map(str::to_owned),
                        pre_truncated: false,
                    });
                }
            }
        }
        Some("reasoning") => {
            let text = pobj
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            blocks.push(RawTurnBlock::Reasoning {
                timestamp: ts,
                summary_text: text.map(str::to_owned),
                redacted: text.is_none(),
                pre_truncated: false,
            });
        }
        Some("tool") => {
            let tool_name = pobj
                .get("name")
                .or_else(|| pobj.get("tool"))
                .and_then(Value::as_str)
                .unwrap_or("tool");
            let call_id = pobj
                .get("id")
                .or_else(|| pobj.get("callID"))
                .and_then(Value::as_str)
                .or(fallback_call_id)
                .map(str::to_owned);
            let state = pobj.get("state").and_then(Value::as_object);
            let args = state
                .and_then(|st| st.get("input"))
                .and_then(json_value_to_preview);
            blocks.push(RawTurnBlock::ToolCall {
                timestamp: ts.clone(),
                tool_name: tool_name.to_owned(),
                call_id: call_id.clone(),
                arguments_preview: args,
                pre_truncated: false,
            });
            if let Some(st) = state {
                let status = st.get("status").and_then(Value::as_str).unwrap_or("");
                let err_val = st.get("error").and_then(json_value_to_preview);
                let out_val = st.get("output").and_then(json_value_to_preview);
                if out_val.is_some() || err_val.is_some() || matches!(status, "completed" | "error")
                {
                    let is_err = status.eq_ignore_ascii_case("error") || err_val.is_some();
                    blocks.push(RawTurnBlock::ToolResult {
                        timestamp: ts,
                        tool_name: Some(tool_name.to_owned()),
                        call_id,
                        is_error: Some(is_err),
                        output_preview: out_val.or(err_val),
                        pre_truncated: false,
                    });
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_v1_tail_with_total(
    conn: &Connection,
    db_path: &Path,
    total_msgs: u64,
    last_n: usize,
    session: SessionRecord,
    title: Option<String>,
    default_model: Option<&str>,
    limits: TranscriptLimits,
    stats: &mut PageReadStats,
    mut warnings: Vec<TranscriptWarning>,
    mut warnings_truncated: bool,
) -> Result<TranscriptPage, TranscriptError> {
    let effective_n = last_n.min(limits.max_items);
    let mut page_truncated = last_n > limits.max_items;
    let mut rev_items: Vec<EmittedOpenCodeItem> = Vec::new();
    let mut earlier_exists = false;

    let mut stmt =
        conn.prepare(SQL_STREAM_V1_META_REVERSE)
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;
    let mut rows =
        stmt.query(params![&session.session_id])
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?;

    let mut rev_idx: u64 = 0;
    loop {
        let row = match rows.next() {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                earlier_exists = true;
                if rev_items.len() < last_n {
                    page_truncated = true;
                }
                break;
            }
            Err(source) => {
                return Err(TranscriptError::Sqlite {
                    path: db_path.to_path_buf(),
                    source,
                });
            }
        };
        let rowid: i64 = row.get(0).unwrap_or(0);
        let id_ty: String = row.get(1).unwrap_or_default();
        let id_len: usize = row.get(2).unwrap_or(usize::MAX);
        let raw_msg_id: String = row.get(3).unwrap_or_default();
        let time_created: Option<i64> = row.get(4).ok();
        let data_len: usize = row.get(5).unwrap_or(0);
        let valid_msg_id = (id_ty == "text"
            && id_len <= MAX_OPENCODE_MSG_ID_BYTES
            && is_valid_opencode_msg_id(&raw_msg_id))
        .then_some(raw_msg_id.as_str());
        let Some(primary_pos) = total_msgs.checked_sub(1 + rev_idx) else {
            break;
        };
        rev_idx += 1;

        if primary_pos > MAX_PRIMARY_POS {
            if stats
                .scanned_source_bytes
                .saturating_add(MIN_SQLITE_ROW_OVERHEAD)
                > limits.max_source_scan_bytes
            {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                earlier_exists = true;
                if rev_items.len() < last_n {
                    page_truncated = true;
                }
                break;
            }
            stats.scanned_source_bytes += MIN_SQLITE_ROW_OVERHEAD;
            page_truncated = true;
            continue;
        }
        let msg_items = match load_v1_message_items(
            conn,
            db_path,
            &session.session_id,
            default_model,
            rowid,
            valid_msg_id,
            primary_pos,
            time_created,
            data_len,
            limits,
            &mut stats.scanned_source_bytes,
            &mut page_truncated,
            &mut warnings,
            &mut warnings_truncated,
        ) {
            Ok(MsgLoadOutcome::Items(items)) => items,
            Ok(MsgLoadOutcome::SkippedInvalid) => continue,
            Ok(MsgLoadOutcome::BudgetExceeded) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                earlier_exists = true;
                if rev_items.len() < last_n {
                    page_truncated = true;
                }
                break;
            }
            Err(ref err) if is_sqlite_interrupted_err(err) => {
                stats.budget_exhausted = true;
                stats.scanned_source_bytes = limits.max_source_scan_bytes;
                earlier_exists = true;
                if rev_items.len() < last_n {
                    page_truncated = true;
                }
                break;
            }
            Err(err) => return Err(err),
        };
        for entry in msg_items.into_iter().rev() {
            rev_items.push(entry);
        }
        if rev_items.len() > effective_n {
            earlier_exists = true;
            break;
        }
    }

    finalize_tail_items(
        session,
        title,
        rev_items,
        effective_n,
        page_truncated,
        earlier_exists,
        limits,
        warnings,
        warnings_truncated,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_tail_above_range_ranks_charge_row_overhead_within_scan_budget() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );
            CREATE TABLE part (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            );",
        )
        .unwrap();

        for idx in 0_u64..40 {
            let mid = format!("m-{idx:03}");
            let ts = 1000 + i64::try_from(idx).unwrap();
            conn.execute(
                "INSERT INTO message VALUES (?1, 'v1-tail-cap', ?2, ?2, '{\"role\":\"user\"}')",
                params![&mid, ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO part VALUES (?1, ?2, 'v1-tail-cap', ?3, ?3, ?4)",
                params![
                    format!("p-{idx:03}"),
                    &mid,
                    ts,
                    format!("{{\"type\":\"text\",\"text\":\"item-{idx}\"}}")
                ],
            )
            .unwrap();
        }

        let db_path = Path::new("/tmp/opencode.db");
        let session = build_session_record(
            DRIVER_ID,
            Harness::OpenCode,
            "v1-tail-cap",
            Some("0.9".to_owned()),
            None,
            None,
            None,
            SourceKind::Sqlite,
            db_path,
            Compatibility::UntestedVersion,
        )
        .unwrap();

        let tight_limits = TranscriptLimits {
            max_source_scan_bytes: 1024,
            ..TranscriptLimits::default()
        };
        let tight_page = paginate_v1_tail_with_total(
            &conn,
            db_path,
            MAX_PRIMARY_POS + 40,
            5,
            session.clone(),
            None,
            None,
            tight_limits,
            &mut PageReadStats::default(),
            Vec::new(),
            false,
        )
        .unwrap();
        assert!(tight_page.items.is_empty());
        assert!(tight_page.page_truncated);
        assert!(tight_page.has_more);

        let ample_limits = TranscriptLimits {
            max_source_scan_bytes: 16384,
            ..TranscriptLimits::default()
        };
        let ample_page = paginate_v1_tail_with_total(
            &conn,
            db_path,
            MAX_PRIMARY_POS + 40,
            5,
            session,
            None,
            None,
            ample_limits,
            &mut PageReadStats::default(),
            Vec::new(),
            false,
        )
        .unwrap();
        assert_eq!(ample_page.items.len(), 1);
        assert_eq!(ample_page.items[0].seq(), MAX_PRIMARY_POS << 12);
        assert!(ample_page.page_truncated);
    }
}
