//! Grok 2.x `SQLite` transcript reader (`grok-sqlite-v1`).
//!
//! Strict `DDR-0004` allowlist:
//! - Opens **only** `sessions/<validated_id>/session.sqlite` via directory-fd-bound
//!   `AdmittedDir` resolution (never `agent-host/data.sqlite`).
//! - Queries `ItemTable` **only** for exact keys
//!   `('agentHost:sessionManifest', 'agentHost:listingProjection', 'agentHost:turnModel')`.
//! - Queries `cursorDiskKV` **only** for `agentKv:blob:<latestRootBlobIdHex>`
//!   (`manifestVersion == 1`, repeated wire field `1` exact 32-byte SHA-256 list)
//!   and those exact field-1 child keys, skipping `role == "system"` blobs and
//!   failing closed to `transcript_unavailable` on any unverified wire or blob layout.

use crate::cursor::{
    compute_grok_prefix_sha256, encode_cursor, is_lowercase_hex_64, sha256_hex, CursorAnchor,
    CursorPayload,
};
use crate::drivers::{
    build_session_record, is_not_found_err, json_value_to_preview, scrub_optional_title,
};
use crate::fs_pinned::AdmittedDir;
use crate::{
    encode_seq, epoch_ms_to_rfc3339, estimate_item_json_bytes, materialize_raw_block, now_rfc3339,
    parse_rfc3339_normalized, push_warning, select_around_window, system_time_to_rfc3339, PageMode,
    PageReadStats, PageStop, RawTurnBlock, TranscriptError, TranscriptItem, TranscriptLimits,
    TranscriptPage, TranscriptPageRequest, TranscriptRoot, TranscriptStatus, TranscriptWarning,
    TranscriptWarningCode, MAX_PRIMARY_POS, MAX_SUB_ITEMS_PER_RECORD,
    SESSION_TRANSCRIPT_PAGE_CONTRACT,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SessionRecord, SourceKind};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::path::Path;

const DRIVER_ID: &str = "grok-sqlite-v1";
const MAX_ITEM_VALUE_BYTES: usize = 65_536;
const MAX_GROK_ROOT_BLOB_BYTES: usize = 4 * 1024 * 1024;
const MAX_GROK_CHILD_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MIN_SQLITE_ROW_OVERHEAD: usize = 32;

#[derive(Clone)]
struct EmittedGrokItem {
    item: TranscriptItem,
    turn_index: u64,
    sub_ordinal: u16,
    has_more_on_same_turn: bool,
    blob_hash_hex: String,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn try_read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<Option<TranscriptPage>, TranscriptError> {
    let Some(session_dir) = open_grok_session_dir(&request.root, &request.session_id)? else {
        return Ok(None);
    };
    if !session_dir.check_optional_regular_leaf("session.sqlite")? {
        return Ok(None);
    }

    if let Some(c) = validated_cursor {
        if c.driver != DRIVER_ID {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match resolved grok-sqlite-v1 session",
            ));
        }
    }

    let initial_budget = request.limits.max_source_scan_bytes;
    let mark_pre_admission_interrupt = |err: &TranscriptError, st: &mut PageReadStats| {
        if matches!(
            err,
            TranscriptError::Sqlite {
                source: rusqlite::Error::SqliteFailure(ffi_err, _),
                ..
            } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
        ) {
            st.budget_exhausted = true;
            st.scanned_source_bytes = initial_budget;
        }
    };

    let session_db = session_dir.path().join("session.sqlite");
    let mut conn = session_dir.open_sqlite_leaf_250ms("session.sqlite")?;
    if initial_budget < MIN_SQLITE_ROW_OVERHEAD {
        stats.budget_exhausted = true;
        stats.scanned_source_bytes = initial_budget;
        return Err(sqlite_interrupt_err(&session_db));
    }
    conn.install_scan_budget(initial_budget);
    stats.scanned_source_bytes = MIN_SQLITE_ROW_OVERHEAD;
    let (has_item_table, has_kv_table) = match check_grok_tables(&conn, &session_db) {
        Ok(pair) => pair,
        Err(err) => {
            mark_pre_admission_interrupt(&err, stats);
            return Err(err);
        }
    };
    let fs_updated = session_dir
        .leaf_modified_time("session.sqlite")
        .and_then(system_time_to_rfc3339);

    if !has_item_table {
        let session = build_session_record(
            DRIVER_ID,
            Harness::Grok,
            &request.session_id,
            None,
            None,
            None,
            fs_updated.map(|ts| (ts, MetadataProvenance::FilesystemMetadata)),
            SourceKind::Sqlite,
            &session_db,
            Compatibility::UnknownVersion,
        )?;
        return Ok(Some(TranscriptPage::unavailable(
            session,
            None,
            Vec::new(),
            false,
        )));
    }

    let meta = match read_allowlisted_item_table(&conn, &session_db, initial_budget, stats) {
        Ok(m) => m,
        Err(err) => {
            mark_pre_admission_interrupt(&err, stats);
            return Err(err);
        }
    };
    if let Some(ref manifest_sid) = meta.manifest_session_id {
        if manifest_sid != &request.session_id {
            return Err(TranscriptError::SessionNotFound {
                harness: Harness::Grok,
                session_id: request.session_id.clone(),
            });
        }
    }

    let created = meta
        .created_at
        .map(|ts| (ts, MetadataProvenance::HarnessMetadata));
    let updated = meta
        .updated_at
        .map(|ts| (ts, MetadataProvenance::HarnessMetadata))
        .or_else(|| fs_updated.map(|ts| (ts, MetadataProvenance::FilesystemMetadata)));
    let session = build_session_record(
        DRIVER_ID,
        Harness::Grok,
        &request.session_id,
        None,
        None,
        created,
        updated,
        SourceKind::Sqlite,
        &session_db,
        Compatibility::UnknownVersion,
    )?;

    if !has_kv_table || meta.manifest_version != Some(1) {
        return Ok(Some(TranscriptPage::unavailable(
            session,
            meta.title,
            Vec::new(),
            false,
        )));
    }
    let Some(root_hex) = meta
        .latest_root_blob_id_hex
        .as_deref()
        .filter(|h| is_lowercase_hex_64(h))
    else {
        return Ok(Some(TranscriptPage::unavailable(
            session,
            meta.title,
            Vec::new(),
            false,
        )));
    };

    // Charge the root blob against the caller's `max_source_scan_bytes`
    // budget before loading it and carry its byte consumption into child pagination.
    let root_budget = initial_budget.saturating_sub(stats.scanned_source_bytes);
    if stats.budget_exhausted {
        return Ok(Some(TranscriptPage {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session,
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
        }));
    }
    let root_bytes = match fetch_kv_blob_budgeted(
        &conn,
        &session_db,
        root_hex,
        root_budget,
        MAX_GROK_ROOT_BLOB_BYTES,
    )? {
        ChildBlobFetch::Loaded(b) => b,
        ChildBlobFetch::BudgetExceeded => {
            stats.budget_exhausted = true;
            stats.scanned_source_bytes = initial_budget;
            return Ok(Some(TranscriptPage {
                contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
                session,
                title: meta.title,
                transcript_status: TranscriptStatus::Available,
                items: Vec::new(),
                page_truncated: true,
                has_more: true,
                next_cursor: None,
                target_seq_matched: matches!(request.mode, PageMode::Around { .. })
                    .then_some(false),
                warnings: Vec::new(),
                warnings_truncated: false,
                observed_at: now_rfc3339(),
            }));
        }
        ChildBlobFetch::Unavailable => {
            return Ok(Some(TranscriptPage::unavailable(
                session,
                meta.title,
                Vec::new(),
                false,
            )));
        }
    };
    stats.scanned_source_bytes = stats
        .scanned_source_bytes
        .saturating_add(root_bytes.len())
        .min(initial_budget);

    let Some(turn_hashes) = parse_root_blob_field1_hashes(&root_bytes) else {
        return Ok(Some(TranscriptPage::unavailable(
            session,
            meta.title,
            Vec::new(),
            false,
        )));
    };

    let page = paginate_grok_turns(
        &conn,
        &session_db,
        session,
        meta.title,
        meta.default_model.as_deref(),
        &turn_hashes,
        &request.mode,
        validated_cursor,
        request.limits,
        stop,
        stats,
    )?;
    Ok(Some(page))
}

fn open_grok_session_dir(
    root: &TranscriptRoot,
    session_id: &str,
) -> Result<Option<AdmittedDir>, TranscriptError> {
    let rel_sessions = Path::new("sessions").join(session_id);
    match root {
        TranscriptRoot::Home(home) => {
            let home_dir = match AdmittedDir::open_root(home, false) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let rel = Path::new(".grok/agent-host").join(&rel_sessions);
            match home_dir.open_relative_dir(&rel) {
                Ok(d) => Ok(Some(d)),
                Err(err) if is_not_found_err(&err) => Ok(None),
                Err(err) => Err(err),
            }
        }
        TranscriptRoot::SourceRoot(src) => {
            let src_dir = match AdmittedDir::open_root(src, true) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let ah_or_src = match src_dir.open_relative_dir(Path::new("agent-host")) {
                Ok(ah) => ah,
                Err(err) if is_not_found_err(&err) => src_dir,
                Err(err) => return Err(err),
            };
            match ah_or_src.open_relative_dir(&rel_sessions) {
                Ok(d) => Ok(Some(d)),
                Err(err) if is_not_found_err(&err) => Ok(None),
                Err(err) => Err(err),
            }
        }
    }
}

fn check_grok_tables(conn: &Connection, db_path: &Path) -> Result<(bool, bool), TranscriptError> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('ItemTable', 'cursorDiskKV')",
        )
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut rows = stmt.query([]).map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })?;
    let mut has_item = false;
    let mut has_kv = false;
    while let Some(row) = rows.next().map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })? {
        let name: String = row.get(0).map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
        if name == "ItemTable" {
            has_item = true;
        } else if name == "cursorDiskKV" {
            has_kv = true;
        }
    }
    Ok((has_item, has_kv))
}

#[derive(Default)]
struct GrokItemMeta {
    manifest_session_id: Option<String>,
    manifest_version: Option<i64>,
    latest_root_blob_id_hex: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    title: Option<String>,
    default_model: Option<String>,
}

fn read_allowlisted_item_table(
    conn: &Connection,
    db_path: &Path,
    initial_budget: usize,
    stats: &mut PageReadStats,
) -> Result<GrokItemMeta, TranscriptError> {
    let mut meta_stmt = conn
        .prepare(
            "SELECT rowid, key, COALESCE(length(CAST(value AS BLOB)), 0) \
             FROM ItemTable \
             WHERE key IN ('agentHost:sessionManifest', 'agentHost:listingProjection', 'agentHost:turnModel') \
             ORDER BY CASE key \
                 WHEN 'agentHost:sessionManifest' THEN 0 \
                 WHEN 'agentHost:listingProjection' THEN 1 \
                 ELSE 2 \
             END",
        )
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut data_stmt = conn
        .prepare(
            "SELECT substr(CAST(value AS BLOB), 1, ?1) FROM ItemTable WHERE rowid = ?2 LIMIT 1",
        )
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut rows = meta_stmt
        .query([])
        .map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut meta = GrokItemMeta::default();
    while let Some(row) = rows.next().map_err(|source| TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source,
    })? {
        let rowid: i64 = row.get(0).map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
        let key: String = row.get(1).map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;
        let raw_len: usize = row.get(2).map_err(|source| TranscriptError::Sqlite {
            path: db_path.to_path_buf(),
            source,
        })?;

        let avail_before_row = initial_budget.saturating_sub(stats.scanned_source_bytes);
        if avail_before_row < 32 {
            stats.scanned_source_bytes = initial_budget;
            stats.budget_exhausted = true;
            if key == "agentHost:sessionManifest" {
                return Err(sqlite_interrupt_err(db_path));
            }
            break;
        }
        stats.scanned_source_bytes += 32;
        if raw_len > MAX_ITEM_VALUE_BYTES {
            let rem = initial_budget.saturating_sub(stats.scanned_source_bytes);
            if raw_len > rem && key != "agentHost:sessionManifest" {
                stats.scanned_source_bytes = initial_budget;
                stats.budget_exhausted = true;
            }
            continue;
        }
        let avail = initial_budget.saturating_sub(stats.scanned_source_bytes);
        if raw_len > avail {
            stats.scanned_source_bytes = initial_budget;
            stats.budget_exhausted = true;
            if key == "agentHost:sessionManifest" {
                return Err(sqlite_interrupt_err(db_path));
            }
            continue;
        }
        let fetch_len = i64::try_from(raw_len).unwrap_or(0);
        let raw_bytes: Vec<u8> = data_stmt
            .query_row(params![fetch_len, rowid], |r| r.get(0))
            .optional()
            .map_err(|source| TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            })?
            .unwrap_or_default();
        stats.scanned_source_bytes = stats
            .scanned_source_bytes
            .saturating_add(raw_bytes.len().max(raw_len))
            .min(initial_budget);
        if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&raw_bytes) {
            apply_allowlisted_item_object(&mut meta, &key, &obj);
        }
    }
    Ok(meta)
}

fn sqlite_interrupt_err(db_path: &Path) -> TranscriptError {
    TranscriptError::Sqlite {
        path: db_path.to_path_buf(),
        source: rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
            None,
        ),
    }
}

fn apply_allowlisted_item_object(
    meta: &mut GrokItemMeta,
    key: &str,
    obj: &serde_json::Map<String, Value>,
) {
    match key {
        "agentHost:sessionManifest" => {
            meta.manifest_session_id = obj
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            meta.manifest_version = obj.get("manifestVersion").and_then(Value::as_i64);
            meta.latest_root_blob_id_hex = obj
                .get("latestRootBlobIdHex")
                .and_then(Value::as_str)
                .map(str::to_owned);
            meta.created_at = obj
                .get("createdAtMs")
                .and_then(Value::as_i64)
                .and_then(epoch_ms_to_rfc3339);
        }
        "agentHost:listingProjection" => {
            meta.title = scrub_optional_title(obj.get("title").and_then(Value::as_str));
            meta.updated_at = obj
                .get("updatedAtMs")
                .and_then(Value::as_i64)
                .and_then(epoch_ms_to_rfc3339);
        }
        "agentHost:turnModel" => {
            meta.default_model = obj
                .get("modelId")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        _ => {}
    }
}

enum ChildBlobFetch {
    Loaded(Vec<u8>),
    BudgetExceeded,
    Unavailable,
}

fn is_sqlite_interrupted_rusqlite(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

fn fetch_kv_blob_budgeted(
    conn: &Connection,
    db_path: &Path,
    hex_digest: &str,
    budget_bytes: usize,
    hard_cap_bytes: usize,
) -> Result<ChildBlobFetch, TranscriptError> {
    if !is_lowercase_hex_64(hex_digest) {
        return Ok(ChildBlobFetch::Unavailable);
    }
    let kv_key = format!("agentKv:blob:{hex_digest}");
    let allowed = budget_bytes.min(hard_cap_bytes);
    let allowed_i64 = i64::try_from(allowed).unwrap_or(i64::MAX);
    // Project `CAST(value AS BLOB)` ONLY when `length <= allowed` so oversized
    // blobs never copy payload bytes beyond `remaining_scan`. If the SQLite
    // VDBE `progress_handler` interrupts an unindexed `cursorDiskKV` scan after
    // session admission, surface `BudgetExceeded` so pagination returns a
    // bounded truncated page consistent with OpenCode and JSONL drivers.
    let row: Option<(usize, Option<Vec<u8>>)> = match conn
        .query_row(
            "SELECT length(CAST(value AS BLOB)), \
                    CASE WHEN length(CAST(value AS BLOB)) <= ?1 THEN CAST(value AS BLOB) ELSE NULL END \
             FROM cursorDiskKV WHERE key = ?2 LIMIT 1",
            params![allowed_i64, kv_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    {
        Ok(r) => r,
        Err(ref err) if is_sqlite_interrupted_rusqlite(err) => {
            return Ok(ChildBlobFetch::BudgetExceeded);
        }
        Err(source) => {
            return Err(TranscriptError::Sqlite {
                path: db_path.to_path_buf(),
                source,
            });
        }
    };
    let Some((len, maybe_bytes)) = row else {
        return Ok(ChildBlobFetch::Unavailable);
    };
    if len > hard_cap_bytes {
        return Ok(ChildBlobFetch::Unavailable);
    }
    if len > budget_bytes {
        return Ok(ChildBlobFetch::BudgetExceeded);
    }
    match maybe_bytes {
        Some(bytes) if bytes.len() == len => Ok(ChildBlobFetch::Loaded(bytes)),
        _ => Ok(ChildBlobFetch::Unavailable),
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    for _ in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        if shift == 63 && b > 1 {
            return None;
        }
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn parse_root_blob_field1_hashes(buf: &[u8]) -> Option<Vec<String>> {
    let mut pos = 0_usize;
    let mut hashes = Vec::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 || (field_num == 1 && wire_type != 2) {
            return None;
        }
        match wire_type {
            0 => {
                let _ = read_varint(buf, &mut pos)?;
            }
            1 => {
                pos = pos.checked_add(8)?;
                if pos > buf.len() {
                    return None;
                }
            }
            2 => {
                let len_u64 = read_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64).ok()?;
                let end = pos.checked_add(len)?;
                if end > buf.len() {
                    return None;
                }
                if field_num == 1 {
                    if len != 32 {
                        return None;
                    }
                    let mut hex = String::with_capacity(64);
                    for byte in &buf[pos..end] {
                        use std::fmt::Write as _;
                        let _ = write!(hex, "{byte:02x}");
                    }
                    hashes.push(hex);
                }
                pos = end;
            }
            5 => {
                pos = pos.checked_add(4)?;
                if pos > buf.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(hashes)
}

fn mint_grok_cursor(
    session_id: &str,
    last: &EmittedGrokItem,
    turn_hashes: &[String],
) -> Result<String, TranscriptError> {
    let idx = usize::try_from(last.turn_index)
        .map_err(|_| TranscriptError::InvalidCursor("turn_index overflow"))?;
    let prefix_end = idx
        .checked_add(1)
        .filter(|end| *end <= turn_hashes.len())
        .ok_or(TranscriptError::InvalidCursor("turn_index out of bounds"))?;
    encode_cursor(&CursorPayload {
        v: 0,
        driver: DRIVER_ID.to_owned(),
        session_id_sha256: sha256_hex(session_id.as_bytes()),
        seq: last.item.seq(),
        sub_item_ordinal: last.sub_ordinal,
        anchor: CursorAnchor::GrokSqlite {
            turn_index: last.turn_index,
            resume_same_record: last.has_more_on_same_turn,
            anchored_turn_blob_sha256: last.blob_hash_hex.clone(),
            prefix_chain_sha256: compute_grok_prefix_sha256(&turn_hashes[..prefix_end]),
        },
    })
}

enum LoadedTurn {
    Items(Vec<EmittedGrokItem>),
    BudgetExceeded,
    Unavailable,
}

#[allow(clippy::too_many_arguments)]
fn load_one_grok_turn(
    conn: &Connection,
    db_path: &Path,
    idx: usize,
    hash_hex: &str,
    default_model: Option<&str>,
    limits: TranscriptLimits,
    scanned_bytes: &mut usize,
    page_truncated: &mut bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
) -> Result<LoadedTurn, TranscriptError> {
    let Ok(turn_idx_u64) = u64::try_from(idx) else {
        return Ok(LoadedTurn::BudgetExceeded);
    };
    if turn_idx_u64 > MAX_PRIMARY_POS {
        return Ok(LoadedTurn::BudgetExceeded);
    }
    let remaining_scan = limits.max_source_scan_bytes.saturating_sub(*scanned_bytes);
    if remaining_scan == 0 {
        return Ok(LoadedTurn::BudgetExceeded);
    }
    let blob = match fetch_kv_blob_budgeted(
        conn,
        db_path,
        hash_hex,
        remaining_scan,
        MAX_GROK_CHILD_BLOB_BYTES,
    )? {
        ChildBlobFetch::Loaded(b) => b,
        ChildBlobFetch::BudgetExceeded => return Ok(LoadedTurn::BudgetExceeded),
        ChildBlobFetch::Unavailable => return Ok(LoadedTurn::Unavailable),
    };
    *scanned_bytes += blob.len();
    let Some(blocks) = parse_grok_child_turn_blob(&blob, default_model) else {
        return Ok(LoadedTurn::Unavailable);
    };
    let total_blocks = blocks.len();
    let capped = total_blocks.min(usize::try_from(MAX_SUB_ITEMS_PER_RECORD).unwrap_or(4096));
    if total_blocks > capped {
        *page_truncated = true;
        push_warning(
            warnings,
            warnings_truncated,
            DRIVER_ID,
            TranscriptWarningCode::LineItemsTruncated,
            "truncated Grok turn exceeding 4096 sub-items",
        );
    }
    let mut items = Vec::with_capacity(capped);
    for (ord, block) in blocks.into_iter().take(capped).enumerate() {
        let Ok(sub_ord) = u16::try_from(ord) else {
            break;
        };
        let Some(seq) = encode_seq(turn_idx_u64, u64::from(sub_ord)) else {
            *page_truncated = true;
            break;
        };
        items.push(EmittedGrokItem {
            item: materialize_raw_block(block, seq, limits.max_item_text_bytes),
            turn_index: turn_idx_u64,
            sub_ordinal: sub_ord,
            has_more_on_same_turn: (ord + 1) < capped,
            blob_hash_hex: hash_hex.to_owned(),
        });
    }
    Ok(LoadedTurn::Items(items))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_grok_turns(
    conn: &Connection,
    db_path: &Path,
    session: SessionRecord,
    title: Option<String>,
    default_model: Option<&str>,
    turn_hashes: &[String],
    mode: &PageMode,
    validated_cursor: Option<&CursorPayload>,
    limits: TranscriptLimits,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    let mut warnings: Vec<TranscriptWarning> = Vec::new();
    let mut warnings_truncated = false;

    let mut start_turn_idx = 0_usize;
    let mut skip_through_seq: Option<u64> = None;
    if let Some(cursor) = validated_cursor {
        let CursorAnchor::GrokSqlite {
            turn_index,
            resume_same_record,
            anchored_turn_blob_sha256,
            prefix_chain_sha256,
        } = &cursor.anchor
        else {
            return Err(TranscriptError::InvalidCursor(
                "cursor anchor kind does not match grok-sqlite-v1",
            ));
        };
        let Ok(idx) = usize::try_from(*turn_index) else {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        };
        // Verify both the anchored turn hash AND the full root turn-prefix
        // chain digest `0..=idx` so any root mutation affecting `0..=idx` fails
        // closed to `stale_cursor`, while legitimate live appends `idx + 1..` succeed.
        if idx >= turn_hashes.len()
            || turn_hashes[idx] != *anchored_turn_blob_sha256
            || compute_grok_prefix_sha256(&turn_hashes[..=idx]) != *prefix_chain_sha256
        {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        // Only re-read turn `idx` when sub-items remained un-emitted on that
        // turn; otherwise advance directly to `idx + 1` with zero wasted scan budget.
        if *resume_same_record {
            start_turn_idx = idx;
            skip_through_seq = Some(cursor.seq);
        } else {
            start_turn_idx = idx.saturating_add(1);
            skip_through_seq = None;
        }
    }

    match mode {
        PageMode::Forward { .. } | PageMode::After { .. } => {
            let mut emitted: Vec<EmittedGrokItem> = Vec::new();
            let mut page_bytes: usize = 256;
            let mut page_truncated = false;
            let mut has_more = false;

            'turns: for (idx, hash_hex) in turn_hashes.iter().enumerate().skip(start_turn_idx) {
                if stop.is_some_and(PageStop::should_stop) {
                    stats.stopped_by_caller = true;
                    page_truncated = true;
                    has_more = true;
                    break;
                }
                let turn_items = match load_one_grok_turn(
                    conn,
                    db_path,
                    idx,
                    hash_hex,
                    default_model,
                    limits,
                    &mut stats.scanned_source_bytes,
                    &mut page_truncated,
                    &mut warnings,
                    &mut warnings_truncated,
                )? {
                    LoadedTurn::Items(items) => items,
                    LoadedTurn::BudgetExceeded => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        page_truncated = true;
                        has_more = true;
                        break;
                    }
                    LoadedTurn::Unavailable => {
                        return Ok(TranscriptPage::unavailable(
                            session,
                            title,
                            warnings,
                            warnings_truncated,
                        ));
                    }
                };
                for entry in turn_items {
                    if skip_through_seq.is_some_and(|floor| entry.item.seq() <= floor) {
                        continue;
                    }
                    let b = estimate_item_json_bytes(&entry.item);
                    if emitted.len() >= limits.max_items
                        || page_bytes.saturating_add(b) > limits.max_page_bytes
                    {
                        page_truncated = true;
                        has_more = true;
                        break 'turns;
                    }
                    page_bytes += b;
                    emitted.push(entry);
                }
            }

            let next_cursor = if let Some(last) = emitted.last() {
                Some(mint_grok_cursor(&session.session_id, last, turn_hashes)?)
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
            let mut rev_items: Vec<EmittedGrokItem> = Vec::new();
            let mut earlier_exists = false;

            for idx in (0..turn_hashes.len()).rev() {
                let hash_hex = &turn_hashes[idx];
                let turn_items = match load_one_grok_turn(
                    conn,
                    db_path,
                    idx,
                    hash_hex,
                    default_model,
                    limits,
                    &mut stats.scanned_source_bytes,
                    &mut page_truncated,
                    &mut warnings,
                    &mut warnings_truncated,
                )? {
                    LoadedTurn::Items(items) => items,
                    LoadedTurn::BudgetExceeded => {
                        stats.budget_exhausted = true;
                        stats.scanned_source_bytes = limits.max_source_scan_bytes;
                        earlier_exists = true;
                        if rev_items.len() < *last_n {
                            page_truncated = true;
                        }
                        break;
                    }
                    LoadedTurn::Unavailable => {
                        return Ok(TranscriptPage::unavailable(
                            session,
                            title,
                            warnings,
                            warnings_truncated,
                        ));
                    }
                };
                for entry in turn_items.into_iter().rev() {
                    rev_items.push(entry);
                }
                if rev_items.len() > effective_n {
                    earlier_exists = true;
                    break;
                }
            }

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
                Some(mint_grok_cursor(&session.session_id, last, turn_hashes)?)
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
        PageMode::Around { target_seq } => {
            if turn_hashes.is_empty() {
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

            // Center the bounded scan directly on `target_seq >> 12` and
            // expand outward symmetrically rather than scanning from turn 0.
            let center_idx = usize::try_from(*target_seq >> 12)
                .unwrap_or(usize::MAX)
                .min(turn_hashes.len() - 1);
            let mut page_truncated = false;
            let mut hit_budget_left = false;
            let mut hit_budget_right = false;

            let center_items = match load_one_grok_turn(
                conn,
                db_path,
                center_idx,
                &turn_hashes[center_idx],
                default_model,
                limits,
                &mut stats.scanned_source_bytes,
                &mut page_truncated,
                &mut warnings,
                &mut warnings_truncated,
            )? {
                LoadedTurn::Items(items) => items,
                LoadedTurn::BudgetExceeded => {
                    stats.budget_exhausted = true;
                    stats.scanned_source_bytes = limits.max_source_scan_bytes;
                    return Ok(TranscriptPage {
                        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
                        session,
                        title,
                        transcript_status: TranscriptStatus::Available,
                        items: Vec::new(),
                        page_truncated: true,
                        has_more: true,
                        next_cursor: None,
                        target_seq_matched: Some(false),
                        warnings,
                        warnings_truncated,
                        observed_at: now_rfc3339(),
                    });
                }
                LoadedTurn::Unavailable => {
                    return Ok(TranscriptPage::unavailable(
                        session,
                        title,
                        warnings,
                        warnings_truncated,
                    ));
                }
            };

            let mut left_turns_rev: Vec<Vec<EmittedGrokItem>> = Vec::new();
            let mut right_turns: Vec<Vec<EmittedGrokItem>> = Vec::new();
            let mut left_count: usize = 0;
            let mut right_count: usize = 0;
            let mut next_left: Option<usize> = center_idx.checked_sub(1);
            let mut next_right: usize = center_idx + 1;
            let mut max_loaded_turn: usize = center_idx;

            while (next_left.is_some() && !hit_budget_left && left_count <= limits.max_items)
                || (next_right < turn_hashes.len()
                    && !hit_budget_right
                    && right_count <= limits.max_items)
            {
                if let Some(l_idx) =
                    next_left.filter(|_| !hit_budget_left && left_count <= limits.max_items)
                {
                    match load_one_grok_turn(
                        conn,
                        db_path,
                        l_idx,
                        &turn_hashes[l_idx],
                        default_model,
                        limits,
                        &mut stats.scanned_source_bytes,
                        &mut page_truncated,
                        &mut warnings,
                        &mut warnings_truncated,
                    )? {
                        LoadedTurn::Items(items) => {
                            left_count += items.len();
                            left_turns_rev.push(items);
                            next_left = l_idx.checked_sub(1);
                        }
                        LoadedTurn::BudgetExceeded => {
                            stats.budget_exhausted = true;
                            stats.scanned_source_bytes = limits.max_source_scan_bytes;
                            hit_budget_left = true;
                            page_truncated = true;
                        }
                        LoadedTurn::Unavailable => {
                            return Ok(TranscriptPage::unavailable(
                                session,
                                title,
                                warnings,
                                warnings_truncated,
                            ));
                        }
                    }
                }

                if next_right < turn_hashes.len()
                    && !hit_budget_right
                    && right_count <= limits.max_items
                {
                    match load_one_grok_turn(
                        conn,
                        db_path,
                        next_right,
                        &turn_hashes[next_right],
                        default_model,
                        limits,
                        &mut stats.scanned_source_bytes,
                        &mut page_truncated,
                        &mut warnings,
                        &mut warnings_truncated,
                    )? {
                        LoadedTurn::Items(items) => {
                            right_count += items.len();
                            right_turns.push(items);
                            max_loaded_turn = next_right;
                            next_right += 1;
                        }
                        LoadedTurn::BudgetExceeded => {
                            stats.budget_exhausted = true;
                            stats.scanned_source_bytes = limits.max_source_scan_bytes;
                            hit_budget_right = true;
                            page_truncated = true;
                        }
                        LoadedTurn::Unavailable => {
                            return Ok(TranscriptPage::unavailable(
                                session,
                                title,
                                warnings,
                                warnings_truncated,
                            ));
                        }
                    }
                }
            }

            let mut all = Vec::with_capacity(left_count + center_items.len() + right_count);
            for turn in left_turns_rev.into_iter().rev() {
                all.extend(turn);
            }
            all.extend(center_items);
            for turn in right_turns {
                all.extend(turn);
            }

            let (selected, exact_match, window_clipped, has_more_in_all) =
                select_around_window(&all, *target_seq, limits, |e| &e.item);
            if window_clipped || hit_budget_left || hit_budget_right {
                page_truncated = true;
            }
            let has_more = has_more_in_all || (max_loaded_turn + 1 < turn_hashes.len());
            let next_cursor = if let Some(last) = selected.last() {
                Some(mint_grok_cursor(&session.session_id, last, turn_hashes)?)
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
    }
}

#[allow(clippy::too_many_lines)]
fn parse_grok_child_turn_blob(
    blob: &[u8],
    default_model: Option<&str>,
) -> Option<Vec<RawTurnBlock>> {
    let Value::Object(obj) = serde_json::from_slice::<Value>(blob).ok()? else {
        return None;
    };
    let role = obj.get("role").and_then(Value::as_str)?;
    let content = obj.get("content")?;
    let timestamp = obj
        .get("createdAt")
        .or_else(|| obj.get("timestamp"))
        .and_then(|v| {
            v.as_str()
                .and_then(parse_rfc3339_normalized)
                .or_else(|| v.as_i64().and_then(epoch_ms_to_rfc3339))
        });
    let model = obj
        .get("model")
        .or_else(|| obj.get("modelId"))
        .and_then(Value::as_str)
        .or(default_model)
        .map(str::to_owned);

    let mut blocks = Vec::new();
    match role {
        "system" => {
            // DDR-0004: skip system prompt scaffolding blobs.
        }
        "user" => match content {
            Value::String(s) => blocks.push(RawTurnBlock::User {
                timestamp,
                text: s.clone(),
                pre_truncated: false,
            }),
            Value::Array(items) => {
                for item in items {
                    if let Some(b) = item.as_object() {
                        if b.get("type").and_then(Value::as_str) == Some("text") {
                            if let Some(t) = b.get("text").and_then(Value::as_str) {
                                blocks.push(RawTurnBlock::User {
                                    timestamp: timestamp.clone(),
                                    text: t.to_owned(),
                                    pre_truncated: false,
                                });
                            }
                        }
                    }
                }
            }
            _ => return None,
        },
        "assistant" => match content {
            Value::String(s) => blocks.push(RawTurnBlock::Assistant {
                timestamp,
                text: s.clone(),
                model,
                pre_truncated: false,
            }),
            Value::Array(items) => {
                for item in items {
                    let Some(b) = item.as_object() else {
                        continue;
                    };
                    match b.get("type").and_then(Value::as_str) {
                        Some("reasoning") => {
                            let text = b
                                .get("text")
                                .or_else(|| b.get("summary"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty());
                            let has_sig = b
                                .get("signature")
                                .or_else(|| b.get("encrypted_content"))
                                .and_then(Value::as_str)
                                .is_some_and(|s| !s.is_empty());
                            if let Some(t) = text {
                                blocks.push(RawTurnBlock::Reasoning {
                                    timestamp: timestamp.clone(),
                                    summary_text: Some(t.to_owned()),
                                    redacted: false,
                                    pre_truncated: false,
                                });
                            } else if has_sig {
                                blocks.push(RawTurnBlock::Reasoning {
                                    timestamp: timestamp.clone(),
                                    summary_text: None,
                                    redacted: true,
                                    pre_truncated: false,
                                });
                            }
                        }
                        Some("text") => {
                            if let Some(t) = b.get("text").and_then(Value::as_str) {
                                if !t.is_empty() {
                                    blocks.push(RawTurnBlock::Assistant {
                                        timestamp: timestamp.clone(),
                                        text: t.to_owned(),
                                        model: model.clone(),
                                        pre_truncated: false,
                                    });
                                }
                            }
                        }
                        Some("tool-call" | "tool_call") => {
                            let tool_name = b
                                .get("toolName")
                                .or_else(|| b.get("name"))
                                .and_then(Value::as_str)
                                .unwrap_or("tool");
                            let call_id = b
                                .get("toolCallId")
                                .or_else(|| b.get("id"))
                                .and_then(Value::as_str)
                                .map(str::to_owned);
                            let args = b
                                .get("args")
                                .or_else(|| b.get("arguments"))
                                .and_then(json_value_to_preview);
                            blocks.push(RawTurnBlock::ToolCall {
                                timestamp: timestamp.clone(),
                                tool_name: tool_name.to_owned(),
                                call_id,
                                arguments_preview: args,
                                pre_truncated: false,
                            });
                        }
                        _ => {}
                    }
                }
            }
            _ => return None,
        },
        "tool" => {
            if let Value::Array(items) = content {
                for item in items {
                    let Some(b) = item.as_object() else {
                        continue;
                    };
                    if matches!(
                        b.get("type").and_then(Value::as_str),
                        Some("tool-result" | "tool_result")
                    ) {
                        let tool_name = b
                            .get("toolName")
                            .or_else(|| b.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let call_id = b
                            .get("toolCallId")
                            .or_else(|| b.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let is_error = b
                            .get("isError")
                            .or_else(|| b.get("is_error"))
                            .and_then(Value::as_bool);
                        let output = b
                            .get("result")
                            .or_else(|| b.get("output"))
                            .or_else(|| b.get("content"))
                            .and_then(json_value_to_preview);
                        blocks.push(RawTurnBlock::ToolResult {
                            timestamp: timestamp.clone(),
                            tool_name,
                            call_id,
                            is_error,
                            output_preview: output,
                            pre_truncated: false,
                        });
                    }
                }
            } else {
                return None;
            }
        }
        _ => return None,
    }
    Some(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn sqlite_drivers_enforce_uniform_32_byte_catalog_probe_floor() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();

        // 1) Grok 2.x (`grok-sqlite-v1`)
        let grok_sdir = home.join(".grok/agent-host/sessions/grok-floor-sid");
        fs::create_dir_all(&grok_sdir).unwrap();
        {
            let conn = Connection::open(grok_sdir.join("session.sqlite")).unwrap();
            conn.execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);")
                .unwrap();
        }
        let mut grok_req =
            TranscriptPageRequest::from_home(home.to_path_buf(), Harness::Grok, "grok-floor-sid");
        grok_req.limits.max_source_scan_bytes = 16;
        let mut grok_stats = PageReadStats::default();
        let grok_err = try_read_page(&grok_req, None, None, &mut grok_stats).unwrap_err();
        assert!(grok_stats.budget_exhausted);
        assert_eq!(grok_stats.scanned_source_bytes, 16);
        assert!(matches!(
            grok_err,
            TranscriptError::Sqlite {
                source: rusqlite::Error::SqliteFailure(ffi_err, _),
                ..
            } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
        ));

        // 2) OpenCode (`opencode-sqlite-v2`)
        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        {
            let conn = Connection::open(oc_dir.join("opencode.db")).unwrap();
            conn.execute_batch("CREATE TABLE session_v2 (id TEXT PRIMARY KEY);")
                .unwrap();
        }
        let mut oc_req =
            TranscriptPageRequest::from_home(home.to_path_buf(), Harness::OpenCode, "oc-floor");
        oc_req.limits.max_source_scan_bytes = 16;
        let mut oc_stats = PageReadStats::default();
        let oc_err =
            crate::drivers::opencode::read_page(&oc_req, None, None, &mut oc_stats).unwrap_err();
        assert!(oc_stats.budget_exhausted);
        assert_eq!(oc_stats.scanned_source_bytes, 16);
        assert!(matches!(
            oc_err,
            TranscriptError::Sqlite {
                source: rusqlite::Error::SqliteFailure(ffi_err, _),
                ..
            } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
        ));

        // 3) Agy (`agy-sqlite-v1`)
        let agy_dir = home.join(".gemini/antigravity-cli");
        fs::create_dir_all(&agy_dir).unwrap();
        {
            let conn = Connection::open(agy_dir.join("conversation_summaries.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY);",
            )
            .unwrap();
        }
        let mut agy_req = TranscriptPageRequest::from_home(
            home.to_path_buf(),
            Harness::Agy,
            "00000000-0000-4000-8000-000000000777",
        );
        agy_req.limits.max_source_scan_bytes = 16;
        let mut agy_stats = PageReadStats::default();
        let agy_err =
            crate::drivers::agy::read_page(&agy_req, None, None, &mut agy_stats, None).unwrap_err();
        assert!(agy_stats.budget_exhausted);
        assert_eq!(agy_stats.scanned_source_bytes, 16);
        assert!(matches!(
            agy_err,
            TranscriptError::Sqlite {
                source: rusqlite::Error::SqliteFailure(ffi_err, _),
                ..
            } if ffi_err.code == rusqlite::ErrorCode::OperationInterrupted
        ));
    }
}
