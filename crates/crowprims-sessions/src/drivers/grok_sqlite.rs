use super::{
    ensure_regular_nofollow, epoch_millis, invalid_record_metadata, mark_matches,
    open_readonly_wal_sqlite, recovery_path_has_symlink, recovery_reason, recovery_record,
    recovery_source_failure, table_exists, DRIVER_VERSION, MAX_SQLITE_FILTER_SCAN_ROWS,
    MAX_SQLITE_ROWS_PER_SESSION,
};
use crate::recovery::{FailureCode, FailureOperation};
use crate::{
    cwd_contains, driver_warning, is_harness_process, normalize_lexical, observed_pid_in_context,
    Compatibility, DriverContext, DriverDescriptor, DriverError, DriverOutput, DriverWarning,
    Harness, IdentityMarker, IdentityMatch, MetadataProvenance, RecoveryDriverContext,
    RecoveryDriverOutput, SearchDriverOutput, SearchLimits, SessionDriver, SessionProvenance,
    SessionRecord, SessionSource, SourceKind, WarningCode, SESSION_RECORD_CONTRACT,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const DRIVER_ID: &str = "grok-sqlite-v1";
const MAX_ITEM_VALUE_BYTES: usize = 65_536;
const EXEC_CONFIG_PREFIX: &str = "agentHostDaemon:execConfig:";
const SESSION_HOST_PREFIX: &str = "agentHostDaemon:sessionHost:";
const WRITER_SUFFIX: &str = ":writer";

pub struct GrokSqliteDriver;

#[derive(Default, Deserialize)]
struct ExecConfigPayload {
    #[serde(rename = "workspacePaths")]
    workspace_paths: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
struct SessionManifestPayload {
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
    #[serde(rename = "createdAtMs")]
    created_at_ms: Option<i64>,
}

#[derive(Default, Deserialize)]
struct ListingProjectionPayload {
    // Deliberately omits `title`: titles may derive from prompt text and are
    // never deserialized or emitted in content-free session records.
    #[serde(rename = "updatedAtMs")]
    updated_at_ms: Option<i64>,
}

struct SessionSqliteMeta {
    created_at: Option<String>,
    updated_at: Option<String>,
    approx_bytes: usize,
}

fn is_safe_session_segment(session_id: &str) -> bool {
    crowprims_store::is_safe_session_segment(session_id, usize::MAX, true)
}

fn validate_raw_item_key(raw_key: &[u8], raw_key_len: i64) -> Option<&str> {
    let len = usize::try_from(raw_key_len).ok()?;
    if len == 0 || len > 512 || raw_key.len() != len || raw_key.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(raw_key).ok()?;
    (text.chars().count() <= 512).then_some(text)
}

fn resolve_grok_pid_in_context(
    session_id: &str,
    writer_pids: Option<&BTreeSet<u32>>,
    context: &DriverContext<'_>,
) -> Option<u32> {
    if let Some(candidates) = writer_pids {
        for pid in candidates {
            if *pid > 0 {
                let mut matched = false;
                context.for_each_process_view(|proc| {
                    if proc.pid == *pid && is_harness_process(Harness::Grok, proc) {
                        matched = true;
                    }
                });
                if matched {
                    return Some(*pid);
                }
            }
        }
    }
    observed_pid_in_context(Harness::Grok, session_id, context)
}

#[cfg(test)]
fn resolve_grok_pid(
    session_id: &str,
    writer_pids: Option<&BTreeSet<u32>>,
    processes: &[crate::ProcessEvidence],
) -> Option<u32> {
    let req = crate::DiscoveryRequest::new(PathBuf::from("/tmp"));
    let ctx = DriverContext::new(&req, processes);
    resolve_grok_pid_in_context(session_id, writer_pids, &ctx)
}

fn parse_writer_lease_key(key: &str) -> Option<(&str, u32)> {
    let rest = key
        .strip_prefix(SESSION_HOST_PREFIX)?
        .strip_suffix(WRITER_SUFFIX)?;
    let mut parts = rest.split(':');
    let session_id = parts.next()?;
    let pid_str = parts.next()?;
    let instance = parts.next()?;
    if session_id.is_empty() || instance.is_empty() || parts.next().is_some() {
        return None;
    }
    let pid = pid_str.parse::<u32>().ok()?;
    if pid == 0 {
        return None;
    }
    Some((session_id, pid))
}

#[allow(clippy::too_many_lines)]
fn read_session_sqlite_meta(
    session_db: &Path,
    expected_session_id: &str,
) -> Result<Result<SessionSqliteMeta, DriverWarning>, DriverError> {
    let connection = open_readonly_wal_sqlite(session_db)?;
    if !table_exists(&connection, "ItemTable", session_db)? {
        let _ = connection.execute_batch("COMMIT;");
        return Ok(Err(driver_warning(
            WarningCode::SourceUnreadable,
            "Grok session database has no ItemTable".to_owned(),
        )));
    }
    let mut stmt = connection
        .prepare(
            "SELECT substr(key, 1, 128), length(CAST(value AS BLOB)), \
             substr(CAST(value AS TEXT), 1, ?1) \
             FROM ItemTable \
             WHERE key IN ('agentHost:sessionManifest', 'agentHost:listingProjection')",
        )
        .map_err(|source| DriverError::Sqlite {
            path: session_db.to_path_buf(),
            source,
        })?;
    let cap_plus_one = i64::try_from(MAX_ITEM_VALUE_BYTES + 1).unwrap_or(65_537);
    let mut rows = stmt
        .query(params![cap_plus_one])
        .map_err(|source| DriverError::Sqlite {
            path: session_db.to_path_buf(),
            source,
        })?;
    let mut created_at = None;
    let mut updated_at = None;
    let mut approx_bytes = 0usize;
    while let Some(row) = rows.next().map_err(|source| DriverError::Sqlite {
        path: session_db.to_path_buf(),
        source,
    })? {
        let key: String = row.get(0).map_err(|source| DriverError::Sqlite {
            path: session_db.to_path_buf(),
            source,
        })?;
        let raw_len: usize = row.get(1).map_err(|source| DriverError::Sqlite {
            path: session_db.to_path_buf(),
            source,
        })?;
        if raw_len > MAX_ITEM_VALUE_BYTES {
            drop(rows);
            drop(stmt);
            let _ = connection.execute_batch("COMMIT;");
            return Ok(Err(driver_warning(
                WarningCode::SourceUnreadable,
                "Grok session metadata value exceeds 65536 bytes".to_owned(),
            )));
        }
        let text: String = row.get(2).map_err(|source| DriverError::Sqlite {
            path: session_db.to_path_buf(),
            source,
        })?;
        approx_bytes = approx_bytes.saturating_add(key.len() + text.len());
        match key.as_str() {
            "agentHost:sessionManifest" => {
                let Ok(manifest) = serde_json::from_str::<SessionManifestPayload>(&text) else {
                    drop(rows);
                    drop(stmt);
                    let _ = connection.execute_batch("COMMIT;");
                    return Ok(Err(driver_warning(
                        WarningCode::SourceUnreadable,
                        "Grok sessionManifest JSON is malformed".to_owned(),
                    )));
                };
                if manifest
                    .session_id
                    .as_deref()
                    .is_some_and(|id| id != expected_session_id)
                {
                    drop(rows);
                    drop(stmt);
                    let _ = connection.execute_batch("COMMIT;");
                    return Ok(Err(driver_warning(
                        WarningCode::SourceUnreadable,
                        "Grok sessionManifest sessionId disagrees with directory identity"
                            .to_owned(),
                    )));
                }
                if let Some(ms) = manifest.created_at_ms {
                    match epoch_millis(ms) {
                        Ok(ts) => created_at = Some(ts),
                        Err(err) => {
                            drop(rows);
                            drop(stmt);
                            let _ = connection.execute_batch("COMMIT;");
                            return Ok(Err(driver_warning(
                                err.warning_code(),
                                format!(
                                    "excluded Grok session with out-of-range created epoch: {err}"
                                ),
                            )));
                        }
                    }
                }
            }
            "agentHost:listingProjection" => {
                let Ok(proj) = serde_json::from_str::<ListingProjectionPayload>(&text) else {
                    drop(rows);
                    drop(stmt);
                    let _ = connection.execute_batch("COMMIT;");
                    return Ok(Err(driver_warning(
                        WarningCode::SourceUnreadable,
                        "Grok listingProjection JSON is malformed".to_owned(),
                    )));
                };
                if let Some(ms) = proj.updated_at_ms {
                    match epoch_millis(ms) {
                        Ok(ts) => updated_at = Some(ts),
                        Err(err) => {
                            drop(rows);
                            drop(stmt);
                            let _ = connection.execute_batch("COMMIT;");
                            return Ok(Err(driver_warning(
                                err.warning_code(),
                                format!(
                                    "excluded Grok session with out-of-range updated epoch: {err}"
                                ),
                            )));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    drop(rows);
    drop(stmt);
    connection
        .execute_batch("COMMIT;")
        .map_err(|source| DriverError::Sqlite {
            path: session_db.to_path_buf(),
            source,
        })?;
    Ok(Ok(SessionSqliteMeta {
        created_at,
        updated_at,
        approx_bytes,
    }))
}

impl SessionDriver for GrokSqliteDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: DRIVER_ID,
            harness: Harness::Grok,
            driver_version: DRIVER_VERSION,
            source_format: "data.sqlite + sessions/<session-id>/session.sqlite ItemTable",
            tested_harness_versions: "2.x",
            priority: 200,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError> {
        let sqlite_root = context.request.home.join(".grok/agent-host");
        let data_db = sqlite_root.join("data.sqlite");
        if !sqlite_root.exists() {
            if context.request.home.join(".grok/sessions").exists() {
                return Ok(DriverOutput::default());
            }
            return Err(DriverError::SourceMissing { path: data_db });
        }
        let root_meta = fs::symlink_metadata(&sqlite_root).map_err(|source| DriverError::Io {
            path: sqlite_root.clone(),
            source,
        })?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(DriverError::UnsafeSource { path: sqlite_root });
        }
        if !data_db.exists() {
            return Err(DriverError::SourceMissing { path: data_db });
        }

        let targeted = context.request.session_id.is_some();
        if !targeted
            && context.request.working_directory.is_some()
            && context
                .request
                .working_directory
                .as_deref()
                .and_then(normalize_lexical)
                .is_none()
        {
            ensure_regular_nofollow(&data_db)?;
            return Ok(DriverOutput::default());
        }

        let connection = open_readonly_wal_sqlite(&data_db)?;
        if !table_exists(&connection, "ItemTable", &data_db)? {
            let _ = connection.execute_batch("COMMIT;");
            return Ok(DriverOutput {
                warnings: vec![driver_warning(
                    WarningCode::SourceUnreadable,
                    "Grok SQLite data.sqlite has no ItemTable".to_owned(),
                )],
                ..DriverOutput::default()
            });
        }

        let mut output = DriverOutput::default();
        let cap_plus_one = i64::try_from(MAX_ITEM_VALUE_BYTES + 1).unwrap_or(65_537);
        let row_cap = i64::try_from(MAX_SQLITE_FILTER_SCAN_ROWS + 1).unwrap_or(50_001);

        // Map session_id -> Option<PathBuf> (Some(cwd) from execConfig, None if absent/empty).
        let mut candidates: BTreeMap<String, Option<PathBuf>> = BTreeMap::new();
        let mut invalid_exec_ids: BTreeSet<String> = BTreeSet::new();

        if let Some(target_id) = &context.request.session_id {
            if !is_safe_session_segment(target_id) {
                let _ = connection.execute_batch("COMMIT;");
                return Ok(output);
            }
            let exact_key = format!("{EXEC_CONFIG_PREFIX}{target_id}");
            let row: Option<(usize, String)> = connection
                .query_row(
                    "SELECT length(CAST(value AS BLOB)), substr(CAST(value AS TEXT), 1, ?2) \
                     FROM ItemTable WHERE key = ?1",
                    params![exact_key, cap_plus_one],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
            if let Some((raw_len, text)) = row {
                if raw_len > MAX_ITEM_VALUE_BYTES {
                    output.examined += 1;
                    output.warnings.push(driver_warning(
                        WarningCode::SourceUnreadable,
                        "Grok execConfig value exceeds 65536 bytes".to_owned(),
                    ));
                    invalid_exec_ids.insert(target_id.clone());
                } else if let Ok(cfg) = serde_json::from_str::<ExecConfigPayload>(&text) {
                    let cwd = cfg
                        .workspace_paths
                        .and_then(|paths| paths.into_iter().find(|p| !p.is_empty()))
                        .map(PathBuf::from);
                    candidates.insert(target_id.clone(), cwd);
                } else {
                    output.examined += 1;
                    output.warnings.push(driver_warning(
                        WarningCode::SourceUnreadable,
                        "Grok execConfig JSON is malformed".to_owned(),
                    ));
                    invalid_exec_ids.insert(target_id.clone());
                }
            }
        } else {
            let mut stmt = connection
                .prepare(
                    "SELECT substr(CAST(key AS BLOB), 1, 513), length(CAST(key AS BLOB)), \
                     length(CAST(value AS BLOB)), substr(CAST(value AS TEXT), 1, ?1) \
                     FROM ItemTable WHERE key GLOB 'agentHostDaemon:execConfig:*' \
                     ORDER BY key LIMIT ?2",
                )
                .map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
            let mut rows = stmt
                .query(params![cap_plus_one, row_cap])
                .map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
            let mut seen = 0usize;
            while let Some(row) = rows.next().map_err(|source| DriverError::Sqlite {
                path: data_db.clone(),
                source,
            })? {
                if seen >= MAX_SQLITE_FILTER_SCAN_ROWS {
                    output.truncated = true;
                    break;
                }
                seen += 1;
                let raw_key: Vec<u8> = row.get(0).map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
                let raw_key_len: i64 = row.get(1).map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
                let raw_len: usize = row.get(2).map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
                let text: String = row.get(3).map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
                let Some(key) = validate_raw_item_key(&raw_key, raw_key_len) else {
                    if output.examined < context.request.max_sessions {
                        output.examined += 1;
                        output.warnings.push(driver_warning(
                            WarningCode::SourceUnreadable,
                            "skipped Grok execConfig with invalid, NUL-containing, or overlong key"
                                .to_owned(),
                        ));
                    } else {
                        output.truncated = true;
                    }
                    continue;
                };
                let Some(sid) = key.strip_prefix(EXEC_CONFIG_PREFIX) else {
                    continue;
                };
                if !is_safe_session_segment(sid) {
                    if output.examined < context.request.max_sessions {
                        output.examined += 1;
                        output.warnings.push(driver_warning(
                            WarningCode::SourceUnreadable,
                            "skipped Grok execConfig with unsafe or overlong session identifier"
                                .to_owned(),
                        ));
                    } else {
                        output.truncated = true;
                    }
                    continue;
                }
                if raw_len > MAX_ITEM_VALUE_BYTES {
                    if output.examined < context.request.max_sessions {
                        output.examined += 1;
                        output.warnings.push(driver_warning(
                            WarningCode::SourceUnreadable,
                            "Grok execConfig value exceeds 65536 bytes".to_owned(),
                        ));
                    } else {
                        output.truncated = true;
                    }
                    invalid_exec_ids.insert(sid.to_owned());
                    continue;
                }
                let Ok(cfg) = serde_json::from_str::<ExecConfigPayload>(&text) else {
                    if output.examined < context.request.max_sessions {
                        output.examined += 1;
                        output.warnings.push(driver_warning(
                            WarningCode::SourceUnreadable,
                            "Grok execConfig JSON is malformed".to_owned(),
                        ));
                    } else {
                        output.truncated = true;
                    }
                    invalid_exec_ids.insert(sid.to_owned());
                    continue;
                };
                let cwd = cfg
                    .workspace_paths
                    .and_then(|paths| paths.into_iter().find(|p| !p.is_empty()))
                    .map(PathBuf::from);
                candidates.insert(sid.to_owned(), cwd);
            }
        }

        // Read writer lease keys for PID liveness cross-checking.
        let mut writer_pids: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        {
            let writer_glob = if let Some(target_id) = &context.request.session_id {
                format!("{SESSION_HOST_PREFIX}{target_id}:*{WRITER_SUFFIX}")
            } else {
                format!("{SESSION_HOST_PREFIX}*{WRITER_SUFFIX}")
            };
            let mut w_stmt = connection
                .prepare(
                    "SELECT substr(CAST(key AS BLOB), 1, 513), length(CAST(key AS BLOB)) \
                     FROM ItemTable WHERE key GLOB ?1 LIMIT ?2",
                )
                .map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
            let mut w_rows = w_stmt
                .query(params![writer_glob, row_cap])
                .map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
            while let Some(row) = w_rows.next().map_err(|source| DriverError::Sqlite {
                path: data_db.clone(),
                source,
            })? {
                let raw_key: Vec<u8> = row.get(0).map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
                let raw_key_len: i64 = row.get(1).map_err(|source| DriverError::Sqlite {
                    path: data_db.clone(),
                    source,
                })?;
                if let Some(key) = validate_raw_item_key(&raw_key, raw_key_len) {
                    if let Some((sid, pid)) = parse_writer_lease_key(key) {
                        if is_safe_session_segment(sid) {
                            writer_pids.entry(sid.to_owned()).or_default().insert(pid);
                        }
                    }
                }
            }
        }

        connection
            .execute_batch("COMMIT;")
            .map_err(|source| DriverError::Sqlite {
                path: data_db.clone(),
                source,
            })?;

        // Also union session directories under sessions/<sid>/session.sqlite.
        let sessions_dir = sqlite_root.join("sessions");
        let mut sessions_dir_safe = false;
        if sessions_dir.exists() || fs::symlink_metadata(&sessions_dir).is_ok() {
            match fs::symlink_metadata(&sessions_dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    output.warnings.push(driver_warning(
                        WarningCode::SourceRefusedUnsafe,
                        "refusing symlinked or non-directory Grok SQLite sessions".to_owned(),
                    ));
                }
                Ok(_) => {
                    sessions_dir_safe = true;
                    if let Some(target_id) = &context.request.session_id {
                        if !invalid_exec_ids.contains(target_id)
                            && !candidates.contains_key(target_id)
                            && sessions_dir.join(target_id).exists()
                        {
                            candidates.insert(target_id.clone(), None);
                        }
                    } else if let Ok(entries) = fs::read_dir(&sessions_dir) {
                        for (idx, entry) in entries.enumerate() {
                            if idx >= MAX_SQLITE_FILTER_SCAN_ROWS {
                                output.truncated = true;
                                break;
                            }
                            let Ok(entry) = entry else {
                                output.warnings.push(driver_warning(
                                    WarningCode::SourcePartiallyEnumerated,
                                    "incomplete read of Grok SQLite sessions".to_owned(),
                                ));
                                continue;
                            };
                            let Some(sid) = entry.file_name().to_str().map(str::to_owned) else {
                                continue;
                            };
                            if sid.starts_with('.') || invalid_exec_ids.contains(&sid) {
                                continue;
                            }
                            if !is_safe_session_segment(&sid) {
                                continue;
                            }
                            candidates.entry(sid).or_insert(None);
                        }
                    } else {
                        output.warnings.push(driver_warning(
                            WarningCode::SourcePartiallyEnumerated,
                            "unable to enumerate Grok SQLite sessions".to_owned(),
                        ));
                    }
                }
                Err(_) => {
                    output.warnings.push(driver_warning(
                        WarningCode::SourcePartiallyEnumerated,
                        "unable to stat Grok SQLite sessions".to_owned(),
                    ));
                }
            }
        }

        let is_filtered = !targeted
            && (context.request.working_directory.is_some()
                || context.request.modified_since.is_some());
        let mut matched_records = Vec::new();
        let total_candidates = candidates.len();

        for (idx, (session_id, cwd_opt)) in candidates.into_iter().enumerate() {
            let has_more = idx + 1 < total_candidates || output.truncated;
            if !is_filtered && output.examined >= context.request.max_sessions {
                output.truncated = true;
                break;
            }
            // Push `--cwd` down before opening session.sqlite!
            if !targeted {
                if let Some(expected_cwd) = &context.request.working_directory {
                    let Some(actual_cwd) = cwd_opt.as_deref() else {
                        continue;
                    };
                    if !cwd_contains(expected_cwd, actual_cwd) {
                        continue;
                    }
                }
            }

            let mut created_at = None;
            let mut updated_at = None;
            let mut locator = data_db.clone();

            if sessions_dir_safe {
                let session_subdir = sessions_dir.join(&session_id);
                let session_db = session_subdir.join("session.sqlite");
                if session_subdir.exists() || fs::symlink_metadata(&session_subdir).is_ok() {
                    match fs::symlink_metadata(&session_subdir) {
                        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                            if is_filtered && output.examined >= context.request.max_sessions {
                                output.truncated = true;
                                break;
                            }
                            output.examined += 1;
                            output.warnings.push(driver_warning(
                                WarningCode::SourceRefusedUnsafe,
                                "refusing symlinked or non-directory Grok session folder"
                                    .to_owned(),
                            ));
                            if is_filtered
                                && output.examined >= context.request.max_sessions
                                && has_more
                            {
                                output.truncated = true;
                                break;
                            }
                            continue;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            if is_filtered && output.examined >= context.request.max_sessions {
                                output.truncated = true;
                                break;
                            }
                            output.examined += 1;
                            output.warnings.push(driver_warning(
                                WarningCode::SourceUnreadable,
                                format!("unable to stat Grok session directory: {err}"),
                            ));
                            continue;
                        }
                    }

                    if session_db.exists() || fs::symlink_metadata(&session_db).is_ok() {
                        locator.clone_from(&session_db);
                        match read_session_sqlite_meta(&session_db, &session_id) {
                            Ok(Ok(meta)) => {
                                created_at = meta.created_at;
                                updated_at = meta.updated_at;
                            }
                            Ok(Err(warning)) => {
                                if is_filtered && output.examined >= context.request.max_sessions {
                                    output.truncated = true;
                                    break;
                                }
                                output.examined += 1;
                                output.warnings.push(warning);
                                if is_filtered
                                    && output.examined >= context.request.max_sessions
                                    && has_more
                                {
                                    output.truncated = true;
                                    break;
                                }
                                continue;
                            }
                            Err(error) => {
                                if is_filtered && output.examined >= context.request.max_sessions {
                                    output.truncated = true;
                                    break;
                                }
                                output.examined += 1;
                                output
                                    .warnings
                                    .push(driver_warning(error.warning_code(), error.to_string()));
                                if is_filtered
                                    && output.examined >= context.request.max_sessions
                                    && has_more
                                {
                                    output.truncated = true;
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                }
            }

            if let Some(reason) = invalid_record_metadata(
                &session_id,
                None,
                cwd_opt.as_deref().and_then(Path::to_str),
                &locator,
            ) {
                if is_filtered && output.examined >= context.request.max_sessions {
                    output.truncated = true;
                    break;
                }
                output.examined += 1;
                output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Grok session with out-of-contract metadata: {reason}"),
                ));
                if is_filtered && output.examined >= context.request.max_sessions && has_more {
                    output.truncated = true;
                    break;
                }
                continue;
            }

            let pid =
                resolve_grok_pid_in_context(&session_id, writer_pids.get(&session_id), context);
            let cwd_prov = cwd_opt
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let created_prov = created_at
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let updated_prov = updated_at
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let record = SessionRecord {
                contract: SESSION_RECORD_CONTRACT,
                driver: DRIVER_ID,
                harness: Harness::Grok,
                session_id,
                harness_version: None,
                working_directory: cwd_opt,
                created_at,
                updated_at,
                provenance: SessionProvenance {
                    working_directory: cwd_prov,
                    created_at: created_prov,
                    updated_at: updated_prov,
                },
                source: SessionSource {
                    kind: SourceKind::Sqlite,
                    locator,
                },
                compatibility: Compatibility::UnknownVersion,
                observed_live: pid.is_some(),
                pid,
            };

            if is_filtered && !context.request.matches(&record) {
                continue;
            }
            if !is_filtered {
                output.examined += 1;
            }
            matched_records.push(record);
        }

        matched_records.sort_by(|left, right| {
            right
                .updated_at
                .cmp(&left.updated_at)
                .then_with(|| left.session_id.cmp(&right.session_id))
        });

        if is_filtered {
            let room = context.request.max_sessions.saturating_sub(output.examined);
            if matched_records.len() > room {
                matched_records.truncate(room);
                output.truncated = true;
            }
            output.examined = output.examined.saturating_add(matched_records.len());
        } else if matched_records.len() > context.request.max_sessions {
            matched_records.truncate(context.request.max_sessions);
            output.truncated = true;
        }
        let grok_cmdline_omitted = context.has_omitted_command_line(Harness::Grok);
        let needs_liveness_warning = matched_records
            .iter()
            .filter(|record| !record.observed_live && context.request.matches(record))
            .any(|record| {
                if grok_cmdline_omitted {
                    return true;
                }
                context.observed_processes().is_some_and(|observed| {
                    writer_pids
                        .get(&record.session_id)
                        .is_some_and(|candidates| {
                            candidates.iter().any(|candidate_pid| {
                                *candidate_pid > 0
                                    && observed.iter().any(|proc| {
                                        proc.pid() == *candidate_pid
                                            && proc.executable_path().is_none()
                                            && proc.command_line().is_none()
                                    })
                            })
                        })
                })
            });
        if needs_liveness_warning {
            output.warnings.push(driver_warning(
                WarningCode::SourcePartiallyEnumerated,
                "Grok process command line omitted; argv liveness fallback was not evaluated"
                    .to_owned(),
            ));
        }
        output.sessions = matched_records;
        Ok(output)
    }

    fn search_exact(
        &self,
        context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError> {
        let sqlite_root = context.request.home.join(".grok/agent-host");
        let root_meta = fs::symlink_metadata(&sqlite_root).map_err(|source| DriverError::Io {
            path: sqlite_root.clone(),
            source,
        })?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(DriverError::UnsafeSource { path: sqlite_root });
        }
        let sessions_dir = sqlite_root.join("sessions");
        let mut output = SearchDriverOutput::default();
        if sessions_dir.exists() || fs::symlink_metadata(&sessions_dir).is_ok() {
            match fs::symlink_metadata(&sessions_dir) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
                Ok(_) => {
                    output.warnings.push(driver_warning(
                        WarningCode::SourceRefusedUnsafe,
                        "refusing symlinked or non-directory Grok SQLite sessions".to_owned(),
                    ));
                    for session in sessions {
                        if session.source.kind == SourceKind::Sqlite {
                            output.inconclusive.push(session.clone());
                        }
                    }
                    return Ok(output);
                }
                Err(source) => {
                    return Err(DriverError::Io {
                        path: sessions_dir,
                        source,
                    });
                }
            }
        } else {
            for session in sessions {
                if session.source.kind == SourceKind::Sqlite {
                    output.inconclusive.push(session.clone());
                }
            }
            return Ok(output);
        }

        let tables = [("ItemTable", "value"), ("cursorDiskKV", "value")];
        for session in sessions {
            if session.source.kind != SourceKind::Sqlite {
                continue;
            }
            if !is_safe_session_segment(&session.session_id) {
                output.warnings.push(driver_warning(
                    WarningCode::SourceRefusedUnsafe,
                    "refusing unsafe Grok session identifier during search".to_owned(),
                ));
                continue;
            }
            let session_subdir = sessions_dir.join(&session.session_id);
            if !session_subdir.exists() && fs::symlink_metadata(&session_subdir).is_err() {
                output.inconclusive.push(session.clone());
                continue;
            }
            match fs::symlink_metadata(&session_subdir) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
                Ok(_) => {
                    output.warnings.push(driver_warning(
                        WarningCode::SourceRefusedUnsafe,
                        "refusing symlinked or non-directory Grok session folder".to_owned(),
                    ));
                    continue;
                }
                Err(err) => {
                    output.warnings.push(driver_warning(
                        WarningCode::SourceUnreadable,
                        format!("unable to stat Grok session directory: {err}"),
                    ));
                    continue;
                }
            }
            let db_path = session_subdir.join("session.sqlite");
            if !db_path.exists() && fs::symlink_metadata(&db_path).is_err() {
                output.inconclusive.push(session.clone());
                continue;
            }
            match scan_grok_session_db(&db_path, &tables, markers, limits.max_source_bytes) {
                Ok((marker_labels, scan_truncated)) => {
                    if !marker_labels.is_empty() {
                        output.matches.push(IdentityMatch {
                            session: session.clone(),
                            marker_labels,
                            scan_truncated,
                        });
                    } else if scan_truncated {
                        output.inconclusive.push(session.clone());
                    }
                }
                Err(error) => output
                    .warnings
                    .push(driver_warning(error.warning_code(), error.to_string())),
            }
        }
        Ok(output)
    }

    fn applies_to_recovery_root(&self, root: &Path) -> bool {
        if recovery_path_has_symlink(root) {
            return true;
        }
        let Ok(meta) = fs::symlink_metadata(root) else {
            return true;
        };
        if meta.file_type().is_symlink() {
            return true;
        }
        if meta.is_file() {
            return true;
        }
        if meta.is_dir() {
            return is_direct_grok_sqlite_dir(root)
                || root.join("agent-host").exists()
                || fs::symlink_metadata(root.join("agent-host")).is_ok();
        }
        true
    }

    fn recovery_scan(
        &self,
        context: &RecoveryDriverContext<'_>,
        sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        recovery_grok_sqlite(context, sink)
    }
}

fn scan_grok_session_db(
    database: &Path,
    sources: &[(&str, &str)],
    markers: &[IdentityMarker],
    max_source_bytes: usize,
) -> Result<(Vec<String>, bool), DriverError> {
    let connection = open_readonly_wal_sqlite(database)?;
    let mut bytes_read = 0usize;
    let mut rows_read = 0usize;
    let mut matched = vec![false; markers.len()];
    let mut scan_truncated = false;

    'sources: for (source_index, (table, column)) in sources.iter().enumerate() {
        if matched.iter().all(|v| *v) {
            break;
        }
        if !table_exists(&connection, table, database)? {
            continue;
        }
        let sql = format!(
            "SELECT rowid, length(CAST({column} AS BLOB)), \
             CAST(substr(CAST({column} AS BLOB), 1, ?2) AS BLOB) \
             FROM {table} WHERE {column} IS NOT NULL AND rowid > ?1 \
             ORDER BY rowid LIMIT 1"
        );
        let mut stmt = connection
            .prepare(&sql)
            .map_err(|source| DriverError::Sqlite {
                path: database.to_path_buf(),
                source,
            })?;
        let mut last_rowid = i64::MIN;
        loop {
            if rows_read == MAX_SQLITE_ROWS_PER_SESSION {
                scan_truncated = whole_db_sources_have_more(
                    &connection,
                    sources,
                    source_index,
                    last_rowid,
                    database,
                )?;
                break 'sources;
            }
            let remaining = max_source_bytes - bytes_read;
            let row = stmt
                .query_row(params![last_rowid, remaining], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, usize>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .optional()
                .map_err(|source| DriverError::Sqlite {
                    path: database.to_path_buf(),
                    source,
                })?;
            let Some((rowid, source_len, bytes)) = row else {
                break;
            };
            rows_read += 1;
            last_rowid = rowid;
            let inspected = bytes.len().min(remaining);
            mark_matches(&bytes[..inspected], markers, &mut matched);
            bytes_read += inspected;
            if source_len > inspected {
                scan_truncated = true;
                break 'sources;
            }
            if bytes_read == max_source_bytes {
                scan_truncated = whole_db_sources_have_more(
                    &connection,
                    sources,
                    source_index,
                    last_rowid,
                    database,
                )?;
                break 'sources;
            }
            if matched.iter().all(|v| *v) {
                break 'sources;
            }
        }
    }
    connection
        .execute_batch("COMMIT;")
        .map_err(|source| DriverError::Sqlite {
            path: database.to_path_buf(),
            source,
        })?;
    let labels = markers
        .iter()
        .zip(matched)
        .filter(|(_, found)| *found)
        .map(|(m, _)| m.label.clone())
        .collect();
    Ok((labels, scan_truncated))
}

fn whole_db_sources_have_more(
    connection: &Connection,
    sources: &[(&str, &str)],
    source_index: usize,
    last_rowid: i64,
    path: &Path,
) -> Result<bool, DriverError> {
    let (current_table, current_column) = sources[source_index];
    let current_sql = format!(
        "SELECT EXISTS(SELECT 1 FROM {current_table} WHERE {current_column} IS NOT NULL AND rowid > ?1)"
    );
    let current_more: bool = connection
        .query_row(&current_sql, params![last_rowid], |r| r.get(0))
        .map_err(|source| DriverError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
    if current_more {
        return Ok(true);
    }
    for (table, column) in &sources[source_index + 1..] {
        if !table_exists(connection, table, path)? {
            continue;
        }
        let sql = format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE {column} IS NOT NULL)");
        let has_rows: bool = connection
            .query_row(&sql, [], |r| r.get(0))
            .map_err(|source| DriverError::Sqlite {
                path: path.to_path_buf(),
                source,
            })?;
        if has_rows {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` when `root` itself is a direct Grok 2.x `SQLite` store
/// directory (as opposed to the parent `.grok` root or a legacy 1.x
/// `.grok/sessions` directory), even when `data.sqlite` is missing.
pub(super) fn is_direct_grok_sqlite_dir(root: &Path) -> bool {
    if root.join("data.sqlite").exists() || fs::symlink_metadata(root.join("data.sqlite")).is_ok() {
        return true;
    }
    if root.file_name().and_then(|name| name.to_str()) == Some("agent-host") {
        return true;
    }
    let sessions_dir = root.join("sessions");
    let Ok(meta) = fs::symlink_metadata(&sessions_dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(&sessions_dir) else {
        return false;
    };
    for entry in entries.take(32).flatten() {
        let Ok(child_meta) = entry.metadata() else {
            continue;
        };
        if !child_meta.is_dir() {
            continue;
        }
        let Ok(sym) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if sym.file_type().is_symlink() {
            continue;
        }
        if fs::symlink_metadata(entry.path().join("session.sqlite")).is_ok() {
            return true;
        }
    }
    false
}

/// Scan `data.sqlite` `execConfig` rows under `DDR-0002` budgets.
///
/// Returns `false` only when an examination budget or stop condition halts the
/// entire census; returns `true` on clean completion or source-level index
/// failures so directory-shaped roots still examine `sessions/<id>/session.sqlite`
/// while preserving partial coverage (`complete: false`).
#[allow(clippy::too_many_lines)]
fn recovery_grok_index_db(
    context: &RecoveryDriverContext<'_>,
    data_db: &Path,
    exec_configs: &mut Vec<(String, Option<PathBuf>)>,
    seen_exec_ids: &mut BTreeSet<String>,
    invalid_exec_ids: &mut BTreeSet<String>,
    output: &mut RecoveryDriverOutput,
) -> bool {
    let harness = Harness::Grok;
    let connection = match open_readonly_wal_sqlite(data_db) {
        Ok(conn) => conn,
        Err(DriverError::UnsafeSource { .. }) => {
            recovery_source_failure(
                output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::ReadMetadata,
                "Grok data.sqlite or WAL sidecar is unsafe",
            );
            return true;
        }
        Err(DriverError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            recovery_source_failure(
                output,
                harness,
                "source_missing",
                FailureCode::SourceMissing,
                FailureOperation::Enumerate,
                "Grok data.sqlite missing",
            );
            return true;
        }
        Err(DriverError::SourceChangedDuringRead { .. }) => {
            recovery_source_failure(
                output,
                harness,
                "source_changed",
                FailureCode::SourceChanged,
                FailureOperation::ReadMetadata,
                "Grok data.sqlite changed during open",
            );
            return true;
        }
        Err(_) => {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Grok data.sqlite unreadable",
            );
            return true;
        }
    };

    let Ok(true) = table_exists(&connection, "ItemTable", data_db) else {
        let _ = connection.execute_batch("COMMIT;");
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "Grok data.sqlite has no ItemTable",
        );
        return true;
    };

    let cap_plus_one = i64::try_from(MAX_ITEM_VALUE_BYTES + 1).unwrap_or(65_537);
    let Ok(mut stmt) = connection.prepare(
        "SELECT substr(CAST(key AS BLOB), 1, 513), length(CAST(key AS BLOB)), \
         length(CAST(value AS BLOB)), substr(CAST(value AS TEXT), 1, ?1) \
         FROM ItemTable WHERE key GLOB 'agentHostDaemon:execConfig:*' ORDER BY key",
    ) else {
        let _ = connection.execute_batch("COMMIT;");
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "Grok execConfig query failed",
        );
        return true;
    };

    let Ok(mut rows) = stmt.query(params![cap_plus_one]) else {
        drop(stmt);
        let _ = connection.execute_batch("COMMIT;");
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "Grok execConfig rows unavailable",
        );
        return true;
    };

    loop {
        if let Some(reason) = context.stop_reason() {
            let _ = connection.execute_batch("COMMIT;");
            recovery_reason(output, reason);
            return false;
        }
        let row = match rows.next() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => {
                let _ = connection.execute_batch("COMMIT;");
                recovery_source_failure(
                    output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "Grok execConfig row unreadable",
                );
                return true;
            }
        };
        if output.entries_visited == context.budget.entries {
            let _ = connection.execute_batch("COMMIT;");
            recovery_reason(output, "entries_limit");
            return false;
        }
        output.entries_visited += 1;
        let (Ok(raw_key), Ok(raw_key_len), Ok(raw_len), Ok(text)) = (
            row.get::<_, Vec<u8>>(0),
            row.get::<_, i64>(1),
            row.get::<_, usize>(2),
            row.get::<_, String>(3),
        ) else {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Grok execConfig columns unreadable",
            );
            continue;
        };
        if raw_len > context.budget.record_bytes || raw_len > MAX_ITEM_VALUE_BYTES {
            let _ = connection.execute_batch("COMMIT;");
            recovery_reason(output, "record_bytes_limit");
            return false;
        }
        let row_bytes = raw_key.len().saturating_add(text.len());
        if row_bytes
            > context
                .budget
                .metadata_bytes
                .saturating_sub(output.metadata_bytes_read)
        {
            let _ = connection.execute_batch("COMMIT;");
            recovery_reason(output, "metadata_bytes_limit");
            return false;
        }
        output.metadata_bytes_read += row_bytes;
        let Some(key) = validate_raw_item_key(&raw_key, raw_key_len) else {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Grok execConfig key is invalid, NUL-containing, or overlong",
            );
            continue;
        };
        let Some(sid) = key.strip_prefix(EXEC_CONFIG_PREFIX) else {
            continue;
        };
        if !is_safe_session_segment(sid) {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Grok execConfig session identifier is unsafe",
            );
            continue;
        }
        let Ok(cfg) = serde_json::from_str::<ExecConfigPayload>(&text) else {
            invalid_exec_ids.insert(sid.to_owned());
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Grok execConfig JSON malformed",
            );
            continue;
        };
        let cwd = cfg
            .workspace_paths
            .and_then(|paths| paths.into_iter().find(|p| !p.is_empty()))
            .map(PathBuf::from);
        seen_exec_ids.insert(sid.to_owned());
        exec_configs.push((sid.to_owned(), cwd));
    }
    drop(rows);
    drop(stmt);
    if connection.execute_batch("COMMIT;").is_err() {
        recovery_source_failure(
            output,
            harness,
            "source_changed",
            FailureCode::SourceChanged,
            FailureOperation::ReadMetadata,
            "Grok data.sqlite snapshot did not complete",
        );
    }
    true
}

fn regular_file_mtime(path: &Path) -> Option<std::time::SystemTime> {
    let meta = fs::symlink_metadata(path).ok()?;
    if crowprims_store::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return None;
    }
    meta.modified().ok()
}

fn candidate_grok_sqlite_mtime(
    sessions_dir: &Path,
    session_id: &str,
) -> Option<std::time::SystemTime> {
    let subdir = sessions_dir.join(session_id);
    let sub_meta = fs::symlink_metadata(&subdir).ok()?;
    if crowprims_store::is_symlink_or_reparse_point(&sub_meta) || !sub_meta.is_dir() {
        return None;
    }
    let db_mtime = regular_file_mtime(&subdir.join("session.sqlite"));
    let wal_mtime = regular_file_mtime(&subdir.join("session.sqlite-wal"));
    db_mtime.max(wal_mtime)
}

#[allow(clippy::too_many_lines)]
fn recovery_grok_sqlite(
    context: &RecoveryDriverContext<'_>,
    sink: &mut dyn FnMut(SessionRecord),
) -> RecoveryDriverOutput {
    let harness = Harness::Grok;
    let mut output = RecoveryDriverOutput::default();
    let root = context.root;
    if recovery_path_has_symlink(root) {
        recovery_source_failure(
            &mut output,
            harness,
            "source_refused",
            FailureCode::SourceRefused,
            FailureOperation::Enumerate,
            "Grok SQLite path contains a link",
        );
        return output;
    }
    let meta = match fs::symlink_metadata(root) {
        Err(error) => {
            let (reason, code) = if error.kind() == std::io::ErrorKind::NotFound {
                ("source_missing", FailureCode::SourceMissing)
            } else {
                ("source_unreadable", FailureCode::SourceUnreadable)
            };
            recovery_source_failure(
                &mut output,
                harness,
                reason,
                code,
                FailureOperation::Enumerate,
                "Grok SQLite source unavailable",
            );
            return output;
        }
        Ok(m) if m.file_type().is_symlink() => {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "Grok SQLite root is a link",
            );
            return output;
        }
        Ok(m) => m,
    };

    // File-shaped inputs strictly limit examination to that single SQLite file;
    // compound `data.sqlite + sessions/<id>/session.sqlite` traversal only runs
    // when the caller supplies a directory-shaped store root.
    let (data_db, sessions_dir_opt) = if meta.is_file() {
        (root.to_path_buf(), None)
    } else if meta.is_dir() {
        if is_direct_grok_sqlite_dir(root) {
            (root.join("data.sqlite"), Some(root.join("sessions")))
        } else if root.join("agent-host").exists()
            || fs::symlink_metadata(root.join("agent-host")).is_ok()
        {
            let sub = root.join("agent-host");
            if recovery_path_has_symlink(&sub) {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_refused",
                    FailureCode::SourceRefused,
                    FailureOperation::Enumerate,
                    "Grok SQLite subdirectory is a link",
                );
                return output;
            }
            match fs::symlink_metadata(&sub) {
                Ok(sub_meta) if sub_meta.is_dir() && !sub_meta.file_type().is_symlink() => {}
                Ok(_) => {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_refused",
                        FailureCode::SourceRefused,
                        FailureOperation::Enumerate,
                        "Grok SQLite subdirectory is not a directory",
                    );
                    return output;
                }
                Err(_) => {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::Enumerate,
                        "Grok SQLite subdirectory unavailable",
                    );
                    return output;
                }
            }
            (sub.join("data.sqlite"), Some(sub.join("sessions")))
        } else {
            // Caller passed a legacy `.grok/sessions` directory; nothing for SQLite store to scan.
            output.complete = true;
            return output;
        }
    } else {
        recovery_source_failure(
            &mut output,
            harness,
            "source_refused",
            FailureCode::SourceRefused,
            FailureOperation::Enumerate,
            "Grok SQLite root is neither directory nor SQLite file",
        );
        return output;
    };

    let mut exec_configs = Vec::new();
    let mut seen_exec_ids = BTreeSet::new();
    let mut invalid_exec_ids = BTreeSet::new();
    if !recovery_grok_index_db(
        context,
        &data_db,
        &mut exec_configs,
        &mut seen_exec_ids,
        &mut invalid_exec_ids,
        &mut output,
    ) {
        return output;
    }

    let mut sessions_dir_safe = false;
    if let Some(ref sessions_dir) = sessions_dir_opt {
        if sessions_dir.exists() || fs::symlink_metadata(sessions_dir).is_ok() {
            if recovery_path_has_symlink(sessions_dir) {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_refused",
                    FailureCode::SourceRefused,
                    FailureOperation::Enumerate,
                    "Grok SQLite sessions directory is a link",
                );
            } else {
                match fs::symlink_metadata(sessions_dir) {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
                        sessions_dir_safe = true;
                    }
                    Ok(_) => {
                        recovery_source_failure(
                            &mut output,
                            harness,
                            "source_refused",
                            FailureCode::SourceRefused,
                            FailureOperation::Enumerate,
                            "Grok SQLite sessions path is not a directory",
                        );
                    }
                    Err(_) => {
                        recovery_source_failure(
                            &mut output,
                            harness,
                            "source_unreadable",
                            FailureCode::SourceUnreadable,
                            FailureOperation::Enumerate,
                            "unable to stat Grok SQLite sessions directory",
                        );
                    }
                }
            }
        }
    }

    if let (true, Some(ref sessions_dir)) = (sessions_dir_safe, &sessions_dir_opt) {
        match fs::read_dir(sessions_dir) {
            Ok(entries) => {
                let mut dir_only = Vec::new();
                for entry in entries {
                    if let Some(reason) = context.stop_reason() {
                        recovery_reason(&mut output, reason);
                        return output;
                    }
                    if output.entries_visited == context.budget.entries {
                        recovery_reason(&mut output, "entries_limit");
                        return output;
                    }
                    output.entries_visited += 1;
                    let Ok(entry) = entry else {
                        recovery_source_failure(
                            &mut output,
                            harness,
                            "source_unreadable",
                            FailureCode::SourceUnreadable,
                            FailureOperation::Enumerate,
                            "incomplete read of Grok SQLite sessions directory",
                        );
                        continue;
                    };
                    let Some(sid) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if sid.starts_with('.')
                        || seen_exec_ids.contains(&sid)
                        || invalid_exec_ids.contains(&sid)
                        || !is_safe_session_segment(&sid)
                    {
                        continue;
                    }
                    dir_only.push(sid);
                }
                dir_only.sort();
                for sid in dir_only {
                    exec_configs.push((sid, None));
                }
            }
            Err(_) => {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::Enumerate,
                    "unable to enumerate Grok SQLite sessions directory",
                );
            }
        }
    }

    let mut ordered_candidates: Vec<(String, Option<PathBuf>, bool)> =
        if let (true, Some(ref sessions_dir)) = (sessions_dir_safe, &sessions_dir_opt) {
            if exec_configs.len() > 1 {
                let mut keyed = Vec::new();
                for (session_id, cwd_opt) in exec_configs {
                    if let Some(reason) = context.stop_reason() {
                        recovery_reason(&mut output, reason);
                        return output;
                    }
                    if output.metadata_reads == context.budget.metadata_reads {
                        recovery_reason(&mut output, "metadata_reads_limit");
                        break;
                    }
                    output.metadata_reads += 1;
                    let mtime = candidate_grok_sqlite_mtime(sessions_dir, &session_id);
                    keyed.push((mtime, session_id, cwd_opt));
                }
                keyed.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                keyed
                    .into_iter()
                    .map(|(_, session_id, cwd_opt)| (session_id, cwd_opt, true))
                    .collect()
            } else {
                exec_configs
                    .into_iter()
                    .map(|(sid, cwd)| (sid, cwd, false))
                    .collect()
            }
        } else {
            exec_configs
                .into_iter()
                .map(|(sid, cwd)| (sid, cwd, false))
                .collect()
        };

    for (session_id, cwd_opt, metadata_read_charged) in ordered_candidates.drain(..) {
        if let Some(reason) = context.stop_reason() {
            recovery_reason(&mut output, reason);
            return output;
        }
        if output.candidates_examined == context.budget.candidates {
            recovery_reason(&mut output, "candidates_limit");
            return output;
        }
        if !metadata_read_charged {
            if output.metadata_reads == context.budget.metadata_reads {
                recovery_reason(&mut output, "metadata_reads_limit");
                return output;
            }
            output.metadata_reads += 1;
        }
        output.candidates_examined += 1;

        let mut created_at = None;
        let mut updated_at = None;
        let mut locator = data_db.clone();

        if let (true, Some(ref sessions_dir)) = (sessions_dir_safe, &sessions_dir_opt) {
            let session_subdir = sessions_dir.join(&session_id);
            let session_db = session_subdir.join("session.sqlite");
            match fs::symlink_metadata(&session_subdir) {
                Ok(sub_meta) => {
                    if recovery_path_has_symlink(&session_subdir)
                        || sub_meta.file_type().is_symlink()
                        || !sub_meta.is_dir()
                    {
                        recovery_source_failure(
                            &mut output,
                            harness,
                            "source_refused",
                            FailureCode::SourceRefused,
                            FailureOperation::ReadMetadata,
                            "Grok session path is a link or non-directory",
                        );
                        continue;
                    }
                    if fs::symlink_metadata(&session_db).is_ok() {
                        locator.clone_from(&session_db);
                        match read_session_sqlite_meta(&session_db, &session_id) {
                            Ok(Ok(meta)) => {
                                if meta.approx_bytes
                                    > context
                                        .budget
                                        .metadata_bytes
                                        .saturating_sub(output.metadata_bytes_read)
                                {
                                    recovery_reason(&mut output, "metadata_bytes_limit");
                                    return output;
                                }
                                output.metadata_bytes_read += meta.approx_bytes;
                                created_at = meta.created_at;
                                updated_at = meta.updated_at;
                            }
                            Ok(Err(warn)) => {
                                if warn.code == WarningCode::RecordExcludedInvalidTimestamp {
                                    // Normalize invalid epoch to "invalid" so recovery_census counts invalid_timestamps.
                                    created_at = Some("invalid".to_owned());
                                } else {
                                    recovery_source_failure(
                                        &mut output,
                                        harness,
                                        "source_unreadable",
                                        FailureCode::SourceUnreadable,
                                        FailureOperation::ReadMetadata,
                                        "Grok session.sqlite metadata invalid",
                                    );
                                    continue;
                                }
                            }
                            Err(DriverError::UnsafeSource { .. }) => {
                                recovery_source_failure(
                                    &mut output,
                                    harness,
                                    "source_refused",
                                    FailureCode::SourceRefused,
                                    FailureOperation::ReadMetadata,
                                    "Grok session.sqlite or sidecar is unsafe",
                                );
                                continue;
                            }
                            Err(_) => {
                                recovery_source_failure(
                                    &mut output,
                                    harness,
                                    "source_unreadable",
                                    FailureCode::SourceUnreadable,
                                    FailureOperation::ReadMetadata,
                                    "Grok session.sqlite unreadable",
                                );
                                continue;
                            }
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "unable to stat Grok session directory",
                    );
                    continue;
                }
            }
        }

        if invalid_record_metadata(
            &session_id,
            None,
            cwd_opt.as_deref().and_then(Path::to_str),
            &locator,
        )
        .is_some()
        {
            recovery_source_failure(
                &mut output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Grok session metadata out of contract",
            );
            continue;
        }

        let cwd_prov = cwd_opt
            .as_ref()
            .map(|_| MetadataProvenance::HarnessMetadata);
        let created_prov = created_at
            .as_ref()
            .map(|_| MetadataProvenance::HarnessMetadata);
        let updated_prov = updated_at
            .as_ref()
            .map(|_| MetadataProvenance::HarnessMetadata);
        let record = SessionRecord {
            contract: SESSION_RECORD_CONTRACT,
            driver: DRIVER_ID,
            harness,
            session_id,
            harness_version: None,
            working_directory: cwd_opt,
            created_at,
            updated_at,
            provenance: SessionProvenance {
                working_directory: cwd_prov,
                created_at: created_prov,
                updated_at: updated_prov,
            },
            source: SessionSource {
                kind: SourceKind::Sqlite,
                locator,
            },
            compatibility: Compatibility::UnknownVersion,
            observed_live: false,
            pid: None,
        };
        if !recovery_record(&mut output, context, record, sink) {
            return output;
        }
    }

    output.complete = output.reasons.is_empty();
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DiscoveryRequest, DriverContext, ProcessEvidence};
    use crowprims_testkit::FixtureHome;

    #[test]
    fn writer_lease_parser_extracts_valid_session_and_pid_only() {
        assert_eq!(
            parse_writer_lease_key(
                "agentHostDaemon:sessionHost:49fb073b-1234:65150:abc-def:writer"
            ),
            Some(("49fb073b-1234", 65150))
        );
        assert_eq!(
            parse_writer_lease_key("agentHostDaemon:sessionHost:sid:0:inst:writer"),
            None
        );
        assert_eq!(
            parse_writer_lease_key("agentHostDaemon:sessionHost:sid:notpid:inst:writer"),
            None
        );
        assert_eq!(
            parse_writer_lease_key("agentHostDaemon:sessionHost:sid:123:extra:seg:writer"),
            None
        );
    }

    #[test]
    fn dead_or_recycled_writer_pid_never_marks_session_live() {
        let mut pids = BTreeSet::new();
        pids.insert(65150);
        // Dead PID (not in process snapshot).
        assert_eq!(resolve_grok_pid("sid-1", Some(&pids), &[]), None);
        // Recycled PID owned by a non-Grok process.
        let recycled = vec![ProcessEvidence {
            pid: 65150,
            name: "postgres".to_owned(),
            command_line: vec!["/usr/local/bin/postgres".to_owned()],
        }];
        assert_eq!(resolve_grok_pid("sid-1", Some(&pids), &recycled), None);
        // Live Grok daemon/client process.
        let live = vec![ProcessEvidence {
            pid: 65150,
            name: "grok".to_owned(),
            command_line: vec!["/usr/local/bin/grok".to_owned()],
        }];
        assert_eq!(resolve_grok_pid("sid-1", Some(&pids), &live), Some(65150));

        // Same-name Grok PID reuse: a stale writer lease for session A whose PID is now
        // occupied by another Grok process B (working on session B) still matches by
        // lease + process class (`observed_live` is liveness observation, never
        // incarnation-bound session ownership or controller authority; callers
        // needing incarnation binding must bracket by process start time).
        let reused_grok = vec![ProcessEvidence {
            pid: 65150,
            name: "grok".to_owned(),
            command_line: vec![
                "/usr/local/bin/grok".to_owned(),
                "--resume".to_owned(),
                "sid-other-b".to_owned(),
            ],
        }];
        assert_eq!(
            resolve_grok_pid("sid-stale-a", Some(&pids), &reused_grok),
            Some(65150)
        );
    }

    #[test]
    fn open_readonly_wal_sqlite_creates_no_sidecar_litter_when_wal_absent_and_reads_live_wal() {
        let home = FixtureHome::new().unwrap();
        let db_path = home.path().join("clean_wal.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT); \
             INSERT INTO ItemTable VALUES ('k1', 'v1');",
        )
        .unwrap();
        drop(conn);
        let wal = home.path().join("clean_wal.sqlite-wal");
        let shm = home.path().join("clean_wal.sqlite-shm");
        assert!(!wal.exists(), "cleanly closed WAL DB should have no -wal");
        assert!(!shm.exists(), "cleanly closed WAL DB should have no -shm");

        // Opening via open_readonly_wal_sqlite must NOT leave -wal or -shm files behind!
        let ro = open_readonly_wal_sqlite(&db_path).unwrap();
        let val: String = ro
            .query_row("SELECT value FROM ItemTable WHERE key='k1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(val, "v1");
        ro.execute_batch("COMMIT;").unwrap();
        drop(ro);
        assert!(!wal.exists(), "must not create -wal litter on clean WAL DB");
        assert!(!shm.exists(), "must not create -shm litter on clean WAL DB");

        // Now keep an active writer open with an uncheckpointed WAL transaction!
        let writer = Connection::open(&db_path).unwrap();
        writer
            .execute_batch(
                "PRAGMA wal_autocheckpoint=0; INSERT INTO ItemTable VALUES ('k2', 'v2');",
            )
            .unwrap();
        assert!(wal.exists(), "active WAL writer creates -wal");
        let ro_live = open_readonly_wal_sqlite(&db_path).unwrap();
        let val2: String = ro_live
            .query_row("SELECT value FROM ItemTable WHERE key='k2'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(val2, "v2", "uncheckpointed WAL row must be visible");
        ro_live.execute_batch("COMMIT;").unwrap();
        drop(ro_live);
        drop(writer);
    }

    #[test]
    fn grok_sqlite_discovers_sessions_omits_titles_and_rejects_traversal() {
        let home = FixtureHome::new().unwrap();
        let ah_root = home.path().join(".grok/agent-host");
        fs::create_dir_all(ah_root.join("sessions/grok2-sid")).unwrap();
        let data_db = ah_root.join("data.sqlite");
        let c1 = Connection::open(&data_db).unwrap();
        c1.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:grok2-sid',
                 '{\"workspacePaths\":[\"/work/grok2\"],\"projectDir\":\"/unused\"}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:../escape',
                 '{\"workspacePaths\":[\"/work/grok2\"]}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:sessionHost:grok2-sid:4242:inst-1:writer',
                 '4242'
             );",
        )
        .unwrap();
        drop(c1);

        let sess_db = ah_root.join("sessions/grok2-sid/session.sqlite");
        let c2 = Connection::open(&sess_db).unwrap();
        c2.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
             INSERT INTO ItemTable VALUES (
                 'agentHost:sessionManifest',
                 '{\"sessionId\":\"grok2-sid\",\"createdAtMs\":1788084000000}'
             );
             INSERT INTO ItemTable VALUES (
                 'agentHost:listingProjection',
                 '{\"title\":\"SENSITIVE_PROMPT_TITLE_NEVER_EMIT\",\"updatedAtMs\":1788087600000}'
             );
             INSERT INTO cursorDiskKV VALUES ('msg:1', 'SENSITIVE_BODY_NEVER_EMIT');",
        )
        .unwrap();
        drop(c2);

        let request = DiscoveryRequest::new(home.path().to_path_buf());
        let processes = vec![ProcessEvidence {
            pid: 4242,
            name: "grok".to_owned(),
            command_line: vec!["grok".to_owned()],
        }];
        let ctx = DriverContext::new(&request, &processes);
        let out = GrokSqliteDriver.discover(&ctx).unwrap();
        assert_eq!(out.sessions.len(), 1);
        assert_eq!(
            out.warnings.len(),
            1,
            "unsafe ../escape key must warn and skip"
        );
        let rec = &out.sessions[0];
        assert_eq!(rec.driver, "grok-sqlite-v1");
        assert_eq!(rec.session_id, "grok2-sid");
        assert_eq!(
            rec.working_directory.as_deref(),
            Some(Path::new("/work/grok2"))
        );
        assert_eq!(rec.created_at.as_deref(), Some("2026-08-30T10:00:00Z"));
        assert_eq!(rec.updated_at.as_deref(), Some("2026-08-30T11:00:00Z"));
        assert!(rec.observed_live);
        assert_eq!(rec.pid, Some(4242));
        let json = serde_json::to_string(rec).unwrap();
        assert!(!json.contains("SENSITIVE_PROMPT_TITLE_NEVER_EMIT"));
        assert!(!json.contains("SENSITIVE_BODY_NEVER_EMIT"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_sessions_dir_is_never_traversed_during_discovery_or_search() {
        let home = FixtureHome::new().unwrap();
        let ah_root = home.path().join(".grok/agent-host");
        fs::create_dir_all(&ah_root).unwrap();
        let c1 = Connection::open(ah_root.join("data.sqlite")).unwrap();
        c1.execute_batch(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES (
                 'agentHostDaemon:execConfig:victim',
                 '{\"workspacePaths\":[\"/work/victim\"]}'
             );",
        )
        .unwrap();
        drop(c1);

        let external = home.path().join("outside-sessions");
        fs::create_dir_all(external.join("victim")).unwrap();
        let ext_db = Connection::open(external.join("victim/session.sqlite")).unwrap();
        ext_db
            .execute_batch(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
                 INSERT INTO ItemTable VALUES (
                     'agentHost:sessionManifest',
                     '{\"sessionId\":\"victim\",\"createdAtMs\":1788084000000}'
                 );
                 INSERT INTO cursorDiskKV VALUES ('m1', 'OUTSIDE_MARKER_MUST_NOT_READ');",
            )
            .unwrap();
        drop(ext_db);

        std::os::unix::fs::symlink(&external, ah_root.join("sessions")).unwrap();

        let request = DiscoveryRequest::new(home.path().to_path_buf());
        let ctx = DriverContext::new(&request, &[]);
        let out = GrokSqliteDriver.discover(&ctx).unwrap();
        assert!(
            out.warnings
                .iter()
                .any(|w| w.code == WarningCode::SourceRefusedUnsafe),
            "{:?}",
            out.warnings
        );
        assert_eq!(out.sessions.len(), 1);
        assert_eq!(
            out.sessions[0].created_at, None,
            "must not open session.sqlite beneath symlinked sessions/"
        );
        assert_eq!(out.sessions[0].source.locator, ah_root.join("data.sqlite"));

        let markers = vec![IdentityMarker {
            label: "leak".to_owned(),
            exact: "OUTSIDE_MARKER_MUST_NOT_READ".to_owned(),
        }];
        let search = GrokSqliteDriver
            .search_exact(&ctx, &out.sessions, &markers, SearchLimits::default())
            .unwrap();
        assert!(search.matches.is_empty());
        assert!(
            search
                .warnings
                .iter()
                .any(|w| w.code == WarningCode::SourceRefusedUnsafe),
            "{:?}",
            search.warnings
        );
    }

    #[test]
    fn nul_containing_item_table_keys_are_rejected_without_aliasing() {
        let home = FixtureHome::new().unwrap();
        let ah_root = home.path().join(".grok/agent-host");
        fs::create_dir_all(&ah_root).unwrap();
        let c1 = Connection::open(ah_root.join("data.sqlite")).unwrap();
        c1.execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);")
            .unwrap();
        let nul_key = "agentHostDaemon:execConfig:safe\0tail";
        c1.execute(
            "INSERT INTO ItemTable VALUES (?1, '{\"workspacePaths\":[\"/work/aliased\"]}')",
            params![nul_key],
        )
        .unwrap();
        drop(c1);

        let request = DiscoveryRequest::new(home.path().to_path_buf());
        let ctx = DriverContext::new(&request, &[]);
        let out = GrokSqliteDriver.discover(&ctx).unwrap();
        assert!(
            out.sessions.is_empty(),
            "NUL-containing key must never project to 'safe': {:?}",
            out.sessions
        );
        assert!(
            out.warnings
                .iter()
                .any(|w| w.code == WarningCode::SourceUnreadable),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn open_readonly_wal_sqlite_round_trips_non_ascii_and_reserved_uri_characters() {
        let home = FixtureHome::new().unwrap();
        #[cfg(unix)]
        let dir_name = "café ?# % & space";
        #[cfg(not(unix))]
        let dir_name = "café # % & space";
        let unicode_dir = home.path().join(dir_name);
        fs::create_dir_all(&unicode_dir).unwrap();
        let db_path = unicode_dir.join("store.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO ItemTable VALUES ('k_utf8', 'ok');",
        )
        .unwrap();
        drop(conn);
        assert!(!unicode_dir.join("store.sqlite-wal").exists());

        let ro = open_readonly_wal_sqlite(&db_path).unwrap();
        let val: String = ro
            .query_row(
                "SELECT value FROM ItemTable WHERE key = 'k_utf8'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(val, "ok");
        ro.execute_batch("COMMIT;").unwrap();
        drop(ro);
        assert!(!unicode_dir.join("store.sqlite-wal").exists());
        assert!(!unicode_dir.join("store.sqlite-shm").exists());
    }
}
