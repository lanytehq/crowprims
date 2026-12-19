use super::{
    ensure_regular_nofollow, invalid_record_metadata, mark_matches, open_readonly_wal_sqlite,
    recovery_path_has_symlink, recovery_reason, recovery_record, recovery_source_failure,
    table_exists, DRIVER_VERSION, MAX_SQLITE_FILTER_SCAN_ROWS, MAX_SQLITE_ROWS_PER_SESSION,
};
use crate::recovery::{FailureCode, FailureOperation};
use crate::{
    cwd_contains, driver_warning, is_harness_process, normalize_lexical, Compatibility,
    DriverContext, DriverDescriptor, DriverError, DriverOutput, DriverWarning, Harness,
    IdentityMarker, IdentityMatch, MetadataProvenance, ProcessView, RecoveryDriverContext,
    RecoveryDriverOutput, SearchDriverOutput, SearchLimits, SessionDriver, SessionProvenance,
    SessionRecord, SessionSource, SourceKind, WarningCode, MAX_PATH_CHARS, MAX_SESSION_ID_CHARS,
    SESSION_RECORD_CONTRACT,
};
use percent_encoding::percent_decode_str;
use rusqlite::types::ValueRef;
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use sysprims_proc::{FdFilter, FdKind};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

const DRIVER_ID: &str = "agy-sqlite-v1";
const MAX_WORKSPACE_JSON_BYTES: usize = 65_536;
const MAX_DATETIME_BYTES: usize = 128;
const MAX_SUMMARY_BLOB_BYTES: usize = 262_144;

pub struct AgyDriver;

#[derive(Default)]
struct TrajectoryMetadataSummary {
    working_directory: Option<PathBuf>,
    created_at: Option<String>,
    is_subagent: bool,
}

struct ParsedSummaryRow {
    session_id: String,
    working_directory: Option<PathBuf>,
    created_at: Option<String>,
    updated_at: String,
    updated_dt: OffsetDateTime,
}

enum RowDisposition {
    Keep(ParsedSummaryRow),
    InvalidTimestamp {
        session_id: String,
        working_directory: Option<PathBuf>,
        created_at: Option<String>,
        updated_at: Option<String>,
        warning: DriverWarning,
    },
    Subagent(String),
    Warn {
        known_id: Option<String>,
        warning: DriverWarning,
    },
}

impl RowDisposition {
    fn known_id(&self) -> Option<&str> {
        match self {
            Self::Keep(row) => Some(&row.session_id),
            Self::InvalidTimestamp { session_id, .. } | Self::Subagent(session_id) => {
                Some(session_id)
            }
            Self::Warn { known_id, .. } => known_id.as_deref(),
        }
    }
}

enum InlineWarnFallback {
    Unavailable,
    Subagent,
    ExtraWarning(DriverWarning),
    Recovered {
        meta: TrajectoryMetadataSummary,
        conv_db: PathBuf,
    },
}

fn try_recover_warned_summary_from_conv_db(
    sid: &str,
    conversations_dir: &Path,
    canonical_agy_root: &Path,
) -> InlineWarnFallback {
    let conv_db = conversations_dir.join(format!("{sid}.db"));
    match fs::symlink_metadata(&conv_db) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => InlineWarnFallback::Unavailable,
        Err(source) => {
            let err = DriverError::Io {
                path: conv_db,
                source,
            };
            InlineWarnFallback::ExtraWarning(driver_warning(err.warning_code(), err.to_string()))
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            InlineWarnFallback::ExtraWarning(driver_warning(
                WarningCode::SourceRefusedUnsafe,
                "refusing symlinked or non-regular Agy conversation database".to_owned(),
            ))
        }
        Ok(_) => match read_conversation_db_metadata(&conv_db, canonical_agy_root) {
            Ok(Some(meta)) if meta.is_subagent => InlineWarnFallback::Subagent,
            Ok(Some(meta)) if meta.working_directory.is_some() || meta.created_at.is_some() => {
                InlineWarnFallback::Recovered { meta, conv_db }
            }
            Ok(Some(_) | None) => InlineWarnFallback::Unavailable,
            Err(error) => InlineWarnFallback::ExtraWarning(driver_warning(
                error.warning_code(),
                error.to_string(),
            )),
        },
    }
}

struct RawSummaryColumns {
    raw_id: Vec<u8>,
    id_len: i64,
    raw_workspaces: Vec<u8>,
    workspaces_len: i64,
    raw_modified: Vec<u8>,
    modified_len: i64,
    nesting_depth: Result<i64, &'static str>,
    raw_bad_depth_len: usize,
    raw_parent: Vec<u8>,
    parent_len: i64,
    raw_summary: Option<Vec<u8>>,
    summary_len: Option<i64>,
    column_error: Option<&'static str>,
}

impl RawSummaryColumns {
    fn scalar_bytes(&self) -> usize {
        self.raw_id
            .len()
            .saturating_add(self.raw_workspaces.len())
            .saturating_add(self.raw_modified.len())
            .saturating_add(self.raw_bad_depth_len)
            .saturating_add(self.raw_parent.len())
    }

    fn loaded_bytes(&self) -> usize {
        self.scalar_bytes()
            .saturating_add(self.raw_summary.as_ref().map_or(0, Vec::len))
    }
}

fn read_blob_ref(row: &rusqlite::Row<'_>, idx: usize, err: &mut Option<&'static str>) -> Vec<u8> {
    match row.get_ref(idx) {
        Ok(ValueRef::Null) => Vec::new(),
        Ok(ValueRef::Blob(b) | ValueRef::Text(b)) => b.to_vec(),
        Ok(ValueRef::Integer(_) | ValueRef::Real(_)) => {
            err.get_or_insert("unexpected numeric storage class in blob projection");
            Vec::new()
        }
        Err(_) => {
            err.get_or_insert("unable to read summary blob projection");
            Vec::new()
        }
    }
}

fn read_opt_blob_ref(
    row: &rusqlite::Row<'_>,
    idx: usize,
    err: &mut Option<&'static str>,
) -> Option<Vec<u8>> {
    match row.get_ref(idx) {
        Ok(ValueRef::Null) => None,
        Ok(ValueRef::Blob(b) | ValueRef::Text(b)) => Some(b.to_vec()),
        Ok(ValueRef::Integer(_) | ValueRef::Real(_)) => {
            err.get_or_insert("unexpected numeric storage class in optional blob projection");
            None
        }
        Err(_) => {
            err.get_or_insert("unable to read optional summary blob projection");
            None
        }
    }
}

fn read_opt_i64_ref(
    row: &rusqlite::Row<'_>,
    idx: usize,
    err: &mut Option<&'static str>,
) -> Option<i64> {
    match row.get_ref(idx) {
        Ok(ValueRef::Null) => None,
        Ok(ValueRef::Integer(n)) => Some(n),
        Ok(_) => {
            err.get_or_insert("unexpected non-integer length projection");
            None
        }
        Err(_) => {
            err.get_or_insert("unable to read integer length projection");
            None
        }
    }
}

fn read_raw_summary_columns(row: &rusqlite::Row<'_>) -> RawSummaryColumns {
    let mut column_error = None;
    let raw_id = read_blob_ref(row, 0, &mut column_error);
    let id_len = read_opt_i64_ref(row, 1, &mut column_error).unwrap_or(-1);
    let raw_workspaces = read_blob_ref(row, 2, &mut column_error);
    let workspaces_len = read_opt_i64_ref(row, 3, &mut column_error).unwrap_or(-1);
    let raw_modified = read_blob_ref(row, 4, &mut column_error);
    let modified_len = read_opt_i64_ref(row, 5, &mut column_error).unwrap_or(-1);
    let depth_type = match row.get_ref(6) {
        Ok(ValueRef::Text(bytes)) => std::str::from_utf8(bytes).unwrap_or("invalid"),
        _ => "invalid",
    };
    let raw_depth_int = read_opt_i64_ref(row, 7, &mut column_error).unwrap_or(0);
    let raw_bad_depth_len = match row.get_ref(8) {
        Ok(ValueRef::Blob(b) | ValueRef::Text(b)) => b.len(),
        _ => 0,
    };
    let nesting_depth = match depth_type {
        "integer" | "null" => Ok(raw_depth_int),
        _ => Err("nesting_depth column is not an integer"),
    };
    let raw_parent = read_blob_ref(row, 9, &mut column_error);
    let parent_len = read_opt_i64_ref(row, 10, &mut column_error).unwrap_or(-1);
    let raw_summary = read_opt_blob_ref(row, 11, &mut column_error);
    let summary_len = read_opt_i64_ref(row, 12, &mut column_error);

    RawSummaryColumns {
        raw_id,
        id_len,
        raw_workspaces,
        workspaces_len,
        raw_modified,
        modified_len,
        nesting_depth,
        raw_bad_depth_len,
        raw_parent,
        parent_len,
        raw_summary,
        summary_len,
        column_error,
    }
}

fn is_safe_session_segment(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_SESSION_ID_CHARS
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains('\0')
        && !id.chars().any(char::is_control)
}

fn blob_to_bounded_str(
    raw: Vec<u8>,
    byte_len: i64,
    max_bytes: usize,
) -> Result<String, &'static str> {
    if byte_len < 0 {
        return Err("negative column length");
    }
    let Ok(len) = usize::try_from(byte_len) else {
        return Err("column length overflow");
    };
    if len > max_bytes || raw.len() != len {
        return Err("column exceeds byte cap");
    }
    if raw.contains(&0) {
        return Err("column contains embedded NUL byte");
    }
    String::from_utf8(raw).map_err(|_| "column is not valid UTF-8")
}

pub(super) fn parse_file_uri_to_path(uri: &str) -> Result<PathBuf, &'static str> {
    let Some(rest) = uri.strip_prefix("file://") else {
        return Err("workspace URI does not start with file://");
    };
    let encoded_path = if let Some(local) = rest.strip_prefix("localhost/") {
        format!("/{local}")
    } else if rest.starts_with('/') {
        rest.to_owned()
    } else {
        return Err("workspace URI carries non-local authority");
    };
    if encoded_path.contains('?') || encoded_path.contains('#') {
        return Err("workspace URI contains query or fragment");
    }
    let decoded = percent_decode_str(&encoded_path)
        .decode_utf8()
        .map_err(|_| "workspace URI percent-decoding is not valid UTF-8")?;
    if decoded.is_empty() || decoded.contains('\0') || decoded.chars().any(char::is_control) {
        return Err("workspace URI decoded path is empty or contains control bytes");
    }
    let normalized = strip_windows_drive_leading_slash(&decoded);
    if normalized.chars().count() > MAX_PATH_CHARS {
        return Err("workspace URI path exceeds MAX_PATH_CHARS");
    }
    #[cfg(not(windows))]
    if !normalized.starts_with('/') {
        return Err("workspace URI path is not absolute");
    }
    Ok(PathBuf::from(normalized))
}

fn strip_windows_drive_leading_slash(decoded: &str) -> &str {
    let bytes = decoded.as_bytes();
    if bytes.len() >= 4
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
        && (bytes[3] == b'/' || bytes[3] == b'\\')
    {
        #[cfg(windows)]
        {
            return &decoded[1..];
        }
    }
    decoded
}

fn parse_workspace_uris_json(raw_json: &str) -> Result<Option<PathBuf>, &'static str> {
    let uris: Vec<String> =
        serde_json::from_str(raw_json).map_err(|_| "workspace_uris is not a JSON string array")?;
    let Some(first) = uris.first() else {
        return Ok(None);
    };
    if first.is_empty() {
        return Ok(None);
    }
    parse_file_uri_to_path(first).map(Some)
}

fn parse_agy_datetime(raw: &str) -> Result<(String, OffsetDateTime), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return Err("empty or non-ASCII timestamp".to_owned());
    }
    let mut normalized = trimmed.to_owned();
    if normalized.get(10..11) == Some(" ") {
        normalized.replace_range(10..11, "T");
    }
    if let Some(tail) = normalized.get(11..) {
        if let Some(space_idx) = tail.find(' ').map(|idx| idx + 11) {
            let suffix = normalized.get(space_idx + 1..).unwrap_or_default();
            if suffix.starts_with('+') || suffix.starts_with('-') || suffix == "Z" {
                normalized.replace_range(space_idx..=space_idx, "");
            }
        }
    }
    let parsed = OffsetDateTime::parse(&normalized, &Rfc3339).map_err(|error| error.to_string())?;
    let utc = parsed.to_offset(UtcOffset::UTC);
    let formatted = utc.format(&Rfc3339).map_err(|error| error.to_string())?;
    Ok((formatted, utc))
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, ()> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for idx in 0..10 {
        let Some(&byte) = buf.get(*pos) else {
            return Err(());
        };
        *pos += 1;
        if idx == 9 && byte > 1 {
            return Err(());
        }
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(())
}

fn skip_or_slice_wire<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    wire_type: u64,
) -> Result<Option<&'a [u8]>, ()> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(None)
        }
        1 => {
            let end = pos
                .checked_add(8)
                .filter(|&end| end <= buf.len())
                .ok_or(())?;
            *pos = end;
            Ok(None)
        }
        2 => {
            let raw_len = read_varint(buf, pos)?;
            let len = usize::try_from(raw_len).map_err(|_| ())?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= buf.len())
                .ok_or(())?;
            let slice = &buf[*pos..end];
            *pos = end;
            Ok(Some(slice))
        }
        5 => {
            let end = pos
                .checked_add(4)
                .filter(|&end| end <= buf.len())
                .ok_or(())?;
            *pos = end;
            Ok(None)
        }
        _ => Err(()),
    }
}

fn decode_proto_timestamp(bytes: &[u8]) -> Result<String, String> {
    let mut pos = 0_usize;
    let mut seconds = 0_i64;
    let mut nanos = 0_i32;
    while pos < bytes.len() {
        let tag =
            read_varint(bytes, &mut pos).map_err(|()| "malformed timestamp tag".to_owned())?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 1 && wire_type == 0 {
            let raw = read_varint(bytes, &mut pos)
                .map_err(|()| "malformed timestamp seconds".to_owned())?;
            seconds = i64::from_ne_bytes(raw.to_ne_bytes());
        } else if field_number == 2 && wire_type == 0 {
            let raw = read_varint(bytes, &mut pos)
                .map_err(|()| "malformed timestamp nanos".to_owned())?;
            nanos = i32::try_from(raw).map_err(|_| "timestamp nanos out of range".to_owned())?;
        } else {
            let _ = skip_or_slice_wire(bytes, &mut pos, wire_type)
                .map_err(|()| "malformed timestamp field".to_owned())?;
        }
    }
    if !(0..1_000_000_000).contains(&nanos) {
        return Err("timestamp nanos outside 0..1_000_000_000".to_owned());
    }
    let total_nanos = i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
    let dt = OffsetDateTime::from_unix_timestamp_nanos(total_nanos)
        .map_err(|error| error.to_string())?
        .to_offset(UtcOffset::UTC);
    dt.format(&Rfc3339).map_err(|error| error.to_string())
}

/// Extract wire field 7 (`google.protobuf.Timestamp created_time`) from
/// `CascadeTrajectorySummary` (`raw_summary`) while wire-skipping all text
/// fields without UTF-8 decoding.
fn extract_raw_summary_created_at(blob: &[u8]) -> Result<Option<String>, String> {
    let mut pos = 0_usize;
    let mut created_at = None;
    while pos < blob.len() {
        let tag = read_varint(blob, &mut pos)
            .map_err(|()| "malformed raw_summary wire tag".to_owned())?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 7 && wire_type == 2 {
            let slice = skip_or_slice_wire(blob, &mut pos, wire_type)
                .map_err(|()| "truncated raw_summary timestamp".to_owned())?
                .ok_or_else(|| "missing raw_summary timestamp payload".to_owned())?;
            created_at = Some(decode_proto_timestamp(slice)?);
        } else {
            let _ = skip_or_slice_wire(blob, &mut pos, wire_type)
                .map_err(|()| "malformed raw_summary wire payload".to_owned())?;
        }
    }
    Ok(created_at)
}

fn extract_workspace_info_uri(bytes: &[u8]) -> Result<Option<PathBuf>, ()> {
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let tag = read_varint(bytes, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 1 && wire_type == 2 {
            if let Some(slice) = skip_or_slice_wire(bytes, &mut pos, wire_type)? {
                if !slice.is_empty() {
                    let uri = std::str::from_utf8(slice).map_err(|_| ())?;
                    let path = parse_file_uri_to_path(uri).map_err(|_| ())?;
                    return Ok(Some(path));
                }
            }
        } else {
            let _ = skip_or_slice_wire(bytes, &mut pos, wire_type)?;
        }
    }
    Ok(None)
}

/// Extract content-free metadata from `CortexTrajectoryMetadata`
/// (`trajectory_metadata_blob.data`, `id = 'main'`).
fn extract_trajectory_metadata(blob: &[u8]) -> Result<TrajectoryMetadataSummary, String> {
    let mut pos = 0_usize;
    let mut summary = TrajectoryMetadataSummary::default();
    let mut fallback_workspace: Option<PathBuf> = None;
    while pos < blob.len() {
        let tag = read_varint(blob, &mut pos)
            .map_err(|()| "malformed trajectory_metadata_blob tag".to_owned())?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_number, wire_type) {
            (1, 2) => {
                let slice = skip_or_slice_wire(blob, &mut pos, wire_type)
                    .map_err(|()| "truncated workspace_info field".to_owned())?
                    .unwrap_or_default();
                if fallback_workspace.is_none() {
                    fallback_workspace = extract_workspace_info_uri(slice)
                        .map_err(|()| "invalid workspace_info URI".to_owned())?;
                }
            }
            (2, 2) => {
                let slice = skip_or_slice_wire(blob, &mut pos, wire_type)
                    .map_err(|()| "truncated created_at timestamp".to_owned())?
                    .unwrap_or_default();
                summary.created_at = Some(decode_proto_timestamp(slice)?);
            }
            (5, 2) => {
                let slice = skip_or_slice_wire(blob, &mut pos, wire_type)
                    .map_err(|()| "truncated parent_conversation_id".to_owned())?
                    .unwrap_or_default();
                if !slice.is_empty() {
                    summary.is_subagent = true;
                }
            }
            (7, 2) => {
                let slice = skip_or_slice_wire(blob, &mut pos, wire_type)
                    .map_err(|()| "truncated workspace_uris entry".to_owned())?
                    .unwrap_or_default();
                if summary.working_directory.is_none() && !slice.is_empty() {
                    let uri = std::str::from_utf8(slice)
                        .map_err(|_| "workspace_uris entry is not UTF-8".to_owned())?;
                    let path = parse_file_uri_to_path(uri).map_err(str::to_owned)?;
                    summary.working_directory = Some(path);
                }
            }
            (17, 0) => {
                let depth = read_varint(blob, &mut pos)
                    .map_err(|()| "malformed nesting_depth varint".to_owned())?;
                if depth != 0 {
                    summary.is_subagent = true;
                }
            }
            _ => {
                let _ = skip_or_slice_wire(blob, &mut pos, wire_type)
                    .map_err(|()| "malformed trajectory_metadata_blob field".to_owned())?;
            }
        }
    }
    if summary.working_directory.is_none() {
        summary.working_directory = fallback_workspace;
    }
    Ok(summary)
}

fn extract_argv_conversation_id(command_line: &[String]) -> Option<String> {
    let mut iter = command_line.iter();
    while let Some(arg) = iter.next() {
        if let Some(val) = arg.strip_prefix("--conversation=") {
            if is_safe_session_segment(val) {
                return Some(val.to_owned());
            }
        } else if arg == "--conversation" {
            if let Some(val) = iter.next() {
                if is_safe_session_segment(val) {
                    return Some(val.clone());
                }
            }
        }
    }
    None
}

fn resolve_agy_live_pids_in_context(
    agy_root: &Path,
    context: &DriverContext<'_>,
) -> (BTreeMap<String, u32>, bool) {
    let filter = FdFilter {
        kind: Some(FdKind::File),
    };
    let mut views = Vec::new();
    context.for_each_process_view(|view| views.push(view));
    resolve_agy_live_pids_with(agy_root, &views, |pid| {
        sysprims_proc::list_fds(pid, Some(&filter))
            .map(|snap| snap.fds.into_iter().filter_map(|fd| fd.path).collect())
            .unwrap_or_default()
    })
}

#[cfg(test)]
fn resolve_agy_live_pids(
    agy_root: &Path,
    processes: &[crate::ProcessEvidence],
) -> BTreeMap<String, u32> {
    let req = crate::DiscoveryRequest::new(agy_root.to_path_buf());
    let ctx = DriverContext::new(&req, processes);
    resolve_agy_live_pids_in_context(agy_root, &ctx).0
}

fn resolve_agy_live_pids_with<F>(
    agy_root: &Path,
    processes: &[ProcessView<'_>],
    mut list_file_fds: F,
) -> (BTreeMap<String, u32>, bool)
where
    F: FnMut(u32) -> Vec<String>,
{
    let mut live = BTreeMap::new();
    let mut unmatched_missing_cmdline = false;
    let presence_dir = agy_root.join("presence");
    let mut presence_roots = Vec::new();
    let presence_safe = match fs::symlink_metadata(&presence_dir) {
        Ok(meta) => meta.is_dir() && !meta.file_type().is_symlink(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    };
    if presence_safe {
        presence_roots.push(presence_dir.clone());
        if let Ok(canon_root) = fs::canonicalize(agy_root) {
            let canon_presence = canon_root.join("presence");
            if canon_presence != presence_dir {
                presence_roots.push(canon_presence);
            }
        }
    }

    for process in processes {
        if process.pid == 0 || !is_harness_process(Harness::Agy, *process) {
            continue;
        }
        let mut matched_via_fd = false;
        if !presence_roots.is_empty() {
            for fd_path in list_file_fds(process.pid) {
                let path = Path::new(&fd_path);
                for root in &presence_roots {
                    if let Ok(rel) = path.strip_prefix(root) {
                        if rel.components().count() == 1 {
                            if let Some(sid) = rel
                                .to_str()
                                .and_then(|name| name.strip_suffix(".lock"))
                                .filter(|sid| is_safe_session_segment(sid))
                            {
                                live.entry(sid.to_owned()).or_insert(process.pid);
                                matched_via_fd = true;
                            }
                        }
                    }
                }
            }
        }
        if !matched_via_fd {
            if let Some(argv) = process.command_line {
                if let Some(sid) = extract_argv_conversation_id(argv) {
                    live.entry(sid).or_insert(process.pid);
                }
            } else {
                unmatched_missing_cmdline = true;
            }
        }
    }
    (live, unmatched_missing_cmdline)
}

fn max_sqlite_mtime(db_path: &Path) -> Option<OffsetDateTime> {
    let base_mtime = fs::symlink_metadata(db_path)
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink())
        .and_then(|m| m.modified().ok())
        .map(|st| OffsetDateTime::from(st).to_offset(UtcOffset::UTC));
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    let wal_mtime = fs::symlink_metadata(&wal_path)
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink())
        .and_then(|m| m.modified().ok())
        .map(|st| OffsetDateTime::from(st).to_offset(UtcOffset::UTC));
    match (base_mtime, wal_mtime) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn is_trusted_os_alias(prefix: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let expected = if prefix == Path::new("/var") {
            Some(Path::new("/private/var"))
        } else if prefix == Path::new("/tmp") {
            Some(Path::new("/private/tmp"))
        } else if prefix == Path::new("/etc") {
            Some(Path::new("/private/etc"))
        } else {
            None
        };
        if let Some(target) = expected {
            return fs::canonicalize(prefix).is_ok_and(|actual| actual == target);
        }
    }
    let _ = prefix;
    false
}

fn open_agy_sqlite(
    db_path: &Path,
    canonical_boundary: &Path,
) -> Result<rusqlite::Connection, DriverError> {
    let Some(parent) = db_path.parent() else {
        return Err(DriverError::UnsafeSource {
            path: db_path.to_path_buf(),
        });
    };
    let parent_base = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let pre_meta = fs::symlink_metadata(parent_base).map_err(|source| DriverError::Io {
        path: parent_base.to_path_buf(),
        source,
    })?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_dir() {
        return Err(DriverError::UnsafeSource {
            path: parent_base.to_path_buf(),
        });
    }
    let pre_canon_parent = fs::canonicalize(parent_base).map_err(|source| DriverError::Io {
        path: db_path.to_path_buf(),
        source,
    })?;
    if !pre_canon_parent.starts_with(canonical_boundary) {
        return Err(DriverError::UnsafeSource {
            path: db_path.to_path_buf(),
        });
    }
    let conn = open_readonly_wal_sqlite(db_path)?;
    let post_meta = fs::symlink_metadata(parent_base).map_err(|source| DriverError::Io {
        path: parent_base.to_path_buf(),
        source,
    })?;
    if post_meta.file_type().is_symlink() || !post_meta.is_dir() {
        let _ = conn.execute_batch("COMMIT;");
        return Err(DriverError::UnsafeSource {
            path: parent_base.to_path_buf(),
        });
    }
    let post_canon_parent = fs::canonicalize(parent_base).map_err(|source| DriverError::Io {
        path: db_path.to_path_buf(),
        source,
    })?;
    if !post_canon_parent.starts_with(canonical_boundary) {
        let _ = conn.execute_batch("COMMIT;");
        return Err(DriverError::UnsafeSource {
            path: db_path.to_path_buf(),
        });
    }
    Ok(conn)
}

enum FallbackMetadataError {
    BudgetExhausted,
    CapExceeded,
    Driver(DriverError),
}

fn read_conversation_db_metadata(
    conv_db: &Path,
    canonical_boundary: &Path,
) -> Result<Option<TrajectoryMetadataSummary>, DriverError> {
    let mut ignored_bytes = 0_usize;
    read_conversation_db_metadata_bounded(
        conv_db,
        canonical_boundary,
        MAX_SUMMARY_BLOB_BYTES,
        &mut ignored_bytes,
    )
    .map_err(|err| match err {
        FallbackMetadataError::BudgetExhausted | FallbackMetadataError::CapExceeded => {
            DriverError::MetadataTooLarge {
                path: conv_db.to_path_buf(),
                max_bytes: MAX_SUMMARY_BLOB_BYTES,
            }
        }
        FallbackMetadataError::Driver(driver_err) => driver_err,
    })
}

fn read_conversation_db_metadata_bounded(
    conv_db: &Path,
    canonical_boundary: &Path,
    max_budget_bytes: usize,
    charged_bytes: &mut usize,
) -> Result<Option<TrajectoryMetadataSummary>, FallbackMetadataError> {
    let effective_cap = max_budget_bytes.min(MAX_SUMMARY_BLOB_BYTES);
    let conn =
        open_agy_sqlite(conv_db, canonical_boundary).map_err(FallbackMetadataError::Driver)?;
    if !table_exists(&conn, "trajectory_metadata_blob", conv_db)
        .map_err(FallbackMetadataError::Driver)?
    {
        let _ = conn.execute_batch("COMMIT;");
        return Ok(None);
    }
    let cap_plus_one = i64::try_from(effective_cap.saturating_add(1)).unwrap_or(262_145);
    let row: Option<(Option<Vec<u8>>, Option<i64>)> = conn
        .query_row(
            "SELECT substr(CAST(data AS BLOB), 1, ?1), length(CAST(data AS BLOB)) \
             FROM trajectory_metadata_blob WHERE id = 'main' LIMIT 1",
            params![cap_plus_one],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|source| {
            FallbackMetadataError::Driver(DriverError::Sqlite {
                path: conv_db.to_path_buf(),
                source,
            })
        })?;
    let _ = conn.execute_batch("COMMIT;");
    let Some((opt_blob, Some(byte_len))) = row else {
        return Ok(None);
    };
    let blob = opt_blob.unwrap_or_default();
    let Ok(len) = usize::try_from(byte_len) else {
        *charged_bytes = charged_bytes.saturating_add(blob.len().min(max_budget_bytes));
        return Err(FallbackMetadataError::CapExceeded);
    };
    if len > effective_cap || blob.len() != len {
        if len > max_budget_bytes && max_budget_bytes <= MAX_SUMMARY_BLOB_BYTES {
            *charged_bytes = charged_bytes.saturating_add(max_budget_bytes);
            return Err(FallbackMetadataError::BudgetExhausted);
        }
        *charged_bytes = charged_bytes.saturating_add(blob.len().min(max_budget_bytes));
        return Err(FallbackMetadataError::CapExceeded);
    }
    *charged_bytes = charged_bytes.saturating_add(len);
    extract_trajectory_metadata(&blob)
        .map(Some)
        .map_err(|reason| {
            FallbackMetadataError::Driver(DriverError::Io {
                path: conv_db.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, reason),
            })
        })
}

#[allow(clippy::too_many_lines)]
fn parse_summary_row(cols: RawSummaryColumns) -> RowDisposition {
    let session_id = match blob_to_bounded_str(cols.raw_id, cols.id_len, MAX_SESSION_ID_CHARS * 4) {
        Ok(id) if is_safe_session_segment(&id) => id,
        Ok(_) => {
            return RowDisposition::Warn {
                known_id: None,
                warning: driver_warning(
                    WarningCode::SourceUnreadable,
                    "skipped Agy conversation row with unsafe session identifier".to_owned(),
                ),
            };
        }
        Err(reason) => {
            return RowDisposition::Warn {
                known_id: None,
                warning: driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Agy conversation row with invalid identifier: {reason}"),
                ),
            };
        }
    };
    if let Some(col_err) = cols.column_error {
        return RowDisposition::Warn {
            known_id: Some(session_id),
            warning: driver_warning(
                WarningCode::SourceUnreadable,
                format!("skipped Agy conversation row with unreadable column: {col_err}"),
            ),
        };
    }
    let nesting_depth = match cols.nesting_depth {
        Ok(depth) => depth,
        Err(reason) => {
            return RowDisposition::Warn {
                known_id: Some(session_id),
                warning: driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Agy conversation row with invalid nesting_depth: {reason}"),
                ),
            };
        }
    };
    if nesting_depth != 0 {
        return RowDisposition::Subagent(session_id);
    }
    let parent_id =
        match blob_to_bounded_str(cols.raw_parent, cols.parent_len, MAX_SESSION_ID_CHARS * 4) {
            Ok(parent) => parent,
            Err(reason) => {
                return RowDisposition::Warn {
                    known_id: Some(session_id),
                    warning: driver_warning(
                        WarningCode::SourceUnreadable,
                        format!("skipped Agy conversation row with invalid parent id: {reason}"),
                    ),
                };
            }
        };
    if !parent_id.is_empty() {
        return RowDisposition::Subagent(session_id);
    }
    let workspaces_str = match blob_to_bounded_str(
        cols.raw_workspaces,
        cols.workspaces_len,
        MAX_WORKSPACE_JSON_BYTES,
    ) {
        Ok(val) => val,
        Err(reason) => {
            return RowDisposition::Warn {
                known_id: Some(session_id),
                warning: driver_warning(
                    WarningCode::SourceUnreadable,
                    format!(
                        "skipped Agy conversation row with unreadable workspace_uris: {reason}"
                    ),
                ),
            };
        }
    };
    let working_directory = match parse_workspace_uris_json(&workspaces_str) {
        Ok(dir) => dir,
        Err(reason) => {
            return RowDisposition::Warn {
                known_id: Some(session_id),
                warning: driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Agy conversation row with invalid workspace URI: {reason}"),
                ),
            };
        }
    };
    let modified_res =
        blob_to_bounded_str(cols.raw_modified, cols.modified_len, MAX_DATETIME_BYTES)
            .map_err(str::to_owned)
            .and_then(|val| parse_agy_datetime(&val));
    let created_res: Result<Option<String>, Result<String, DriverWarning>> =
        match (cols.raw_summary, cols.summary_len) {
            (Some(blob), Some(len)) if len > 0 => {
                let Ok(usize_len) = usize::try_from(len) else {
                    return RowDisposition::Warn {
                        known_id: Some(session_id),
                        warning: driver_warning(
                            WarningCode::SourceUnreadable,
                            "skipped Agy conversation row with negative raw_summary length"
                                .to_owned(),
                        ),
                    };
                };
                if usize_len > MAX_SUMMARY_BLOB_BYTES || blob.len() != usize_len {
                    return RowDisposition::Warn {
                        known_id: Some(session_id),
                        warning: driver_warning(
                            WarningCode::SourceUnreadable,
                            "skipped Agy conversation row exceeding raw_summary byte cap"
                                .to_owned(),
                        ),
                    };
                }
                extract_raw_summary_created_at(&blob).map_err(Ok)
            }
            _ => Ok(None),
        };

    match (modified_res, created_res) {
        (Ok((updated_at, modified_instant)), Ok(created_at)) => {
            RowDisposition::Keep(ParsedSummaryRow {
                session_id,
                working_directory,
                created_at,
                updated_at,
                updated_dt: modified_instant,
            })
        }
        (_, Err(Err(warn))) => RowDisposition::Warn {
            known_id: Some(session_id),
            warning: warn,
        },
        (mod_outcome, created_outcome) => {
            let (updated_at, warn_msg) = match mod_outcome {
                Ok((ts, _)) => (Some(ts), None),
                Err(reason) => (
                    Some("invalid".to_owned()),
                    Some(format!(
                        "excluded Agy conversation row with invalid updated timestamp: {reason}"
                    )),
                ),
            };
            let (created_at, created_msg) = match created_outcome {
                Ok(ts) => (ts, None),
                Err(Ok(reason)) => (
                    Some("invalid".to_owned()),
                    Some(format!(
                        "excluded Agy conversation row with invalid created timestamp: {reason}"
                    )),
                ),
                Err(Err(_)) => unreachable!(),
            };
            let msg = warn_msg.or(created_msg).unwrap_or_else(|| {
                "excluded Agy conversation row with invalid timestamp".to_owned()
            });
            RowDisposition::InvalidTimestamp {
                session_id,
                working_directory,
                created_at,
                updated_at,
                warning: driver_warning(WarningCode::RecordExcludedInvalidTimestamp, msg),
            }
        }
    }
}

fn validate_agy_home_root(home: &Path) -> Result<(PathBuf, PathBuf), DriverError> {
    if home.as_os_str().is_empty()
        || home
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(DriverError::UnsafeSource {
            path: home.to_path_buf(),
        });
    }
    let agy_root = home.join(".gemini").join("antigravity-cli");
    let summaries_db = agy_root.join("conversation_summaries.db");
    let mut prefix = PathBuf::new();
    for component in agy_root.components() {
        prefix.push(component.as_os_str());
        if matches!(component, Component::Prefix(_) | Component::CurDir) {
            continue;
        }
        let meta = match fs::symlink_metadata(&prefix) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(DriverError::SourceMissing { path: summaries_db });
            }
            Err(source) => {
                return Err(DriverError::Io {
                    path: prefix,
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() {
            if !is_trusted_os_alias(&prefix) {
                return Err(DriverError::UnsafeSource { path: prefix });
            }
        } else if !meta.is_dir() {
            return Err(DriverError::UnsafeSource { path: prefix });
        }
    }
    let canonical_home = fs::canonicalize(home).map_err(|source| DriverError::Io {
        path: home.to_path_buf(),
        source,
    })?;
    let canonical_agy = fs::canonicalize(&agy_root).map_err(|source| DriverError::Io {
        path: agy_root.clone(),
        source,
    })?;
    if !canonical_agy.starts_with(&canonical_home) {
        return Err(DriverError::UnsafeSource { path: agy_root });
    }
    Ok((agy_root, canonical_agy))
}

fn inspect_conversations_dir(conversations_dir: &Path, warnings: &mut Vec<DriverWarning>) -> bool {
    if !conversations_dir.exists() && fs::symlink_metadata(conversations_dir).is_err() {
        return false;
    }
    match fs::symlink_metadata(conversations_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => true,
        Ok(_) => {
            warnings.push(driver_warning(
                WarningCode::SourceRefusedUnsafe,
                "refusing symlinked or non-directory Agy conversations directory".to_owned(),
            ));
            false
        }
        Err(_) => {
            warnings.push(driver_warning(
                WarningCode::SourcePartiallyEnumerated,
                "unable to stat Agy conversations directory".to_owned(),
            ));
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_agy_record(
    session_id: String,
    working_directory: Option<PathBuf>,
    cwd_prov: Option<MetadataProvenance>,
    created_at: Option<String>,
    created_prov: Option<MetadataProvenance>,
    updated_at: Option<String>,
    updated_prov: Option<MetadataProvenance>,
    locator: PathBuf,
    pid: Option<u32>,
) -> Result<SessionRecord, String> {
    if let Some(reason) = invalid_record_metadata(
        &session_id,
        None,
        working_directory.as_deref().and_then(Path::to_str),
        &locator,
    ) {
        return Err(reason.to_owned());
    }
    Ok(SessionRecord {
        contract: SESSION_RECORD_CONTRACT,
        driver: DRIVER_ID,
        harness: Harness::Agy,
        session_id,
        harness_version: None,
        working_directory,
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
    })
}

impl SessionDriver for AgyDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: DRIVER_ID,
            harness: Harness::Agy,
            driver_version: DRIVER_VERSION,
            source_format: "conversation_summaries.db + conversations/<conversation-id>.db SQLite",
            tested_harness_versions: "1.5.13..=1.6.0",
            priority: 100,
        }
    }

    #[allow(clippy::too_many_lines, clippy::if_not_else)]
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError> {
        let (agy_root, canonical_agy_root) = validate_agy_home_root(&context.request.home)?;
        let summaries_db = agy_root.join("conversation_summaries.db");

        let conversations_dir = agy_root.join("conversations");
        let mut output = DriverOutput::default();
        let conversations_safe =
            inspect_conversations_dir(&conversations_dir, &mut output.warnings);
        let summaries_exists = summaries_db.exists() || fs::symlink_metadata(&summaries_db).is_ok();
        if !summaries_exists
            && !conversations_dir.exists()
            && fs::symlink_metadata(&conversations_dir).is_err()
        {
            return Err(DriverError::SourceMissing { path: summaries_db });
        }
        if !summaries_exists && !conversations_safe {
            return Ok(output);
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
            if summaries_exists {
                ensure_regular_nofollow(&summaries_db)?;
            }
            return Ok(output);
        }

        let (live_pids, unmatched_agy_missing_cmdline) =
            resolve_agy_live_pids_in_context(&agy_root, context);
        let expected_cwd = if targeted {
            None
        } else {
            context.request.working_directory.as_deref()
        };
        let modified_since = if targeted {
            None
        } else {
            context.request.modified_since
        };
        let mut seen_ids = BTreeSet::new();

        if summaries_exists {
            let conn = open_agy_sqlite(&summaries_db, &canonical_agy_root)?;
            if !table_exists(&conn, "conversation_summaries", &summaries_db)? {
                let _ = conn.execute_batch("COMMIT;");
                output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    "Agy conversation_summaries.db has no conversation_summaries table".to_owned(),
                ));
            } else {
                let id_cap = i64::try_from(MAX_SESSION_ID_CHARS * 4 + 1).unwrap_or(1025);
                let ws_cap = i64::try_from(MAX_WORKSPACE_JSON_BYTES + 1).unwrap_or(65_537);
                let dt_cap = i64::try_from(MAX_DATETIME_BYTES + 1).unwrap_or(129);
                let blob_cap = i64::try_from(MAX_SUMMARY_BLOB_BYTES + 1).unwrap_or(262_145);
                let row_cap = i64::try_from(MAX_SQLITE_FILTER_SCAN_ROWS + 1).unwrap_or(50_001);
                let sql = if targeted {
                    "SELECT substr(CAST(conversation_id AS BLOB), 1, ?1), length(CAST(conversation_id AS BLOB)), \
                            substr(CAST(workspace_uris AS BLOB), 1, ?2), length(CAST(workspace_uris AS BLOB)), \
                            substr(CAST(last_modified_time AS BLOB), 1, ?3), length(CAST(last_modified_time AS BLOB)), \
                            typeof(nesting_depth), \
                            CASE WHEN typeof(nesting_depth) = 'integer' THEN nesting_depth ELSE 0 END, \
                            CASE WHEN typeof(nesting_depth) IN ('text', 'blob') THEN substr(CAST(nesting_depth AS BLOB), 1, ?2) ELSE NULL END, \
                            substr(CAST(COALESCE(parent_conversation_id, '') AS BLOB), 1, ?1), \
                            length(CAST(COALESCE(parent_conversation_id, '') AS BLOB)), \
                            substr(CAST(raw_summary AS BLOB), 1, ?4), length(CAST(raw_summary AS BLOB)) \
                     FROM conversation_summaries WHERE conversation_id = ?5 LIMIT 2"
                } else {
                    "SELECT substr(CAST(conversation_id AS BLOB), 1, ?1), length(CAST(conversation_id AS BLOB)), \
                            substr(CAST(workspace_uris AS BLOB), 1, ?2), length(CAST(workspace_uris AS BLOB)), \
                            substr(CAST(last_modified_time AS BLOB), 1, ?3), length(CAST(last_modified_time AS BLOB)), \
                            typeof(nesting_depth), \
                            CASE WHEN typeof(nesting_depth) = 'integer' THEN nesting_depth ELSE 0 END, \
                            CASE WHEN typeof(nesting_depth) IN ('text', 'blob') THEN substr(CAST(nesting_depth AS BLOB), 1, ?2) ELSE NULL END, \
                            substr(CAST(COALESCE(parent_conversation_id, '') AS BLOB), 1, ?1), \
                            length(CAST(COALESCE(parent_conversation_id, '') AS BLOB)), \
                            substr(CAST(raw_summary AS BLOB), 1, ?4), length(CAST(raw_summary AS BLOB)) \
                     FROM conversation_summaries ORDER BY last_modified_time DESC, conversation_id ASC LIMIT ?5"
                };

                let query_result: Result<(), rusqlite::Error> = (|| {
                    let mut stmt = conn.prepare(sql)?;
                    let mut rows = if let Some(target_id) = &context.request.session_id {
                        stmt.query(params![id_cap, ws_cap, dt_cap, blob_cap, target_id])?
                    } else {
                        stmt.query(params![id_cap, ws_cap, dt_cap, blob_cap, row_cap])?
                    };
                    let mut scanned = 0_usize;
                    while let Some(row) = rows.next()? {
                        if !targeted && scanned >= MAX_SQLITE_FILTER_SCAN_ROWS {
                            output.truncated = true;
                            break;
                        }
                        scanned += 1;
                        let disposition = parse_summary_row(read_raw_summary_columns(row));
                        if let Some(known) = disposition.known_id() {
                            seen_ids.insert(known.to_owned());
                        }
                        let mut parsed = match disposition {
                            RowDisposition::Keep(parsed) => parsed,
                            RowDisposition::Subagent(_) => continue,
                            RowDisposition::InvalidTimestamp { warning, .. } => {
                                if !targeted && output.examined >= context.request.max_sessions {
                                    output.truncated = true;
                                    break;
                                }
                                output.examined += 1;
                                output.warnings.push(warning);
                                continue;
                            }
                            RowDisposition::Warn { known_id, warning } => {
                                let inline = match (conversations_safe, known_id.as_deref()) {
                                    (true, Some(sid)) => try_recover_warned_summary_from_conv_db(
                                        sid,
                                        &conversations_dir,
                                        &canonical_agy_root,
                                    ),
                                    _ => InlineWarnFallback::Unavailable,
                                };
                                match inline {
                                    InlineWarnFallback::Subagent => {
                                        output.warnings.push(warning);
                                        continue;
                                    }
                                    InlineWarnFallback::Recovered { meta, conv_db } => {
                                        output.warnings.push(warning);
                                        let Some(sid) = known_id else {
                                            continue;
                                        };
                                        if let Some(req_cwd) = expected_cwd {
                                            let matches_cwd =
                                                meta.working_directory.as_deref().is_some_and(
                                                    |actual| cwd_contains(req_cwd, actual),
                                                );
                                            if !matches_cwd {
                                                continue;
                                            }
                                        }
                                        let mtime_dt = max_sqlite_mtime(&conv_db);
                                        if let Some(cutoff) = modified_since {
                                            if mtime_dt.is_none_or(|dt| dt < cutoff) {
                                                continue;
                                            }
                                        }
                                        if !targeted
                                            && (output.sessions.len()
                                                >= context.request.max_sessions
                                                || output.examined >= context.request.max_sessions)
                                        {
                                            output.truncated = true;
                                            break;
                                        }
                                        let updated_at =
                                            mtime_dt.and_then(|dt| dt.format(&Rfc3339).ok());
                                        let updated_prov = updated_at
                                            .as_ref()
                                            .map(|_| MetadataProvenance::FilesystemMetadata);
                                        let cwd_prov = meta
                                            .working_directory
                                            .as_ref()
                                            .map(|_| MetadataProvenance::HarnessMetadata);
                                        let created_prov = meta
                                            .created_at
                                            .as_ref()
                                            .map(|_| MetadataProvenance::HarnessMetadata);
                                        let pid = live_pids.get(&sid).copied();
                                        output.examined += 1;
                                        match build_agy_record(
                                            sid,
                                            meta.working_directory,
                                            cwd_prov,
                                            meta.created_at,
                                            created_prov,
                                            updated_at,
                                            updated_prov,
                                            conv_db,
                                            pid,
                                        ) {
                                            Ok(record) => output.sessions.push(record),
                                            Err(reason) => output.warnings.push(driver_warning(
                                                WarningCode::SourceUnreadable,
                                                format!(
                                                    "skipped Agy fallback session with out-of-contract metadata: {reason}"
                                                ),
                                            )),
                                        }
                                        continue;
                                    }
                                    InlineWarnFallback::Unavailable => {
                                        if !targeted
                                            && output.examined >= context.request.max_sessions
                                        {
                                            output.truncated = true;
                                            break;
                                        }
                                        output.examined += 1;
                                        output.warnings.push(warning);
                                        continue;
                                    }
                                    InlineWarnFallback::ExtraWarning(extra) => {
                                        if !targeted
                                            && output.examined >= context.request.max_sessions
                                        {
                                            output.truncated = true;
                                            break;
                                        }
                                        output.examined += 1;
                                        output.warnings.push(warning);
                                        output.warnings.push(extra);
                                        continue;
                                    }
                                }
                            }
                        };

                        // Optional created_at fallback from per-conversation DB when summary blob omitted field 7.
                        let conv_db = conversations_dir.join(format!("{}.db", parsed.session_id));
                        let conv_db_usable = conversations_safe
                            && conv_db.exists()
                            && ensure_regular_nofollow(&conv_db).is_ok();
                        if parsed.created_at.is_none() && conv_db_usable {
                            if let Ok(Some(meta)) =
                                read_conversation_db_metadata(&conv_db, &canonical_agy_root)
                            {
                                if meta.is_subagent {
                                    continue;
                                }
                                if parsed.working_directory.is_none() {
                                    parsed.working_directory = meta.working_directory;
                                }
                                parsed.created_at = meta.created_at;
                            }
                        }

                        if let Some(req_cwd) = expected_cwd {
                            let matches_cwd = parsed
                                .working_directory
                                .as_deref()
                                .is_some_and(|actual| cwd_contains(req_cwd, actual));
                            if !matches_cwd {
                                continue;
                            }
                        }
                        if let Some(cutoff) = modified_since {
                            if parsed.updated_dt < cutoff {
                                continue;
                            }
                        }
                        if !targeted
                            && (output.sessions.len() >= context.request.max_sessions
                                || output.examined >= context.request.max_sessions)
                        {
                            output.truncated = true;
                            break;
                        }
                        let locator = if conv_db_usable {
                            conv_db
                        } else {
                            summaries_db.clone()
                        };
                        let pid = live_pids.get(&parsed.session_id).copied();
                        let cwd_prov = parsed
                            .working_directory
                            .as_ref()
                            .map(|_| MetadataProvenance::HarnessMetadata);
                        let created_prov = parsed
                            .created_at
                            .as_ref()
                            .map(|_| MetadataProvenance::HarnessMetadata);
                        output.examined += 1;
                        match build_agy_record(
                            parsed.session_id,
                            parsed.working_directory,
                            cwd_prov,
                            parsed.created_at,
                            created_prov,
                            Some(parsed.updated_at),
                            Some(MetadataProvenance::HarnessMetadata),
                            locator,
                            pid,
                        ) {
                            Ok(record) => output.sessions.push(record),
                            Err(reason) => output.warnings.push(driver_warning(
                                WarningCode::SourceUnreadable,
                                format!(
                                    "skipped Agy session with out-of-contract metadata: {reason}"
                                ),
                            )),
                        }
                    }
                    Ok(())
                })();
                let _ = conn.execute_batch("COMMIT;");
                if let Err(error) = query_result {
                    output.warnings.push(driver_warning(
                        WarningCode::SourceUnreadable,
                        format!("Agy conversation_summaries query failed: {error}"),
                    ));
                }
            }
        }

        // Per-conversation store fallback for any `conversations/<id>.db` not present in
        // `conversation_summaries.db` (or when `conversation_summaries.db` is absent).
        if conversations_safe && (!targeted || output.sessions.is_empty()) {
            self.discover_fallback_conversation_dbs(
                context,
                &conversations_dir,
                &canonical_agy_root,
                &seen_ids,
                &live_pids,
                expected_cwd,
                modified_since,
                &mut output,
            );
        }

        if unmatched_agy_missing_cmdline
            && output
                .sessions
                .iter()
                .any(|record| !record.observed_live && context.request.matches(record))
        {
            output.warnings.push(driver_warning(
                WarningCode::SourcePartiallyEnumerated,
                "Agy process command line omitted; argv liveness fallback was not evaluated"
                    .to_owned(),
            ));
        }

        Ok(output)
    }

    fn search_exact(
        &self,
        context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError> {
        let (agy_root, canonical_agy_root) = match validate_agy_home_root(&context.request.home) {
            Ok(roots) => roots,
            Err(DriverError::SourceMissing { .. }) if sessions.is_empty() => {
                return Ok(SearchDriverOutput::default());
            }
            Err(error) => return Err(error),
        };
        let conversations_dir = agy_root.join("conversations");
        let mut output = SearchDriverOutput::default();
        if !conversations_dir.exists() && fs::symlink_metadata(&conversations_dir).is_err() {
            return Ok(output);
        }
        let dir_meta =
            fs::symlink_metadata(&conversations_dir).map_err(|source| DriverError::Io {
                path: conversations_dir.clone(),
                source,
            })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            output.warnings.push(driver_warning(
                WarningCode::SourceRefusedUnsafe,
                "refusing symlinked or non-directory Agy conversations directory".to_owned(),
            ));
            return Ok(output);
        }

        for session in sessions {
            if !is_safe_session_segment(&session.session_id) {
                output.warnings.push(driver_warning(
                    WarningCode::SourceRefusedUnsafe,
                    "refusing unsafe Agy session identifier during search".to_owned(),
                ));
                continue;
            }
            let conv_db = conversations_dir.join(format!("{}.db", session.session_id));
            if !conv_db.exists() && fs::symlink_metadata(&conv_db).is_err() {
                continue;
            }
            match scan_agy_conversation_db(
                &conv_db,
                &canonical_agy_root,
                markers,
                limits.max_source_bytes,
            ) {
                Ok((matched, scan_truncated)) => {
                    if !matched.is_empty() {
                        output.matches.push(IdentityMatch {
                            session: session.clone(),
                            marker_labels: matched,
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

    fn recovery_scan(
        &self,
        context: &RecoveryDriverContext<'_>,
        sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        recovery_agy(context, sink)
    }
}

impl AgyDriver {
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::unused_self
    )]
    fn discover_fallback_conversation_dbs(
        &self,
        context: &DriverContext<'_>,
        conversations_dir: &Path,
        canonical_agy_root: &Path,
        seen_ids: &BTreeSet<String>,
        live_pids: &BTreeMap<String, u32>,
        expected_cwd: Option<&Path>,
        modified_since: Option<OffsetDateTime>,
        output: &mut DriverOutput,
    ) {
        let targeted = context.request.session_id.is_some();
        let mut candidate_ids = Vec::new();
        if let Some(target_id) = &context.request.session_id {
            if !is_safe_session_segment(target_id) || seen_ids.contains(target_id) {
                return;
            }
            let conv_db = conversations_dir.join(format!("{target_id}.db"));
            if conv_db.exists() {
                candidate_ids.push((target_id.clone(), conv_db));
            }
        } else {
            let Ok(entries) = fs::read_dir(conversations_dir) else {
                output.warnings.push(driver_warning(
                    WarningCode::SourcePartiallyEnumerated,
                    "unable to enumerate Agy conversations directory".to_owned(),
                ));
                return;
            };
            let mut enumerated = Vec::new();
            for (idx, entry) in entries.enumerate() {
                if idx >= MAX_SQLITE_FILTER_SCAN_ROWS {
                    output.truncated = true;
                    break;
                }
                let Ok(entry) = entry else {
                    output.warnings.push(driver_warning(
                        WarningCode::SourcePartiallyEnumerated,
                        "incomplete read of Agy conversations directory".to_owned(),
                    ));
                    continue;
                };
                let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some(sid) = file_name.strip_suffix(".db") else {
                    continue;
                };
                if !is_safe_session_segment(sid) || seen_ids.contains(sid) {
                    continue;
                }
                let conv_db = conversations_dir.join(&file_name);
                let mtime = max_sqlite_mtime(&conv_db);
                if let Some(cutoff) = modified_since {
                    if mtime.is_some_and(|dt| dt < cutoff) {
                        continue;
                    }
                }
                enumerated.push((mtime, sid.to_owned(), conv_db));
            }
            enumerated.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for (_, sid, conv_db) in enumerated {
                candidate_ids.push((sid, conv_db));
            }
        }

        for (sid, conv_db) in candidate_ids {
            let meta = match read_conversation_db_metadata(&conv_db, canonical_agy_root) {
                Ok(Some(meta)) => meta,
                Ok(None) => TrajectoryMetadataSummary::default(),
                Err(error) => {
                    if !targeted
                        && (output.sessions.len() >= context.request.max_sessions
                            || output.examined >= context.request.max_sessions)
                    {
                        output.truncated = true;
                        break;
                    }
                    output.examined += 1;
                    output
                        .warnings
                        .push(driver_warning(error.warning_code(), error.to_string()));
                    continue;
                }
            };
            if meta.is_subagent {
                continue;
            }
            if let Some(req_cwd) = expected_cwd {
                let matches_cwd = meta
                    .working_directory
                    .as_deref()
                    .is_some_and(|actual| cwd_contains(req_cwd, actual));
                if !matches_cwd {
                    continue;
                }
            }
            let mtime_dt = max_sqlite_mtime(&conv_db);
            if let Some(cutoff) = modified_since {
                if mtime_dt.is_none_or(|dt| dt < cutoff) {
                    continue;
                }
            }
            if !targeted
                && (output.sessions.len() >= context.request.max_sessions
                    || output.examined >= context.request.max_sessions)
            {
                output.truncated = true;
                break;
            }
            let updated_at = mtime_dt.and_then(|dt| dt.format(&Rfc3339).ok());
            let updated_prov = updated_at
                .as_ref()
                .map(|_| MetadataProvenance::FilesystemMetadata);
            let cwd_prov = meta
                .working_directory
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let created_prov = meta
                .created_at
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let pid = live_pids.get(&sid).copied();
            output.examined += 1;
            match build_agy_record(
                sid,
                meta.working_directory,
                cwd_prov,
                meta.created_at,
                created_prov,
                updated_at,
                updated_prov,
                conv_db,
                pid,
            ) {
                Ok(record) => output.sessions.push(record),
                Err(reason) => output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Agy fallback session with out-of-contract metadata: {reason}"),
                )),
            }
        }
    }
}

fn scan_agy_conversation_db(
    database: &Path,
    canonical_boundary: &Path,
    markers: &[IdentityMarker],
    max_source_bytes: usize,
) -> Result<(Vec<String>, bool), DriverError> {
    let conn = open_agy_sqlite(database, canonical_boundary)?;
    let mut matched = vec![false; markers.len()];
    let mut remaining = max_source_bytes;
    let mut rows_seen = 0_usize;
    let mut scan_truncated = false;

    for (table, column) in [
        ("trajectory_metadata_blob", "data"),
        ("steps", "step_payload"),
        ("trajectory_steps", "data"),
    ] {
        if scan_truncated || matched.iter().all(|v| *v) {
            break;
        }
        if !table_exists(&conn, table, database)? {
            continue;
        }
        let sql = format!(
            "SELECT substr(CAST({column} AS BLOB), 1, ?1), length(CAST({column} AS BLOB)) \
             FROM {table} LIMIT ?2"
        );
        let row_limit =
            i64::try_from(MAX_SQLITE_ROWS_PER_SESSION.saturating_sub(rows_seen) + 1).unwrap_or(1);
        let mut stmt = conn.prepare(&sql).map_err(|source| DriverError::Sqlite {
            path: database.to_path_buf(),
            source,
        })?;
        let chunk_cap = i64::try_from(remaining.saturating_add(1)).unwrap_or(i64::MAX);
        let mut rows = stmt
            .query(params![chunk_cap, row_limit])
            .map_err(|source| DriverError::Sqlite {
                path: database.to_path_buf(),
                source,
            })?;
        while let Some(row) = rows.next().map_err(|source| DriverError::Sqlite {
            path: database.to_path_buf(),
            source,
        })? {
            if rows_seen >= MAX_SQLITE_ROWS_PER_SESSION || remaining == 0 {
                scan_truncated = true;
                break;
            }
            rows_seen += 1;
            let chunk: Option<Vec<u8>> = row.get(0).map_err(|source| DriverError::Sqlite {
                path: database.to_path_buf(),
                source,
            })?;
            let total_len: Option<i64> = row.get(1).map_err(|source| DriverError::Sqlite {
                path: database.to_path_buf(),
                source,
            })?;
            let (Some(mut chunk), Some(total_len)) = (chunk, total_len) else {
                continue;
            };
            let total = usize::try_from(total_len).unwrap_or(usize::MAX);
            if total > remaining {
                chunk.truncate(remaining);
                mark_matches(&chunk, markers, &mut matched);
                scan_truncated = true;
                break;
            }
            remaining -= chunk.len();
            mark_matches(&chunk, markers, &mut matched);
            if matched.iter().all(|v| *v) {
                break;
            }
        }
    }

    let _ = conn.execute_batch("COMMIT;");
    let labels = markers
        .iter()
        .zip(matched)
        .filter(|(_, found)| *found)
        .map(|(m, _)| m.label.clone())
        .collect();
    Ok((labels, scan_truncated))
}

fn resolve_summary_locator(
    sum_db: &Path,
    conversations_dir: Option<&Path>,
    conversations_safe: bool,
    session_id: &str,
    output: &mut RecoveryDriverOutput,
) -> PathBuf {
    let Some(conv_db) = conversations_dir
        .filter(|_| conversations_safe)
        .map(|dir| dir.join(format!("{session_id}.db")))
    else {
        return sum_db.to_path_buf();
    };
    match fs::symlink_metadata(&conv_db) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => conv_db,
        Ok(_) => {
            recovery_source_failure(
                output,
                Harness::Agy,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::ReadMetadata,
                "Agy conversation database leaf is not a regular file",
            );
            sum_db.to_path_buf()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => sum_db.to_path_buf(),
        Err(_) => {
            recovery_source_failure(
                output,
                Harness::Agy,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "unable to stat Agy conversation database leaf",
            );
            sum_db.to_path_buf()
        }
    }
}

#[allow(clippy::too_many_lines)]
fn recovery_agy(
    context: &RecoveryDriverContext<'_>,
    sink: &mut dyn FnMut(SessionRecord),
) -> RecoveryDriverOutput {
    let harness = Harness::Agy;
    let mut output = RecoveryDriverOutput::default();
    let root = context.root;
    if recovery_path_has_symlink(root) {
        recovery_source_failure(
            &mut output,
            harness,
            "source_refused",
            FailureCode::SourceRefused,
            FailureOperation::Enumerate,
            "Agy source path contains a link",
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
                "Agy source unavailable",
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
                "Agy source root is a link",
            );
            return output;
        }
        Ok(m) => m,
    };

    let boundary_base = if meta.is_file() {
        let Some(parent) = root.parent() else {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "Agy source file has no parent directory",
            );
            return output;
        };
        parent
    } else if meta.is_dir() {
        root
    } else {
        recovery_source_failure(
            &mut output,
            harness,
            "source_refused",
            FailureCode::SourceRefused,
            FailureOperation::Enumerate,
            "Agy source root is neither directory nor SQLite file",
        );
        return output;
    };
    let Ok(canonical_boundary) = fs::canonicalize(boundary_base) else {
        recovery_source_failure(
            &mut output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::Enumerate,
            "Agy source boundary could not be canonicalized",
        );
        return output;
    };

    let (summaries_db, conversations_dir) = if meta.is_file() {
        // File-shaped `source_roots[Agy]` strictly bounds examination to the named SQLite file
        // and its `-wal`/`-shm` sidecars; do not traverse sibling `conversations/` directories.
        (Some(root.to_path_buf()), None)
    } else {
        let sum = root.join("conversation_summaries.db");
        let conv = root.join("conversations");
        let sum_present = sum.exists() || fs::symlink_metadata(&sum).is_ok();
        let conv_present = conv.exists() || fs::symlink_metadata(&conv).is_ok();
        if sum_present || conv_present {
            (sum_present.then_some(sum), conv_present.then_some(conv))
        } else {
            // Caller passed a `conversations/` directory directly or an unpopulated root.
            (None, Some(root.to_path_buf()))
        }
    };

    let conversations_safe = if let Some(ref conv_dir) = conversations_dir {
        if recovery_path_has_symlink(conv_dir) {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "Agy conversations directory is a link",
            );
            false
        } else {
            match fs::symlink_metadata(conv_dir) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => true,
                Ok(_) => {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_refused",
                        FailureCode::SourceRefused,
                        FailureOperation::Enumerate,
                        "Agy conversations path is not a directory",
                    );
                    false
                }
                Err(_) => {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::Enumerate,
                        "Agy conversations directory unavailable",
                    );
                    false
                }
            }
        }
    } else {
        false
    };

    let mut seen_ids = BTreeSet::new();
    if let Some(ref sum_db) = summaries_db {
        if !recovery_agy_summaries(
            context,
            sum_db,
            &canonical_boundary,
            conversations_dir.as_deref(),
            conversations_safe,
            &mut seen_ids,
            &mut output,
            sink,
        ) {
            return output;
        }
    }

    if conversations_safe {
        if let Some(ref conv_dir) = conversations_dir {
            if !recovery_agy_fallback_dir(
                context,
                conv_dir,
                &canonical_boundary,
                &seen_ids,
                &mut output,
                sink,
            ) {
                return output;
            }
        }
    }

    output.complete = output.reasons.is_empty();
    output
}

/// Recover a warned `conversation_summaries` row inline from its per-conversation
/// `conversations/<sid>.db` when that database carries verified trajectory metadata.
///
/// Reuses the candidate's single `(candidates_examined, metadata_reads)` slot while
/// charging all `trajectory_metadata_blob` bytes read against `metadata_bytes`.
/// Returns `false` only when an examination byte/record budget stops the census.
#[allow(clippy::too_many_lines)]
fn recovery_agy_inline_warn_fallback(
    context: &RecoveryDriverContext<'_>,
    sid: String,
    conv_dir: &Path,
    canonical_boundary: &Path,
    output: &mut RecoveryDriverOutput,
    sink: &mut dyn FnMut(SessionRecord),
) -> bool {
    let harness = Harness::Agy;
    let conv_db = conv_dir.join(format!("{sid}.db"));
    match fs::symlink_metadata(&conv_db) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "unable to stat Agy conversation database leaf",
            );
            return true;
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            recovery_source_failure(
                output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::ReadMetadata,
                "Agy conversation database leaf is not a regular file",
            );
            return true;
        }
        Ok(_) => {}
    }

    let remaining_bytes = context
        .budget
        .metadata_bytes
        .saturating_sub(output.metadata_bytes_read);
    if remaining_bytes == 0 {
        recovery_reason(output, "metadata_bytes_limit");
        return false;
    }
    let meta = match read_conversation_db_metadata_bounded(
        &conv_db,
        canonical_boundary,
        remaining_bytes,
        &mut output.metadata_bytes_read,
    ) {
        Ok(Some(m)) => m,
        Ok(None) => {
            // Unverified conversation DB lacks trajectory_metadata_blob: refuse resurrection.
            return true;
        }
        Err(FallbackMetadataError::BudgetExhausted) => {
            recovery_reason(output, "metadata_bytes_limit");
            return false;
        }
        Err(FallbackMetadataError::CapExceeded) => {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Agy conversation trajectory metadata exceeds byte cap",
            );
            return true;
        }
        Err(FallbackMetadataError::Driver(DriverError::UnsafeSource { .. })) => {
            recovery_source_failure(
                output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::ReadMetadata,
                "Agy conversation database is unsafe",
            );
            return true;
        }
        Err(FallbackMetadataError::Driver(DriverError::SourceChangedDuringRead { .. })) => {
            recovery_source_failure(
                output,
                harness,
                "source_changed",
                FailureCode::SourceChanged,
                FailureOperation::ReadMetadata,
                "Agy conversation database changed during open",
            );
            return true;
        }
        Err(FallbackMetadataError::Driver(_)) => {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Agy conversation database is unreadable",
            );
            return true;
        }
    };
    if meta.is_subagent || (meta.working_directory.is_none() && meta.created_at.is_none()) {
        return true;
    }
    let extracted_scalar_bytes = sid
        .len()
        .saturating_add(
            meta.working_directory
                .as_ref()
                .map_or(0, |p| p.as_os_str().len()),
        )
        .saturating_add(meta.created_at.as_ref().map_or(0, String::len));
    if extracted_scalar_bytes > context.budget.record_bytes {
        recovery_reason(output, "record_bytes_limit");
        return false;
    }
    let updated_at = max_sqlite_mtime(&conv_db).and_then(|dt| dt.format(&Rfc3339).ok());
    let updated_prov = updated_at
        .as_ref()
        .map(|_| MetadataProvenance::FilesystemMetadata);
    let cwd_prov = meta
        .working_directory
        .as_ref()
        .map(|_| MetadataProvenance::HarnessMetadata);
    let created_prov = meta
        .created_at
        .as_ref()
        .map(|_| MetadataProvenance::HarnessMetadata);
    let Ok(record) = build_agy_record(
        sid,
        meta.working_directory,
        cwd_prov,
        meta.created_at,
        created_prov,
        updated_at,
        updated_prov,
        conv_db,
        None,
    ) else {
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "Agy fallback session metadata is out of contract",
        );
        return true;
    };
    recovery_record(output, context, record, sink)
}

/// Scan `conversation_summaries.db` rows under `DDR-0002` budgets.
///
/// Returns `false` only when an examination budget or cancellation/deadline
/// stops the entire census; returns `true` on clean completion or source-level
/// summary failures so `conversations/<id>.db` fallback still runs when safe.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn recovery_agy_summaries(
    context: &RecoveryDriverContext<'_>,
    sum_db: &Path,
    canonical_boundary: &Path,
    conversations_dir: Option<&Path>,
    conversations_safe: bool,
    seen_ids: &mut BTreeSet<String>,
    output: &mut RecoveryDriverOutput,
    sink: &mut dyn FnMut(SessionRecord),
) -> bool {
    let harness = Harness::Agy;
    let conn = match open_agy_sqlite(sum_db, canonical_boundary) {
        Ok(c) => c,
        Err(DriverError::UnsafeSource { .. }) => {
            recovery_source_failure(
                output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "Agy conversation_summaries.db or WAL sidecar is unsafe",
            );
            return true;
        }
        Err(DriverError::SourceChangedDuringRead { .. }) => {
            recovery_source_failure(
                output,
                harness,
                "source_changed",
                FailureCode::SourceChanged,
                FailureOperation::Enumerate,
                "Agy conversation_summaries.db changed during open",
            );
            return true;
        }
        Err(_) => {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::Enumerate,
                "Agy conversation_summaries.db could not be opened read-only",
            );
            return true;
        }
    };

    if !matches!(
        table_exists(&conn, "conversation_summaries", sum_db),
        Ok(true)
    ) {
        let _ = conn.execute_batch("COMMIT;");
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::Enumerate,
            "Agy conversation_summaries table is unavailable",
        );
        return true;
    }

    let id_cap = i64::try_from(MAX_SESSION_ID_CHARS * 4 + 1).unwrap_or(1025);
    let ws_cap = i64::try_from(MAX_WORKSPACE_JSON_BYTES + 1).unwrap_or(65_537);
    let dt_cap = i64::try_from(MAX_DATETIME_BYTES + 1).unwrap_or(129);
    let max_blob_window = context
        .budget
        .metadata_bytes
        .min(MAX_SUMMARY_BLOB_BYTES)
        .saturating_add(1);
    let blob_cap = i64::try_from(max_blob_window).unwrap_or(262_145);
    let sql = "SELECT substr(CAST(conversation_id AS BLOB), 1, ?1), length(CAST(conversation_id AS BLOB)), \
                      substr(CAST(workspace_uris AS BLOB), 1, ?2), length(CAST(workspace_uris AS BLOB)), \
                      substr(CAST(last_modified_time AS BLOB), 1, ?3), length(CAST(last_modified_time AS BLOB)), \
                      typeof(nesting_depth), \
                      CASE WHEN typeof(nesting_depth) = 'integer' THEN nesting_depth ELSE 0 END, \
                      CASE WHEN typeof(nesting_depth) IN ('text', 'blob') THEN substr(CAST(nesting_depth AS BLOB), 1, ?2) ELSE NULL END, \
                      substr(CAST(COALESCE(parent_conversation_id, '') AS BLOB), 1, ?1), \
                      length(CAST(COALESCE(parent_conversation_id, '') AS BLOB)), \
                      substr(CAST(raw_summary AS BLOB), 1, ?4), length(CAST(raw_summary AS BLOB)) \
               FROM conversation_summaries ORDER BY last_modified_time DESC, conversation_id ASC";

    let Ok(mut stmt) = conn.prepare(sql) else {
        let _ = conn.execute_batch("COMMIT;");
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::Enumerate,
            "Agy conversation_summaries query failed",
        );
        return true;
    };
    let Ok(mut rows) = stmt.query(params![id_cap, ws_cap, dt_cap, blob_cap]) else {
        let _ = conn.execute_batch("COMMIT;");
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::Enumerate,
            "Agy conversation_summaries cursor unavailable",
        );
        return true;
    };

    loop {
        if let Some(reason) = context.stop_reason() {
            let _ = conn.execute_batch("COMMIT;");
            recovery_reason(output, reason);
            return false;
        }
        let next_row = match rows.next() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => {
                let _ = conn.execute_batch("COMMIT;");
                recovery_source_failure(
                    output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "Agy conversation_summaries row unreadable",
                );
                return true;
            }
        };
        if output.entries_visited >= context.budget.entries {
            let _ = conn.execute_batch("COMMIT;");
            recovery_reason(output, "entries_limit");
            return false;
        }
        output.entries_visited += 1;
        if output.candidates_examined >= context.budget.candidates {
            let _ = conn.execute_batch("COMMIT;");
            recovery_reason(output, "candidates_limit");
            return false;
        }
        if output.metadata_reads >= context.budget.metadata_reads {
            let _ = conn.execute_batch("COMMIT;");
            recovery_reason(output, "metadata_reads_limit");
            return false;
        }
        output.candidates_examined += 1;
        output.metadata_reads += 1;

        let cols = read_raw_summary_columns(next_row);
        let scalar_bytes = cols.scalar_bytes();
        if scalar_bytes > context.budget.record_bytes {
            let _ = conn.execute_batch("COMMIT;");
            recovery_reason(output, "record_bytes_limit");
            return false;
        }
        let loaded_bytes = cols.loaded_bytes();
        let remaining_bytes = context
            .budget
            .metadata_bytes
            .saturating_sub(output.metadata_bytes_read);
        if loaded_bytes > remaining_bytes {
            output.metadata_bytes_read = context.budget.metadata_bytes;
            let _ = conn.execute_batch("COMMIT;");
            recovery_reason(output, "metadata_bytes_limit");
            return false;
        }
        output.metadata_bytes_read += loaded_bytes;

        let disposition = parse_summary_row(cols);
        if let Some(known) = disposition.known_id() {
            seen_ids.insert(known.to_owned());
        }
        match disposition {
            RowDisposition::Subagent(_) => {}
            RowDisposition::Warn { known_id, .. } => {
                recovery_source_failure(
                    output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "Agy conversation metadata is invalid",
                );
                if let (true, Some(conv_dir), Some(sid)) =
                    (conversations_safe, conversations_dir, known_id)
                {
                    if !recovery_agy_inline_warn_fallback(
                        context,
                        sid,
                        conv_dir,
                        canonical_boundary,
                        output,
                        sink,
                    ) {
                        let _ = conn.execute_batch("COMMIT;");
                        return false;
                    }
                }
            }
            RowDisposition::InvalidTimestamp {
                session_id,
                working_directory,
                created_at,
                updated_at,
                ..
            } => {
                let locator = resolve_summary_locator(
                    sum_db,
                    conversations_dir,
                    conversations_safe,
                    &session_id,
                    output,
                );
                let cwd_prov = working_directory
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let created_prov = created_at
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let updated_prov = updated_at
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let Ok(record) = build_agy_record(
                    session_id,
                    working_directory,
                    cwd_prov,
                    created_at,
                    created_prov,
                    updated_at,
                    updated_prov,
                    locator,
                    None,
                ) else {
                    recovery_source_failure(
                        output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "Agy session metadata is out of contract",
                    );
                    continue;
                };
                if !recovery_record(output, context, record, sink) {
                    let _ = conn.execute_batch("COMMIT;");
                    return false;
                }
            }
            RowDisposition::Keep(parsed) => {
                let locator = resolve_summary_locator(
                    sum_db,
                    conversations_dir,
                    conversations_safe,
                    &parsed.session_id,
                    output,
                );
                let cwd_prov = parsed
                    .working_directory
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let created_prov = parsed
                    .created_at
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let Ok(record) = build_agy_record(
                    parsed.session_id,
                    parsed.working_directory,
                    cwd_prov,
                    parsed.created_at,
                    created_prov,
                    Some(parsed.updated_at),
                    Some(MetadataProvenance::HarnessMetadata),
                    locator,
                    None,
                ) else {
                    recovery_source_failure(
                        output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "Agy session metadata is out of contract",
                    );
                    continue;
                };
                if !recovery_record(output, context, record, sink) {
                    let _ = conn.execute_batch("COMMIT;");
                    return false;
                }
            }
        }
    }
    drop(rows);
    drop(stmt);
    if conn.execute_batch("COMMIT;").is_err() {
        recovery_source_failure(
            output,
            harness,
            "source_changed",
            FailureCode::SourceChanged,
            FailureOperation::ReadMetadata,
            "Agy conversation_summaries snapshot did not complete",
        );
    }
    true
}

#[allow(clippy::too_many_lines)]
fn recovery_agy_fallback_dir(
    context: &RecoveryDriverContext<'_>,
    conv_dir: &Path,
    canonical_boundary: &Path,
    seen_ids: &BTreeSet<String>,
    output: &mut RecoveryDriverOutput,
    sink: &mut dyn FnMut(SessionRecord),
) -> bool {
    let harness = Harness::Agy;
    let Ok(entries) = fs::read_dir(conv_dir) else {
        recovery_source_failure(
            output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::Enumerate,
            "unable to enumerate Agy conversations directory",
        );
        return true;
    };
    let mut files = Vec::new();
    for entry in entries {
        if let Some(reason) = context.stop_reason() {
            recovery_reason(output, reason);
            return false;
        }
        if output.entries_visited >= context.budget.entries {
            recovery_reason(output, "entries_limit");
            return false;
        }
        output.entries_visited += 1;
        let Ok(entry) = entry else {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::Enumerate,
                "incomplete read of Agy conversations directory",
            );
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(sid) = name.strip_suffix(".db") else {
            continue;
        };
        if !is_safe_session_segment(sid) || seen_ids.contains(sid) {
            continue;
        }
        files.push((sid.to_owned(), conv_dir.join(name)));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (sid, conv_db) in files {
        if let Some(reason) = context.stop_reason() {
            recovery_reason(output, reason);
            return false;
        }
        if output.candidates_examined >= context.budget.candidates {
            recovery_reason(output, "candidates_limit");
            return false;
        }
        if output.metadata_reads >= context.budget.metadata_reads {
            recovery_reason(output, "metadata_reads_limit");
            return false;
        }
        let remaining_bytes = context
            .budget
            .metadata_bytes
            .saturating_sub(output.metadata_bytes_read);
        if remaining_bytes == 0 {
            recovery_reason(output, "metadata_bytes_limit");
            return false;
        }
        output.candidates_examined += 1;
        output.metadata_reads += 1;
        let meta = match read_conversation_db_metadata_bounded(
            &conv_db,
            canonical_boundary,
            remaining_bytes,
            &mut output.metadata_bytes_read,
        ) {
            Ok(Some(m)) => m,
            Ok(None) => TrajectoryMetadataSummary::default(),
            Err(FallbackMetadataError::BudgetExhausted) => {
                recovery_reason(output, "metadata_bytes_limit");
                return false;
            }
            Err(FallbackMetadataError::CapExceeded) => {
                recovery_source_failure(
                    output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "Agy conversation trajectory metadata exceeds byte cap",
                );
                continue;
            }
            Err(FallbackMetadataError::Driver(DriverError::UnsafeSource { .. })) => {
                recovery_source_failure(
                    output,
                    harness,
                    "source_refused",
                    FailureCode::SourceRefused,
                    FailureOperation::ReadMetadata,
                    "Agy conversation database is unsafe",
                );
                continue;
            }
            Err(FallbackMetadataError::Driver(DriverError::SourceChangedDuringRead { .. })) => {
                recovery_source_failure(
                    output,
                    harness,
                    "source_changed",
                    FailureCode::SourceChanged,
                    FailureOperation::ReadMetadata,
                    "Agy conversation database changed during open",
                );
                continue;
            }
            Err(FallbackMetadataError::Driver(_)) => {
                recovery_source_failure(
                    output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "Agy conversation database is unreadable",
                );
                continue;
            }
        };
        if meta.is_subagent {
            continue;
        }
        let extracted_scalar_bytes = sid
            .len()
            .saturating_add(
                meta.working_directory
                    .as_ref()
                    .map_or(0, |p| p.as_os_str().len()),
            )
            .saturating_add(meta.created_at.as_ref().map_or(0, String::len));
        if extracted_scalar_bytes > context.budget.record_bytes {
            recovery_reason(output, "record_bytes_limit");
            return false;
        }
        let updated_at = max_sqlite_mtime(&conv_db).and_then(|dt| dt.format(&Rfc3339).ok());
        let updated_prov = updated_at
            .as_ref()
            .map(|_| MetadataProvenance::FilesystemMetadata);
        let cwd_prov = meta
            .working_directory
            .as_ref()
            .map(|_| MetadataProvenance::HarnessMetadata);
        let created_prov = meta
            .created_at
            .as_ref()
            .map(|_| MetadataProvenance::HarnessMetadata);
        let Ok(record) = build_agy_record(
            sid,
            meta.working_directory,
            cwd_prov,
            meta.created_at,
            created_prov,
            updated_at,
            updated_prov,
            conv_db,
            None,
        ) else {
            recovery_source_failure(
                output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "Agy fallback session metadata is out of contract",
            );
            continue;
        };
        if !recovery_record(output, context, record, sink) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DiscoveryRequest, ProcessEvidence};
    use crowprims_testkit::FixtureHome;
    use rusqlite::Connection;

    fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = u8::try_from(val & 0x7f).unwrap();
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn encode_timestamp_msg(seconds: i64, nanos: u32) -> Vec<u8> {
        let mut msg = Vec::new();
        encode_varint(1 << 3, &mut msg);
        encode_varint(u64::from_ne_bytes(seconds.to_ne_bytes()), &mut msg);
        if nanos != 0 {
            encode_varint(2 << 3, &mut msg);
            encode_varint(u64::from(nanos), &mut msg);
        }
        msg
    }

    fn encode_raw_summary_proto(secret_summary: &[u8], seconds: i64, nanos: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        // Field 1 (wire 2): summary string (even invalid UTF-8 must be wire-skipped!)
        encode_varint((1 << 3) | 2, &mut buf);
        encode_varint(u64::try_from(secret_summary.len()).unwrap(), &mut buf);
        buf.extend_from_slice(secret_summary);
        // Field 7 (wire 2): created_time Timestamp
        let ts = encode_timestamp_msg(seconds, nanos);
        encode_varint((7 << 3) | 2, &mut buf);
        encode_varint(u64::try_from(ts.len()).unwrap(), &mut buf);
        buf.extend_from_slice(&ts);
        buf
    }

    #[test]
    fn raw_summary_proto_skips_non_utf8_text_fields_and_decodes_created_time() {
        // Put invalid UTF-8 bytes inside field 1 to prove field 1 is never UTF-8 decoded.
        let blob = encode_raw_summary_proto(b"\xff\xfeSENSITIVE_SUMMARY_TEXT", 1_788_084_000, 0);
        let created = extract_raw_summary_created_at(&blob).unwrap();
        assert_eq!(created.as_deref(), Some("2026-08-30T10:00:00Z"));
    }

    #[test]
    fn file_uri_parser_decodes_percent_sequences_and_rejects_remote_or_nul() {
        let path = parse_file_uri_to_path("file:///work/caf%C3%A9%20space").unwrap();
        assert_eq!(path, PathBuf::from("/work/café space"));
        let local = parse_file_uri_to_path("file://localhost/work/repo").unwrap();
        assert_eq!(local, PathBuf::from("/work/repo"));
        assert!(parse_file_uri_to_path("file://evil.example/work/repo").is_err());
        assert!(parse_file_uri_to_path("file:///work/bad%00nul").is_err());
        assert!(parse_file_uri_to_path("https://example.com/work").is_err());
    }

    #[test]
    fn agy_live_pid_binds_open_presence_lock_fd_and_ignores_stale_lock_or_non_agy_pid() {
        let home = FixtureHome::new().unwrap();
        let agy_root = home.path().join(".gemini/antigravity-cli");
        let presence = agy_root.join("presence");
        fs::create_dir_all(&presence).unwrap();
        let live_lock = presence.join("conv-live.lock");
        let stale_lock = presence.join("conv-stale.lock");
        let held_fd = fs::File::create(&live_lock).unwrap();
        fs::write(&stale_lock, b"").unwrap();

        let self_pid = std::process::id();
        let non_agy = vec![ProcessEvidence {
            pid: self_pid,
            name: "postgres".to_owned(),
            command_line: vec!["postgres".to_owned()],
        }];
        assert!(resolve_agy_live_pids(&agy_root, &non_agy).is_empty());

        let live_agy = vec![ProcessEvidence {
            pid: self_pid,
            name: "agy".to_owned(),
            command_line: vec!["/opt/bin/agy".to_owned()],
        }];
        let resolved = resolve_agy_live_pids(&agy_root, &live_agy);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert_eq!(resolved.get("conv-live").copied(), Some(self_pid));
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        assert!(resolved.is_empty());
        assert!(!resolved.contains_key("conv-stale"));

        let live_views = [ProcessView {
            pid: self_pid,
            name: "agy",
            executable_path: None,
            command_line: Some(&live_agy[0].command_line),
        }];
        let (simulated, unmatched) = resolve_agy_live_pids_with(&agy_root, &live_views, |_pid| {
            vec![live_lock.to_string_lossy().into_owned()]
        });
        assert!(!unmatched);
        assert_eq!(simulated.get("conv-live").copied(), Some(self_pid));
        assert!(!simulated.contains_key("conv-stale"));
        drop(held_fd);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agy_driver_enforces_strict_boundary_excludes_subagents_and_never_leaks_secrets() {
        let home = FixtureHome::new().unwrap();
        let agy_root = home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(agy_root.join("conversations")).unwrap();
        fs::create_dir_all(agy_root.join("daemon")).unwrap();
        fs::create_dir_all(agy_root.join("presence")).unwrap();

        // Plant sensitive sibling files inside ~/.gemini/ and ~/.gemini/antigravity-cli/
        // (including symlinks to unreadable targets for forbidden files to prove AgyDriver
        // never opens or stats them!).
        home.write(
            ".gemini/OAUTH_OUTSIDE_BOUNDARY",
            b"OUTSIDE_GEMINI_SECRET_NEVER_TOUCH",
        )
        .unwrap();
        fs::write(
            agy_root.join("antigravity-oauth-token-unified"),
            b"OAUTH_TOKEN_SENTINEL_NEVER_READ",
        )
        .unwrap();
        fs::write(
            agy_root.join("history.jsonl"),
            b"{\"prompt\":\"PROMPT_HISTORY_SENTINEL_NEVER_READ\"}\n",
        )
        .unwrap();
        fs::write(
            agy_root.join("daemon/cli_9999.json"),
            b"{\"csrf\":\"DAEMON_CSRF_SENTINEL_NEVER_READ\"}",
        )
        .unwrap();

        let sum_db = agy_root.join("conversation_summaries.db");
        let conn = Connection::open(&sum_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE conversation_summaries (
                 conversation_id TEXT PRIMARY KEY,
                 title TEXT,
                 preview TEXT,
                 workspace_uris TEXT NOT NULL,
                 last_modified_time DATETIME NOT NULL,
                 nesting_depth INTEGER NOT NULL DEFAULT 0,
                 parent_conversation_id TEXT NOT NULL DEFAULT '',
                 raw_summary BLOB
             );",
        )
        .unwrap();
        let raw_top = encode_raw_summary_proto(b"SECRET_RAW_SUMMARY_TEXT", 1_788_084_000, 0);
        let raw_sub = encode_raw_summary_proto(b"SUBAGENT_SUMMARY", 1_788_084_100, 0);
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, ?5, 0, '', ?6)",
            params![
                "conv-top-1",
                "SECRET_TITLE_NEVER_SELECT",
                "SECRET_PREVIEW_NEVER_SELECT",
                "[\"file:///work/project%20alpha\"]",
                "2026-08-30 11:00:00.500000+00:00",
                raw_top,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, ?5, 1, 'conv-top-1', ?6)",
            params![
                "conv-subagent-1",
                "SUBAGENT_TITLE",
                "SUBAGENT_PREVIEW",
                "[\"file:///work/project%20alpha\"]",
                "2026-08-30 11:05:00+00:00",
                raw_sub,
            ],
        )
        .unwrap();
        drop(conn);
        // Confirm cleanly closed WAL database has no -wal/-shm before read-only discovery.
        assert!(!agy_root.join("conversation_summaries.db-wal").exists());

        let request = DiscoveryRequest::new(home.path().to_path_buf());
        let ctx = DriverContext::new(&request, &[]);
        let out = AgyDriver.discover(&ctx).unwrap();
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.sessions.len(), 1);
        // Confirm zero -wal/-shm sidecar litter after read-only discovery.
        assert!(!agy_root.join("conversation_summaries.db-wal").exists());
        assert!(!agy_root.join("conversation_summaries.db-shm").exists());

        let rec = &out.sessions[0];
        assert_eq!(rec.driver, "agy-sqlite-v1");
        assert_eq!(rec.harness, Harness::Agy);
        assert_eq!(rec.session_id, "conv-top-1");
        assert_eq!(
            rec.working_directory.as_deref(),
            Some(Path::new("/work/project alpha"))
        );
        assert_eq!(rec.created_at.as_deref(), Some("2026-08-30T10:00:00Z"));
        assert_eq!(rec.updated_at.as_deref(), Some("2026-08-30T11:00:00.5Z"));
        assert_eq!(rec.compatibility, Compatibility::UnknownVersion);
        let serialized = serde_json::to_string(rec).unwrap();
        for forbidden in [
            "OUTSIDE_GEMINI_SECRET_NEVER_TOUCH",
            "OAUTH_TOKEN_SENTINEL_NEVER_READ",
            "PROMPT_HISTORY_SENTINEL_NEVER_READ",
            "DAEMON_CSRF_SENTINEL_NEVER_READ",
            "SECRET_TITLE_NEVER_SELECT",
            "SECRET_PREVIEW_NEVER_SELECT",
            "SECRET_RAW_SUMMARY_TEXT",
        ] {
            assert!(!serialized.contains(forbidden), "leaked {forbidden}");
        }
    }

    #[test]
    fn malformed_short_and_multibyte_agy_timestamps_return_errors_without_panicking() {
        for bad in [
            "",
            "   ",
            "bad",
            "2026",
            "2026-08-30",
            "2026-08-30 ",
            "2026-08-30 1",
            "2026-08-30 10:00:00 ",
            "🔥",
            "🔥🎉✨💡🚀🌟",
            "2026-08-30🔥10:00:00Z",
            "2026-08-30 10:00:00 🔥",
        ] {
            assert!(
                parse_agy_datetime(bad).is_err(),
                "expected timestamp error for {bad:?}"
            );
        }
        let (formatted, _) = parse_agy_datetime("2026-08-30 11:00:00 +00:00").unwrap();
        assert_eq!(formatted, "2026-08-30T11:00:00Z");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_gemini_and_home_ancestors_are_refused_in_discover_and_search() {
        use std::os::unix::fs::symlink;

        let base = FixtureHome::new().unwrap();
        let outside = base.path().join("outside-agy");
        fs::create_dir_all(outside.join("conversations")).unwrap();

        // Case 1: symlinked `.gemini` directory inside `home`.
        let home_with_linked_gemini = base.path().join("home-linked-gemini");
        fs::create_dir_all(&home_with_linked_gemini).unwrap();
        let outside_gemini = base.path().join("outside-gemini");
        fs::create_dir_all(outside_gemini.join("antigravity-cli")).unwrap();
        symlink(&outside_gemini, home_with_linked_gemini.join(".gemini")).unwrap();

        let req1 = DiscoveryRequest::new(home_with_linked_gemini);
        let ctx1 = DriverContext::new(&req1, &[]);
        assert!(matches!(
            AgyDriver.discover(&ctx1),
            Err(DriverError::UnsafeSource { .. })
        ));
        assert!(matches!(
            AgyDriver.search_exact(&ctx1, &[], &[], SearchLimits::default()),
            Err(DriverError::UnsafeSource { .. })
        ));

        // Case 2: symlinked `home` ancestor pointing to a real directory tree.
        let real_home = base.path().join("real-home");
        fs::create_dir_all(real_home.join(".gemini/antigravity-cli/conversations")).unwrap();
        let linked_home = base.path().join("alias-home");
        symlink(&real_home, &linked_home).unwrap();

        let req2 = DiscoveryRequest::new(linked_home);
        let ctx2 = DriverContext::new(&req2, &[]);
        assert!(matches!(
            AgyDriver.discover(&ctx2),
            Err(DriverError::UnsafeSource { .. })
        ));
        assert!(matches!(
            AgyDriver.search_exact(&ctx2, &[], &[], SearchLimits::default()),
            Err(DriverError::UnsafeSource { .. })
        ));
    }
}
