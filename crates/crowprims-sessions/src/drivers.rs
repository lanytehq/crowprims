mod agy;
mod grok_sqlite;

pub use agy::AgyDriver;
use grok_sqlite::is_direct_grok_sqlite_dir;
pub use grok_sqlite::GrokSqliteDriver;

use crate::observation::{
    ObservationFailureCode, ObservationLimits, ObservationOperation, ObservationWork,
    RecoveryObservationFailure,
};
use crate::recovery::{FailureCode, FailureOperation};
use crate::{
    cwd_contains, driver_warning, normalize_lexical, observed_pid_in_context, parse_timestamp,
    path_string, Cancellation, Compatibility, DriverContext, DriverDescriptor, DriverError,
    DriverOutput, DriverWarning, Harness, IdentityMarker, IdentityMatch, MetadataProvenance,
    SearchDriverOutput, SearchLimits, SessionDriver, SessionProvenance, SessionRecord,
    SessionSource, SourceKind, WarningCode, MAX_PATH_CHARS, MAX_SESSION_ID_CHARS,
    MAX_VERSION_CHARS, SESSION_RECORD_CONTRACT,
};
use crate::{RecoveryDriverContext, RecoveryDriverOutput, RecoveryFailure};
use percent_encoding::percent_decode_str;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration as StdDuration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub(super) const DRIVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_CODEX_METADATA_BYTES: usize = 65_536;
const MAX_CLAUDE_METADATA_BYTES: usize = 65_536;
const MAX_CLAUDE_HEADER_LINES: usize = 16;
const MAX_FILTERED_STAT_ENTRIES: usize = 65_536;
const MAX_FILTERED_HEADER_PROBES: usize = 10_000;
pub(super) const MAX_SQLITE_FILTER_SCAN_ROWS: usize = 50_000;
pub(super) const MAX_SQLITE_ROWS_PER_SESSION: usize = 4096;

pub(super) fn recovery_reason(output: &mut RecoveryDriverOutput, reason: &'static str) {
    if !output.reasons.contains(&reason) {
        output.reasons.push(reason);
    }
}

pub(super) fn recovery_source_failure(
    output: &mut RecoveryDriverOutput,
    harness: Harness,
    reason: &'static str,
    code: FailureCode,
    operation: FailureOperation,
    detail: &'static str,
) {
    recovery_reason(output, reason);
    if output.failures.len() < 16 {
        output.failures.push(RecoveryFailure::driver(
            code, operation, harness, None, detail,
        ));
    } else {
        output.failures_truncated = true;
    }
}

pub(super) fn recovery_record(
    output: &mut RecoveryDriverOutput,
    context: &RecoveryDriverContext<'_>,
    record: SessionRecord,
    sink: &mut dyn FnMut(SessionRecord),
) -> bool {
    if serde_json::to_vec(&record)
        .expect("record serializes")
        .len()
        > context.budget.record_bytes
    {
        recovery_reason(output, "record_bytes_limit");
        return false;
    }
    sink(record);
    true
}

#[allow(clippy::too_many_lines)] // The bounded walk keeps every debit and stop check in one place.
fn recovery_files(
    context: &RecoveryDriverContext<'_>,
    harness: Harness,
    sink: &mut dyn FnMut(SessionRecord),
) -> RecoveryDriverOutput {
    let mut output = RecoveryDriverOutput::default();
    let root = context.root;
    if recovery_path_has_symlink(root) {
        recovery_source_failure(
            &mut output,
            harness,
            "source_refused",
            FailureCode::SourceRefused,
            FailureOperation::Enumerate,
            "recovery source path contains a link",
        );
        return output;
    }
    match fs::symlink_metadata(root) {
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
                "recovery source root unavailable",
            );
            return output;
        }
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "recovery source root is not a plain directory",
            );
            return output;
        }
        Ok(_) => {}
    }
    let walker = walkdir::WalkDir::new(root).follow_links(false).into_iter();
    for item in walker {
        if let Some(reason) = context.stop_reason() {
            recovery_reason(&mut output, reason);
            return output;
        }
        let Ok(entry) = item else {
            recovery_source_failure(
                &mut output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::Enumerate,
                "recovery source entry unreadable",
            );
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        if output.entries_visited == context.budget.entries {
            recovery_reason(&mut output, "entries_limit");
            return output;
        }
        output.entries_visited += 1;
        if entry.file_type().is_symlink() {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "recovery source contains a link",
            );
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Ok(relative) = path.strip_prefix(root) else {
            continue;
        };
        let matches = match harness {
            Harness::ClaudeCode => {
                path.extension().is_some_and(|ext| ext == "jsonl")
                    && !relative
                        .components()
                        .any(|part| part.as_os_str() == "subagents")
            }
            Harness::Codex => path.extension().is_some_and(|ext| ext == "jsonl"),
            Harness::Grok => path.file_name().is_some_and(|name| name == "summary.json"),
            Harness::Agy | Harness::OpenCode => false,
        };
        if !matches {
            continue;
        }
        if output.candidates_examined == context.budget.candidates {
            recovery_reason(&mut output, "candidates_limit");
            return output;
        }
        if output.metadata_reads == context.budget.metadata_reads {
            recovery_reason(&mut output, "metadata_reads_limit");
            return output;
        }
        output.candidates_examined += 1;
        output.metadata_reads += 1;
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
            Ok(_) => {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_refused",
                    FailureCode::SourceRefused,
                    FailureOperation::ReadMetadata,
                    "recovery metadata leaf is not a regular file",
                );
                continue;
            }
            Err(_) => {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_changed",
                    FailureCode::SourceChanged,
                    FailureOperation::ReadMetadata,
                    "recovery metadata leaf changed",
                );
                continue;
            }
        };
        let modified = metadata.modified().ok().and_then(system_time_to_rfc3339);
        let record = match harness {
            Harness::ClaudeCode => {
                let Some(session_id) = path.file_stem().and_then(|value| value.to_str()) else {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "recovery session identifier is not UTF-8",
                    );
                    continue;
                };
                let remaining = context
                    .budget
                    .metadata_bytes
                    .saturating_sub(output.metadata_bytes_read);
                let header_cap = remaining
                    .min(context.budget.record_bytes)
                    .min(MAX_CLAUDE_METADATA_BYTES);
                let claude_meta = if metadata.len() == 0 || header_cap == 0 {
                    ClaudeMetadata::default()
                } else if let Ok(parsed) = recovery_claude_header(
                    path,
                    metadata.len(),
                    header_cap,
                    &mut output.metadata_bytes_read,
                ) {
                    parsed
                } else {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_changed",
                        FailureCode::SourceChanged,
                        FailureOperation::ReadMetadata,
                        "recovery metadata leaf could not be read stably",
                    );
                    continue;
                };
                if invalid_record_metadata(
                    session_id,
                    claude_meta.version.as_deref(),
                    claude_meta.cwd.as_deref(),
                    path,
                )
                .is_some()
                {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "recovery session metadata is out of contract",
                    );
                    continue;
                }
                let compatibility = claude_compatibility(claude_meta.version.as_deref());
                let cwd_prov = claude_meta
                    .cwd
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let created_prov = claude_meta
                    .timestamp
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                SessionRecord {
                    contract: SESSION_RECORD_CONTRACT,
                    driver: "claude-code-jsonl-v1",
                    harness,
                    session_id: session_id.to_owned(),
                    harness_version: claude_meta.version,
                    working_directory: claude_meta.cwd.map(PathBuf::from),
                    created_at: claude_meta.timestamp,
                    updated_at: modified.clone(),
                    provenance: SessionProvenance {
                        working_directory: cwd_prov,
                        created_at: created_prov,
                        updated_at: modified
                            .as_ref()
                            .map(|_| MetadataProvenance::FilesystemMetadata),
                    },
                    source: SessionSource {
                        kind: SourceKind::Jsonl,
                        locator: path.to_path_buf(),
                    },
                    compatibility,
                    observed_live: false,
                    pid: None,
                }
            }
            Harness::Grok => {
                let session_id = path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|value| value.to_str());
                let Some(session_id) = session_id else {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "recovery session identifier is not UTF-8",
                    );
                    continue;
                };
                let cwd = path
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::file_name)
                    .and_then(|value| value.to_str())
                    .and_then(|encoded| percent_decode_str(encoded).decode_utf8().ok())
                    .map(|value| PathBuf::from(value.as_ref()));
                if invalid_record_metadata(
                    session_id,
                    None,
                    cwd.as_deref().and_then(Path::to_str),
                    path,
                )
                .is_some()
                {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "recovery session metadata is out of contract",
                    );
                    continue;
                }
                SessionRecord {
                    contract: SESSION_RECORD_CONTRACT,
                    driver: "grok-session-directory-v1",
                    harness,
                    session_id: session_id.to_owned(),
                    harness_version: None,
                    working_directory: cwd.clone(),
                    created_at: None,
                    updated_at: modified.clone(),
                    provenance: SessionProvenance {
                        working_directory: cwd.map(|_| MetadataProvenance::SourcePath),
                        created_at: None,
                        updated_at: modified
                            .as_ref()
                            .map(|_| MetadataProvenance::FilesystemMetadata),
                    },
                    source: SessionSource {
                        kind: SourceKind::Json,
                        locator: path.to_path_buf(),
                    },
                    compatibility: Compatibility::UnknownVersion,
                    observed_live: false,
                    pid: None,
                }
            }
            Harness::Codex => {
                let remaining = context
                    .budget
                    .metadata_bytes
                    .saturating_sub(output.metadata_bytes_read);
                if remaining == 0 {
                    recovery_reason(&mut output, "metadata_bytes_limit");
                    return output;
                }
                let limit = remaining
                    .min(context.budget.record_bytes)
                    .min(MAX_CODEX_METADATA_BYTES);
                let Ok(bytes) = recovery_codex_line(
                    path,
                    metadata.len(),
                    limit,
                    &mut output.metadata_bytes_read,
                    None,
                ) else {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_changed",
                        FailureCode::SourceChanged,
                        FailureOperation::ReadMetadata,
                        "recovery metadata leaf could not be read stably",
                    );
                    continue;
                };
                let end = bytes
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map(|pos| pos + 1);
                if end.is_none() && metadata.len() > bytes.len() as u64 {
                    recovery_reason(
                        &mut output,
                        if remaining <= context.budget.record_bytes {
                            "metadata_bytes_limit"
                        } else {
                            "record_bytes_limit"
                        },
                    );
                    return output;
                }
                let line = &bytes[..end.unwrap_or(bytes.len())];
                let envelope: CodexEnvelope = if let Ok(value) = serde_json::from_slice(line) {
                    value
                } else {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "recovery session metadata is malformed",
                    );
                    continue;
                };
                if envelope.kind != "session_meta" {
                    continue;
                }
                let value = envelope.payload;
                if invalid_record_metadata(
                    &value.id,
                    value.cli_version.as_deref(),
                    value.cwd.as_deref(),
                    path,
                )
                .is_some()
                {
                    recovery_source_failure(
                        &mut output,
                        harness,
                        "source_unreadable",
                        FailureCode::SourceUnreadable,
                        FailureOperation::ReadMetadata,
                        "recovery session metadata is out of contract",
                    );
                    continue;
                }
                let compatibility = match value.cli_version.as_deref() {
                    Some(v) if v.starts_with("0.151.") => Compatibility::Compatible,
                    Some(_) => Compatibility::UntestedVersion,
                    None => Compatibility::UnknownVersion,
                };
                let cwd_provenance = value
                    .cwd
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                let created_provenance = value
                    .timestamp
                    .as_ref()
                    .map(|_| MetadataProvenance::HarnessMetadata);
                SessionRecord {
                    contract: SESSION_RECORD_CONTRACT,
                    driver: "codex-session-meta-v1",
                    harness,
                    session_id: value.id,
                    harness_version: value.cli_version,
                    working_directory: value.cwd.map(PathBuf::from),
                    created_at: value.timestamp,
                    updated_at: modified.clone(),
                    provenance: SessionProvenance {
                        working_directory: cwd_provenance,
                        created_at: created_provenance,
                        updated_at: modified
                            .as_ref()
                            .map(|_| MetadataProvenance::FilesystemMetadata),
                    },
                    source: SessionSource {
                        kind: SourceKind::Jsonl,
                        locator: path.to_path_buf(),
                    },
                    compatibility,
                    observed_live: false,
                    pid: None,
                }
            }
            Harness::Agy | Harness::OpenCode => unreachable!(),
        };
        if !recovery_record(&mut output, context, record, sink) {
            return output;
        }
    }
    output.complete = output.reasons.is_empty();
    output
}

#[allow(clippy::too_many_lines)] // One snapshot owns the row cursor and all bounded debits.
fn recovery_opencode(
    context: &RecoveryDriverContext<'_>,
    sink: &mut dyn FnMut(SessionRecord),
) -> RecoveryDriverOutput {
    let harness = Harness::OpenCode;
    let mut output = RecoveryDriverOutput::default();
    let path = context.root;
    if recovery_path_has_symlink(path) {
        recovery_source_failure(
            &mut output,
            harness,
            "source_refused",
            FailureCode::SourceRefused,
            FailureOperation::Enumerate,
            "OpenCode source path contains a link",
        );
        return output;
    }
    match fs::symlink_metadata(path) {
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
                "OpenCode database unavailable",
            );
            return output;
        }
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::Enumerate,
                "OpenCode source is not a plain SQLite file",
            );
            return output;
        }
        Ok(_) => {}
    }
    let connection = match open_readonly_wal_sqlite(path) {
        Ok(conn) => conn,
        Err(DriverError::UnsafeSource { .. }) => {
            recovery_source_failure(
                &mut output,
                harness,
                "source_refused",
                FailureCode::SourceRefused,
                FailureOperation::ReadMetadata,
                "OpenCode database or WAL sidecar is unsafe",
            );
            return output;
        }
        Err(DriverError::SourceChangedDuringRead { .. }) => {
            recovery_source_failure(
                &mut output,
                harness,
                "source_changed",
                FailureCode::SourceChanged,
                FailureOperation::ReadMetadata,
                "OpenCode source changed during open",
            );
            return output;
        }
        Err(_) => {
            recovery_source_failure(
                &mut output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "OpenCode database could not be opened read-only",
            );
            return output;
        }
    };
    let Ok(Some(table)) = opencode_session_table(&connection, path) else {
        recovery_source_failure(
            &mut output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "OpenCode session table is unavailable",
        );
        return output;
    };
    let sql = format!("SELECT substr(id, 1, 257), substr(directory, 1, 4097), substr(version, 1, 129), time_created, time_updated FROM {table}");
    let Ok(mut statement) = connection.prepare(&sql) else {
        recovery_source_failure(
            &mut output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "OpenCode session query failed",
        );
        return output;
    };
    let Ok(mut rows) = statement.query([]) else {
        recovery_source_failure(
            &mut output,
            harness,
            "source_unreadable",
            FailureCode::SourceUnreadable,
            FailureOperation::ReadMetadata,
            "OpenCode session rows unavailable",
        );
        return output;
    };
    loop {
        if let Some(reason) = context.stop_reason() {
            recovery_reason(&mut output, reason);
            return output;
        }
        let row = match rows.next() {
            Ok(Some(value)) => value,
            Ok(None) => break,
            Err(_) => {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "OpenCode session row unreadable",
                );
                return output;
            }
        };
        if output.entries_visited == context.budget.entries {
            recovery_reason(&mut output, "entries_limit");
            return output;
        }
        output.entries_visited += 1;
        if output.candidates_examined == context.budget.candidates {
            recovery_reason(&mut output, "candidates_limit");
            return output;
        }
        if output.metadata_reads == context.budget.metadata_reads {
            recovery_reason(&mut output, "metadata_reads_limit");
            return output;
        }
        output.candidates_examined += 1;
        output.metadata_reads += 1;
        let metadata = OpenCodeMetadata {
            id: if let Ok(value) = row.get(0) {
                value
            } else {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "OpenCode id unreadable",
                );
                continue;
            },
            directory: if let Ok(value) = row.get(1) {
                value
            } else {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "OpenCode directory unreadable",
                );
                continue;
            },
            version: if let Ok(value) = row.get(2) {
                value
            } else {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "OpenCode version unreadable",
                );
                continue;
            },
            created_ms: if let Ok(value) = row.get(3) {
                value
            } else {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "OpenCode created time unreadable",
                );
                continue;
            },
            updated_ms: if let Ok(value) = row.get(4) {
                value
            } else {
                recovery_source_failure(
                    &mut output,
                    harness,
                    "source_unreadable",
                    FailureCode::SourceUnreadable,
                    FailureOperation::ReadMetadata,
                    "OpenCode updated time unreadable",
                );
                continue;
            },
        };
        let bytes = serde_json::to_vec(&metadata)
            .expect("typed SQLite metadata serializes")
            .len();
        if bytes > context.budget.record_bytes {
            recovery_reason(&mut output, "record_bytes_limit");
            return output;
        }
        if bytes
            > context
                .budget
                .metadata_bytes
                .saturating_sub(output.metadata_bytes_read)
        {
            recovery_reason(&mut output, "metadata_bytes_limit");
            return output;
        }
        output.metadata_bytes_read += bytes;
        if invalid_record_metadata(
            &metadata.id,
            Some(&metadata.version),
            Some(&metadata.directory),
            path,
        )
        .is_some()
        {
            recovery_source_failure(
                &mut output,
                harness,
                "source_unreadable",
                FailureCode::SourceUnreadable,
                FailureOperation::ReadMetadata,
                "OpenCode session metadata is out of contract",
            );
            continue;
        }
        let created_at =
            Some(epoch_millis(metadata.created_ms).unwrap_or_else(|_| "invalid".to_owned()));
        let updated_at =
            Some(epoch_millis(metadata.updated_ms).unwrap_or_else(|_| "invalid".to_owned()));
        let compatibility = if metadata.version.starts_with("1.18.") {
            Compatibility::Compatible
        } else {
            Compatibility::UntestedVersion
        };
        let record = SessionRecord {
            contract: SESSION_RECORD_CONTRACT,
            driver: "opencode-sqlite-v2",
            harness,
            session_id: metadata.id,
            harness_version: Some(metadata.version),
            working_directory: Some(PathBuf::from(metadata.directory)),
            created_at: created_at.clone(),
            updated_at: updated_at.clone(),
            provenance: SessionProvenance {
                working_directory: Some(MetadataProvenance::HarnessMetadata),
                created_at: created_at.map(|_| MetadataProvenance::HarnessMetadata),
                updated_at: updated_at.map(|_| MetadataProvenance::HarnessMetadata),
            },
            source: SessionSource {
                kind: SourceKind::Sqlite,
                locator: path.to_path_buf(),
            },
            compatibility,
            observed_live: false,
            pid: None,
        };
        if !recovery_record(&mut output, context, record, sink) {
            return output;
        }
    }
    drop(rows);
    drop(statement);
    if connection.execute_batch("COMMIT;").is_err() {
        recovery_source_failure(
            &mut output,
            harness,
            "source_changed",
            FailureCode::SourceChanged,
            FailureOperation::ReadMetadata,
            "OpenCode snapshot did not complete",
        );
    }
    output.complete = output.reasons.is_empty();
    output
}

pub(super) fn recovery_path_has_symlink(path: &Path) -> bool {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        if fs::symlink_metadata(&prefix).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

fn recovery_codex_line(
    path: &Path,
    expected_size: u64,
    limit: usize,
    charged_bytes: &mut usize,
    mut charged_reads: Option<&mut usize>,
) -> Result<Vec<u8>, DriverError> {
    let file = open_leaf(path)?;
    if let Some(reads) = charged_reads.as_deref_mut() {
        *reads += 1;
    }
    let before = file.metadata().map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !before.is_file() || before.len() != expected_size {
        return Err(DriverError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }
    let before_modified = before.modified().ok();
    let mut reader = &file;
    let mut line = Vec::new();
    for _ in 0..limit {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                line.push(byte[0]);
                *charged_bytes += 1;
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(source) => {
                return Err(DriverError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        }
    }
    if let Some(reads) = charged_reads {
        *reads += 1;
    }
    let after = file.metadata().map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if after.len() != before.len() || after.modified().ok() != before_modified {
        return Err(DriverError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }
    Ok(line)
}

#[allow(clippy::too_many_lines)] // One selected native metadata leaf is normalized without a walk.
pub(crate) fn recovery_observe_record(
    harness: Harness,
    path: &Path,
    metadata: &fs::Metadata,
    limits: ObservationLimits,
    work: &mut ObservationWork,
    cancellation: &Cancellation,
    started: Instant,
) -> Result<SessionRecord, RecoveryObservationFailure> {
    let fail = |code, charged: &ObservationWork| {
        RecoveryObservationFailure::new(code, ObservationOperation::ReadMetadata, charged)
    };
    let guard = |charged: &ObservationWork| {
        if cancellation.is_cancelled() {
            return Err(fail(ObservationFailureCode::Cancelled, charged));
        }
        if started.elapsed() >= StdDuration::from_millis(limits.max_elapsed_ms) {
            return Err(fail(ObservationFailureCode::BudgetExhausted, charged));
        }
        Ok(())
    };
    let charge_read = |charged: &mut ObservationWork| {
        if charged.metadata_reads >= limits.max_metadata_reads {
            return Err(fail(ObservationFailureCode::BudgetExhausted, charged));
        }
        charged.metadata_reads += 1;
        Ok(())
    };
    let map_open = |error: DriverError, charged: &ObservationWork| {
        let code = match error {
            DriverError::UnsafeSource { .. } => ObservationFailureCode::SourceRefused,
            DriverError::SourceChangedDuringRead { .. } | DriverError::SourceMissing { .. } => {
                ObservationFailureCode::SourceChanged
            }
            DriverError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                ObservationFailureCode::SourceChanged
            }
            _ => ObservationFailureCode::SourceUnreadable,
        };
        fail(code, charged)
    };

    guard(work)?;
    let file = open_leaf(path).map_err(|error| map_open(error, work))?;
    charge_read(work)?;
    let identity = same_file::Handle::from_file(file)
        .map_err(|_| fail(ObservationFailureCode::SourceUnreadable, work))?;
    charge_read(work)?;
    let before = identity
        .as_file()
        .metadata()
        .map_err(|_| fail(ObservationFailureCode::SourceUnreadable, work))?;
    if !before.is_file()
        || crate::observation::reparse_point(&before)
        || !crate::observation::same_file_state(metadata, &before)
    {
        return Err(fail(ObservationFailureCode::SourceChanged, work));
    }
    let modified = before.modified().ok().and_then(system_time_to_rfc3339);
    if harness == Harness::Grok {
        let session_id = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .ok_or_else(|| fail(ObservationFailureCode::SourceUnreadable, work))?;
        let cwd = path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .and_then(|encoded| percent_decode_str(encoded).decode_utf8().ok())
            .map(|value| PathBuf::from(value.as_ref()));
        if invalid_record_metadata(
            session_id,
            None,
            cwd.as_deref().and_then(Path::to_str),
            path,
        )
        .is_some()
        {
            return Err(fail(ObservationFailureCode::SourceUnreadable, work));
        }
        guard(work)?;
        charge_read(work)?;
        let after = identity
            .as_file()
            .metadata()
            .map_err(|_| fail(ObservationFailureCode::SourceChanged, work))?;
        if !crate::observation::same_file_state(&before, &after) {
            return Err(fail(ObservationFailureCode::SourceChanged, work));
        }
        guard(work)?;
        let reopened = open_leaf(path).map_err(|error| map_open(error, work))?;
        charge_read(work)?;
        let current_identity = same_file::Handle::from_file(reopened)
            .map_err(|_| fail(ObservationFailureCode::SourceChanged, work))?;
        if identity != current_identity {
            return Err(fail(ObservationFailureCode::SourceChanged, work));
        }
        return Ok(SessionRecord {
            contract: SESSION_RECORD_CONTRACT,
            driver: "grok-session-directory-v1",
            harness,
            session_id: session_id.to_owned(),
            harness_version: None,
            working_directory: cwd.clone(),
            created_at: None,
            updated_at: modified.clone(),
            provenance: SessionProvenance {
                working_directory: cwd.map(|_| MetadataProvenance::SourcePath),
                created_at: None,
                updated_at: modified
                    .as_ref()
                    .map(|_| MetadataProvenance::FilesystemMetadata),
            },
            source: SessionSource {
                kind: SourceKind::Json,
                locator: path.to_path_buf(),
            },
            compatibility: Compatibility::UnknownVersion,
            observed_live: false,
            pid: None,
        });
    }
    let remaining = limits
        .max_metadata_bytes
        .saturating_sub(work.metadata_bytes_read);
    if remaining == 0 {
        return Err(fail(ObservationFailureCode::BudgetExhausted, work));
    }
    let limit = remaining
        .min(limits.max_record_bytes)
        .min(MAX_CODEX_METADATA_BYTES);
    let mut bytes = Vec::new();
    let mut reader = identity.as_file();
    for _ in 0..limit {
        guard(work)?;
        let mut byte = [0_u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                bytes.push(byte[0]);
                work.metadata_bytes_read += 1;
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(_) => return Err(fail(ObservationFailureCode::SourceUnreadable, work)),
        }
    }
    guard(work)?;
    charge_read(work)?;
    let after = identity
        .as_file()
        .metadata()
        .map_err(|_| fail(ObservationFailureCode::SourceChanged, work))?;
    if !crate::observation::same_file_state(&before, &after) {
        return Err(fail(ObservationFailureCode::SourceChanged, work));
    }
    guard(work)?;
    let reopened = open_leaf(path).map_err(|error| map_open(error, work))?;
    charge_read(work)?;
    let current_identity = same_file::Handle::from_file(reopened)
        .map_err(|_| fail(ObservationFailureCode::SourceChanged, work))?;
    if identity != current_identity {
        return Err(fail(ObservationFailureCode::SourceChanged, work));
    }
    let end = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|pos| pos + 1);
    if end.is_none() && metadata.len() > bytes.len() as u64 {
        return Err(fail(ObservationFailureCode::BudgetExhausted, work));
    }
    let line = &bytes[..end.unwrap_or(bytes.len())];
    let envelope: CodexEnvelope = serde_json::from_slice(line)
        .map_err(|_| fail(ObservationFailureCode::SourceUnreadable, work))?;
    if envelope.kind != "session_meta" {
        return Err(fail(ObservationFailureCode::SourceUnreadable, work));
    }
    let value = envelope.payload;
    if invalid_record_metadata(
        &value.id,
        value.cli_version.as_deref(),
        value.cwd.as_deref(),
        path,
    )
    .is_some()
    {
        return Err(fail(ObservationFailureCode::SourceUnreadable, work));
    }
    let compatibility = match value.cli_version.as_deref() {
        Some(version) if version.starts_with("0.151.") => Compatibility::Compatible,
        Some(_) => Compatibility::UntestedVersion,
        None => Compatibility::UnknownVersion,
    };
    Ok(SessionRecord {
        contract: SESSION_RECORD_CONTRACT,
        driver: "codex-session-meta-v1",
        harness,
        session_id: value.id,
        harness_version: value.cli_version,
        working_directory: value.cwd.clone().map(PathBuf::from),
        created_at: value.timestamp.clone(),
        updated_at: modified.clone(),
        provenance: SessionProvenance {
            working_directory: value.cwd.map(|_| MetadataProvenance::HarnessMetadata),
            created_at: value.timestamp.map(|_| MetadataProvenance::HarnessMetadata),
            updated_at: modified
                .as_ref()
                .map(|_| MetadataProvenance::FilesystemMetadata),
        },
        source: SessionSource {
            kind: SourceKind::Jsonl,
            locator: path.to_path_buf(),
        },
        compatibility,
        observed_live: false,
        pid: None,
    })
}

pub struct ClaudeCodeDriver;
pub struct CodexDriver;
pub struct GrokDriver;
pub struct OpenCodeDriver;

impl SessionDriver for ClaudeCodeDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: "claude-code-jsonl-v1",
            harness: Harness::ClaudeCode,
            driver_version: DRIVER_VERSION,
            source_format: "projects/<encoded-cwd>/<session-id>.jsonl",
            tested_harness_versions: "2.1.241",
            priority: 100,
        }
    }

    fn recovery_scan(
        &self,
        context: &RecoveryDriverContext<'_>,
        sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        recovery_files(context, Harness::ClaudeCode, sink)
    }

    #[allow(clippy::too_many_lines)]
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError> {
        let root = context.request.home.join(".claude/projects");
        let targeted = context.request.session_id.is_some();
        let has_cwd_filter = !targeted && context.request.working_directory.is_some();
        let normalized_cwd = if has_cwd_filter {
            let Some(norm) = context
                .request
                .working_directory
                .as_deref()
                .and_then(normalize_lexical)
            else {
                // Ensure missing/unsafe root errors still fire before short-circuiting.
                let _ = discover_files(
                    &root,
                    "**/*.jsonl",
                    &["**/subagents/**"],
                    1,
                    WalkFilter::default(),
                )?;
                return Ok(DriverOutput::default());
            };
            Some(norm)
        } else {
            None
        };
        let cwd_slug = normalized_cwd
            .as_deref()
            .and_then(Path::to_str)
            .map(claude_project_slug);
        let dir_guard = |dir_name: &str| -> bool {
            let Some(expected_slug) = cwd_slug.as_deref() else {
                return true;
            };
            claude_dir_may_contain_cwd(dir_name, expected_slug)
        };
        let walk_filter = WalkFilter {
            depth1_dir_allow: if cwd_slug.is_some() {
                Some(&dir_guard)
            } else {
                None
            },
            modified_since: if targeted {
                None
            } else {
                context.request.modified_since
            },
        };
        let walk_limit = if has_cwd_filter {
            MAX_FILTERED_HEADER_PROBES
        } else {
            context.request.max_sessions
        };
        let discovered = discover_files(
            &root,
            "**/*.jsonl",
            &["**/subagents/**"],
            walk_limit,
            walk_filter,
        )?;
        let mut files = discovered.files;
        if has_cwd_filter {
            files.sort_by(|left, right| {
                right
                    .metadata
                    .modified
                    .cmp(&left.metadata.modified)
                    .then_with(|| left.source_path.cmp(&right.source_path))
            });
        } else {
            files.sort_by(|left, right| left.source_path.cmp(&right.source_path));
        }
        if let Some(expected) = &context.request.session_id {
            files.retain(|file| {
                file.source_path
                    .file_stem()
                    .and_then(|value| value.to_str())
                    .is_some_and(|value| value == expected)
            });
        }
        let mut output = DriverOutput::default();
        output.warnings.extend(discovered.walk_warnings);
        output.truncated = !discovered.complete;
        let total_files = files.len();
        for (idx, file) in files.into_iter().enumerate() {
            let has_more_files = idx + 1 < total_files || !discovered.complete;
            let Some(session_id) = file
                .source_path
                .file_stem()
                .and_then(|value| value.to_str())
                .map(str::to_owned)
            else {
                if has_cwd_filter && output.examined >= context.request.max_sessions {
                    output.truncated = true;
                    break;
                }
                output.examined += 1;
                output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    "skipped Claude session with a non-UTF-8 identifier".to_owned(),
                ));
                if has_cwd_filter
                    && output.examined >= context.request.max_sessions
                    && has_more_files
                {
                    output.truncated = true;
                    break;
                }
                continue;
            };
            let metadata = match read_claude_metadata(&file.source_path, file.metadata.size) {
                Ok(parsed) => parsed,
                Err(error) => {
                    if has_cwd_filter && output.examined >= context.request.max_sessions {
                        output.truncated = true;
                        break;
                    }
                    output.examined += 1;
                    output
                        .warnings
                        .push(driver_warning(error.warning_code(), error.to_string()));
                    if has_cwd_filter
                        && output.examined >= context.request.max_sessions
                        && has_more_files
                    {
                        output.truncated = true;
                        break;
                    }
                    continue;
                }
            };
            if let Some(reason) = invalid_record_metadata(
                &session_id,
                metadata.version.as_deref(),
                metadata.cwd.as_deref(),
                &file.source_path,
            ) {
                if has_cwd_filter && output.examined >= context.request.max_sessions {
                    output.truncated = true;
                    break;
                }
                output.examined += 1;
                output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Claude session with out-of-contract metadata: {reason}"),
                ));
                if has_cwd_filter
                    && output.examined >= context.request.max_sessions
                    && has_more_files
                {
                    output.truncated = true;
                    break;
                }
                continue;
            }
            let pid = observed_pid_in_context(Harness::ClaudeCode, &session_id, context);
            let compatibility = claude_compatibility(metadata.version.as_deref());
            let working_directory_provenance = metadata
                .cwd
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let created_at_provenance = metadata
                .timestamp
                .as_ref()
                .map(|_| MetadataProvenance::HarnessMetadata);
            let updated_at_provenance = file
                .metadata
                .modified
                .as_ref()
                .map(|_| MetadataProvenance::FilesystemMetadata);
            let record = SessionRecord {
                contract: SESSION_RECORD_CONTRACT,
                driver: "claude-code-jsonl-v1",
                harness: Harness::ClaudeCode,
                session_id,
                harness_version: metadata.version,
                working_directory: metadata.cwd.map(PathBuf::from),
                created_at: metadata.timestamp,
                updated_at: file.metadata.modified,
                provenance: SessionProvenance {
                    working_directory: working_directory_provenance,
                    created_at: created_at_provenance,
                    updated_at: updated_at_provenance,
                },
                source: SessionSource {
                    kind: SourceKind::Jsonl,
                    locator: file.source_path,
                },
                compatibility,
                observed_live: pid.is_some(),
                pid,
            };
            if has_cwd_filter {
                if !context.request.matches(&record) {
                    continue;
                }
                if output.sessions.len() >= context.request.max_sessions
                    || output.examined >= context.request.max_sessions
                {
                    output.truncated = true;
                    break;
                }
            }
            output.examined += 1;
            output.sessions.push(record);
        }
        warn_if_argv_liveness_omitted(Harness::ClaudeCode, context, &mut output);
        Ok(output)
    }

    fn search_exact(
        &self,
        _context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError> {
        Ok(search_file_sessions(sessions, markers, limits))
    }
}

impl SessionDriver for CodexDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: "codex-session-meta-v1",
            harness: Harness::Codex,
            driver_version: DRIVER_VERSION,
            source_format: "sessions/YYYY/MM/DD/rollout-*.jsonl session_meta",
            tested_harness_versions: "0.151.x",
            priority: 100,
        }
    }

    fn recovery_scan(
        &self,
        context: &RecoveryDriverContext<'_>,
        sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        recovery_files(context, Harness::Codex, sink)
    }

    #[allow(clippy::too_many_lines)]
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError> {
        let root = context.request.home.join(".codex/sessions");
        let targeted = context.request.session_id.is_some();
        let has_cwd_filter = !targeted && context.request.working_directory.is_some();
        if has_cwd_filter
            && context
                .request
                .working_directory
                .as_deref()
                .and_then(normalize_lexical)
                .is_none()
        {
            let _ = discover_files(&root, "**/*.jsonl", &[], 1, WalkFilter::default())?;
            return Ok(DriverOutput::default());
        }
        let walk_filter = WalkFilter {
            depth1_dir_allow: None,
            modified_since: if targeted {
                None
            } else {
                context.request.modified_since
            },
        };
        let walk_limit = if has_cwd_filter {
            MAX_FILTERED_HEADER_PROBES
        } else {
            context.request.max_sessions
        };
        let discovered = discover_files(&root, "**/*.jsonl", &[], walk_limit, walk_filter)?;
        let mut files = discovered.files;
        if has_cwd_filter {
            files.sort_by(|left, right| {
                right
                    .metadata
                    .modified
                    .cmp(&left.metadata.modified)
                    .then_with(|| right.source_path.cmp(&left.source_path))
            });
        } else {
            files.sort_by(|left, right| right.source_path.cmp(&left.source_path));
        }
        if let Some(expected) = &context.request.session_id {
            files.retain(|file| {
                file.source_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|value| value.contains(expected))
            });
        }
        let mut output = DriverOutput::default();
        output.warnings.extend(discovered.walk_warnings);
        output.truncated = !discovered.complete;
        let total_files = files.len();
        for (idx, file) in files.into_iter().enumerate() {
            let has_more_files = idx + 1 < total_files || !discovered.complete;
            // One unreadable leaf warns and skips that leaf; siblings stay.
            match read_codex_metadata(&file.source_path, file.metadata.size) {
                Ok(Some(metadata)) => {
                    if context
                        .request
                        .session_id
                        .as_ref()
                        .is_some_and(|expected| expected != &metadata.id)
                    {
                        output.examined += 1;
                        continue;
                    }
                    if let Some(reason) = invalid_record_metadata(
                        &metadata.id,
                        metadata.cli_version.as_deref(),
                        metadata.cwd.as_deref(),
                        &file.source_path,
                    ) {
                        if has_cwd_filter && output.examined >= context.request.max_sessions {
                            output.truncated = true;
                            break;
                        }
                        output.examined += 1;
                        output.warnings.push(driver_warning(
                            WarningCode::SourceUnreadable,
                            format!(
                                "skipped Codex session with out-of-contract metadata: {reason}"
                            ),
                        ));
                        if has_cwd_filter
                            && output.examined >= context.request.max_sessions
                            && has_more_files
                        {
                            output.truncated = true;
                            break;
                        }
                        continue;
                    }
                    let pid = observed_pid_in_context(Harness::Codex, &metadata.id, context);
                    let compatibility = match metadata.cli_version.as_deref() {
                        Some(version) if version.starts_with("0.151.") => Compatibility::Compatible,
                        Some(_) => Compatibility::UntestedVersion,
                        None => Compatibility::UnknownVersion,
                    };
                    let working_directory_provenance = metadata
                        .cwd
                        .as_ref()
                        .map(|_| MetadataProvenance::HarnessMetadata);
                    let created_at_provenance = metadata
                        .timestamp
                        .as_ref()
                        .map(|_| MetadataProvenance::HarnessMetadata);
                    let updated_at_provenance = file
                        .metadata
                        .modified
                        .as_ref()
                        .map(|_| MetadataProvenance::FilesystemMetadata);
                    let record = SessionRecord {
                        contract: SESSION_RECORD_CONTRACT,
                        driver: "codex-session-meta-v1",
                        harness: Harness::Codex,
                        session_id: metadata.id,
                        harness_version: metadata.cli_version,
                        working_directory: metadata.cwd.map(PathBuf::from),
                        created_at: metadata.timestamp,
                        updated_at: file.metadata.modified,
                        provenance: SessionProvenance {
                            working_directory: working_directory_provenance,
                            created_at: created_at_provenance,
                            updated_at: updated_at_provenance,
                        },
                        source: SessionSource {
                            kind: SourceKind::Jsonl,
                            locator: file.source_path,
                        },
                        compatibility,
                        observed_live: pid.is_some(),
                        pid,
                    };
                    if has_cwd_filter {
                        if !context.request.matches(&record) {
                            continue;
                        }
                        if output.sessions.len() >= context.request.max_sessions
                            || output.examined >= context.request.max_sessions
                        {
                            output.truncated = true;
                            break;
                        }
                    }
                    output.examined += 1;
                    output.sessions.push(record);
                }
                Ok(None) => {
                    if has_cwd_filter && output.examined >= context.request.max_sessions {
                        output.truncated = true;
                        break;
                    }
                    output.examined += 1;
                    output.warnings.push(driver_warning(
                        WarningCode::SourceUnreadable,
                        format!(
                            "{} does not start with a recognized session_meta record",
                            path_string(&file.source_path)
                        ),
                    ));
                    if has_cwd_filter
                        && output.examined >= context.request.max_sessions
                        && has_more_files
                    {
                        output.truncated = true;
                        break;
                    }
                }
                Err(error) => {
                    if has_cwd_filter && output.examined >= context.request.max_sessions {
                        output.truncated = true;
                        break;
                    }
                    output.examined += 1;
                    output
                        .warnings
                        .push(driver_warning(error.warning_code(), error.to_string()));
                    if has_cwd_filter
                        && output.examined >= context.request.max_sessions
                        && has_more_files
                    {
                        output.truncated = true;
                        break;
                    }
                }
            }
        }
        warn_if_argv_liveness_omitted(Harness::Codex, context, &mut output);
        Ok(output)
    }

    fn search_exact(
        &self,
        _context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError> {
        Ok(search_file_sessions(sessions, markers, limits))
    }
}

impl SessionDriver for GrokDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: "grok-session-directory-v1",
            harness: Harness::Grok,
            driver_version: DRIVER_VERSION,
            source_format: "sessions/<percent-encoded-cwd>/<session-id>/summary.json",
            tested_harness_versions: "1.0.13",
            priority: 100,
        }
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
            return false;
        }
        if meta.is_dir() {
            if is_direct_grok_sqlite_dir(root) {
                return false;
            }
            if root.join("agent-host").exists()
                || fs::symlink_metadata(root.join("agent-host")).is_ok()
            {
                return root.join("sessions").exists()
                    || fs::symlink_metadata(root.join("sessions")).is_ok();
            }
        }
        true
    }

    fn recovery_scan(
        &self,
        context: &RecoveryDriverContext<'_>,
        sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        let root = context.root;
        if !recovery_path_has_symlink(root) {
            if let Ok(meta) = fs::symlink_metadata(root) {
                if meta.is_file() && !meta.file_type().is_symlink() {
                    // Caller pointed source_roots[Grok] directly at data.sqlite (Grok 2.x).
                    return RecoveryDriverOutput {
                        complete: true,
                        ..RecoveryDriverOutput::default()
                    };
                }
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    // If root is a direct Grok 2.x SQLite directory (agent-host), skip legacy directory scan.
                    if is_direct_grok_sqlite_dir(root) {
                        return RecoveryDriverOutput {
                            complete: true,
                            ..RecoveryDriverOutput::default()
                        };
                    }
                    // If root is ~/.grok, scan ~/.grok/sessions if present.
                    if root.join("agent-host").exists()
                        || fs::symlink_metadata(root.join("agent-host")).is_ok()
                    {
                        let legacy = root.join("sessions");
                        if !legacy.exists() && fs::symlink_metadata(&legacy).is_err() {
                            return RecoveryDriverOutput {
                                complete: true,
                                ..RecoveryDriverOutput::default()
                            };
                        }
                        let nested = RecoveryDriverContext {
                            root: &legacy,
                            budget: context.budget,
                            deadline: context.deadline,
                            cancellation: context.cancellation,
                        };
                        return recovery_files(&nested, Harness::Grok, sink);
                    }
                }
            }
        }
        recovery_files(context, Harness::Grok, sink)
    }

    #[allow(clippy::too_many_lines)]
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError> {
        let root = context.request.home.join(".grok/sessions");
        if !root.exists() && context.request.home.join(".grok/agent-host").exists() {
            return Ok(DriverOutput::default());
        }
        let targeted = context.request.session_id.is_some();
        let expected_cwd = if targeted {
            None
        } else {
            context.request.working_directory.as_deref()
        };
        if let Some(cwd) = expected_cwd {
            if normalize_lexical(cwd).is_none() {
                let _ = discover_files(&root, "**/summary.json", &[], 1, WalkFilter::default())?;
                return Ok(DriverOutput::default());
            }
        }
        let dir_guard = |dir_name: &str| -> bool {
            let Some(expected) = expected_cwd else {
                return true;
            };
            let Ok(decoded) = percent_decode_str(dir_name).decode_utf8() else {
                return false;
            };
            cwd_contains(expected, Path::new(decoded.as_ref()))
        };
        let walk_filter = WalkFilter {
            depth1_dir_allow: if expected_cwd.is_some() {
                Some(&dir_guard)
            } else {
                None
            },
            modified_since: if targeted {
                None
            } else {
                context.request.modified_since
            },
        };
        let discovered = discover_files(
            &root,
            "**/summary.json",
            &[],
            context.request.max_sessions,
            walk_filter,
        )?;
        let mut files = discovered.files;
        files.sort_by(|left, right| left.source_path.cmp(&right.source_path));
        if let Some(expected) = &context.request.session_id {
            files.retain(|file| {
                file.source_path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|value| value.to_str())
                    .is_some_and(|value| value == expected)
            });
        }
        let mut output = DriverOutput::default();
        output.warnings.extend(discovered.walk_warnings);
        // The walk yields at most the caller bound in encountered order
        // (drivers sort the bounded subset for display); an incomplete
        // walk means more candidates exist unexamined.
        output.truncated = !discovered.complete;
        for file in files {
            // Every taken leaf counts as examined work, including skipped
            // and warned leaves. `files` was already truncated to the
            // caller bound, so examination stops there by construction.
            output.examined += 1;
            let Some(session_directory) = file.source_path.parent() else {
                continue;
            };
            let Some(session_id) = session_directory
                .file_name()
                .and_then(|value| value.to_str())
                .map(str::to_owned)
            else {
                output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    "skipped Grok session with a non-UTF-8 identifier".to_owned(),
                ));
                continue;
            };
            let working_directory = session_directory
                .parent()
                .and_then(Path::file_name)
                .and_then(|value| value.to_str())
                .and_then(|encoded| percent_decode_str(encoded).decode_utf8().ok())
                .map(|value| PathBuf::from(value.as_ref()));
            if let Some(reason) = invalid_record_metadata(
                &session_id,
                None,
                working_directory.as_deref().and_then(Path::to_str),
                &file.source_path,
            ) {
                output.warnings.push(driver_warning(
                    WarningCode::SourceUnreadable,
                    format!("skipped Grok session with out-of-contract metadata: {reason}"),
                ));
                continue;
            }
            let pid = observed_pid_in_context(Harness::Grok, &session_id, context);
            let working_directory_provenance = working_directory
                .as_ref()
                .map(|_| MetadataProvenance::SourcePath);
            output.sessions.push(SessionRecord {
                contract: SESSION_RECORD_CONTRACT,
                driver: "grok-session-directory-v1",
                harness: Harness::Grok,
                session_id,
                harness_version: None,
                working_directory,
                created_at: None,
                updated_at: file.metadata.modified,
                provenance: SessionProvenance {
                    working_directory: working_directory_provenance,
                    created_at: None,
                    updated_at: Some(MetadataProvenance::FilesystemMetadata),
                },
                source: SessionSource {
                    kind: SourceKind::Json,
                    locator: file.source_path,
                },
                compatibility: Compatibility::UnknownVersion,
                observed_live: pid.is_some(),
                pid,
            });
        }
        warn_if_argv_liveness_omitted(Harness::Grok, context, &mut output);
        Ok(output)
    }

    fn search_exact(
        &self,
        _context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError> {
        Ok(search_file_sessions(sessions, markers, limits))
    }
}

impl SessionDriver for OpenCodeDriver {
    fn descriptor(&self) -> DriverDescriptor {
        DriverDescriptor {
            id: "opencode-sqlite-v2",
            harness: Harness::OpenCode,
            driver_version: DRIVER_VERSION,
            source_format: "opencode.db session_v2|session",
            tested_harness_versions: "1.18.x",
            priority: 100,
        }
    }

    fn recovery_scan(
        &self,
        context: &RecoveryDriverContext<'_>,
        sink: &mut dyn FnMut(SessionRecord),
    ) -> RecoveryDriverOutput {
        recovery_opencode(context, sink)
    }

    #[allow(clippy::too_many_lines)]
    fn discover(&self, context: &DriverContext<'_>) -> Result<DriverOutput, DriverError> {
        let database = context
            .request
            .home
            .join(".local/share/opencode/opencode.db");
        // A missing database is a missing source, never a clean empty: the
        // registry maps this driver-fatal error to a `source_missing`
        // warning while keeping this driver listed.
        if !database.exists() {
            return Err(DriverError::SourceMissing {
                path: database.clone(),
            });
        }
        let connection = open_readonly_wal_sqlite(&database)?;
        let Some(table) = opencode_session_table(&connection, &database)? else {
            return Ok(DriverOutput {
                warnings: vec![driver_warning(
                    WarningCode::SourceUnreadable,
                    "OpenCode database has no supported session table".to_owned(),
                )],
                ..DriverOutput::default()
            });
        };
        let targeted = context.request.session_id.is_some();
        let has_cwd_filter = !targeted && context.request.working_directory.is_some();
        if has_cwd_filter
            && context
                .request
                .working_directory
                .as_deref()
                .and_then(normalize_lexical)
                .is_none()
        {
            connection
                .execute_batch("COMMIT;")
                .map_err(|source| DriverError::Sqlite {
                    path: database.clone(),
                    source,
                })?;
            return Ok(DriverOutput::default());
        }
        let since_ms = if targeted {
            None
        } else {
            context
                .request
                .modified_since
                .and_then(|dt| i64::try_from(dt.unix_timestamp_nanos() / 1_000_000).ok())
                .filter(|ms| *ms > 0)
        };
        let (predicate, limit_parameter) = match (&context.request.session_id, since_ms) {
            (Some(_), _) => ("WHERE id = ?1", "?2"),
            (None, Some(_)) => ("WHERE time_updated >= ?1", "?2"),
            (None, None) => ("", "?1"),
        };
        let sql = format!(
            "SELECT substr(id, 1, 257), substr(directory, 1, 4097), \
             substr(version, 1, 129), time_created, time_updated \
             FROM {table} {predicate} ORDER BY time_updated DESC, id \
             LIMIT {limit_parameter}"
        );
        let mut statement = connection
            .prepare(&sql)
            .map_err(|source| DriverError::Sqlite {
                path: database.clone(),
                source,
            })?;
        let row_limit = if has_cwd_filter {
            MAX_SQLITE_FILTER_SCAN_ROWS.saturating_add(1)
        } else {
            context.request.max_sessions.saturating_add(1)
        };
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(OpenCodeMetadata {
                id: row.get(0)?,
                directory: row.get(1)?,
                version: row.get(2)?,
                created_ms: row.get(3)?,
                updated_ms: row.get(4)?,
            })
        };
        let rows = if let Some(session_id) = &context.request.session_id {
            statement.query_map(params![session_id, row_limit], map_row)
        } else if let Some(ms) = since_ms {
            statement.query_map(params![ms, row_limit], map_row)
        } else {
            statement.query_map(params![row_limit], map_row)
        }
        .map_err(|source| DriverError::Sqlite {
            path: database.clone(),
            source,
        })?;

        let mut output = DriverOutput::default();
        for (index, row) in rows.enumerate() {
            if has_cwd_filter && index >= MAX_SQLITE_FILTER_SCAN_ROWS {
                output.truncated = true;
                break;
            }
            if !has_cwd_filter && index >= context.request.max_sessions {
                output.truncated = true;
                break;
            }
            match row {
                Ok(metadata) => match opencode_session_record(metadata, &database, context) {
                    Ok(record) => {
                        if has_cwd_filter {
                            if !context.request.matches(&record) {
                                continue;
                            }
                            if output.sessions.len() >= context.request.max_sessions
                                || output.examined >= context.request.max_sessions
                            {
                                output.truncated = true;
                                break;
                            }
                        }
                        output.examined += 1;
                        output.sessions.push(record);
                    }
                    Err(warning) => {
                        if has_cwd_filter && output.examined >= context.request.max_sessions {
                            output.truncated = true;
                            break;
                        }
                        output.examined += 1;
                        output.warnings.push(warning);
                    }
                },
                // Row-decode failures name the position, never row content.
                Err(error) => {
                    if has_cwd_filter && output.examined >= context.request.max_sessions {
                        output.truncated = true;
                        break;
                    }
                    output.examined += 1;
                    output.warnings.push(driver_warning(
                        WarningCode::SourceUnreadable,
                        error.to_string(),
                    ));
                }
            }
        }
        // A failed COMMIT on a read-only snapshot means the snapshot itself
        // is suspect: drop the collected rows and report driver-fatal rather
        // than emitting a partially verified list.
        connection
            .execute_batch("COMMIT;")
            .map_err(|source| DriverError::Sqlite {
                path: database.clone(),
                source,
            })?;
        warn_if_argv_liveness_omitted(Harness::OpenCode, context, &mut output);
        Ok(output)
    }

    fn search_exact(
        &self,
        _context: &DriverContext<'_>,
        sessions: &[SessionRecord],
        markers: &[IdentityMarker],
        limits: SearchLimits,
    ) -> Result<SearchDriverOutput, DriverError> {
        search_opencode_sessions(sessions, markers, limits)
    }
}

fn search_file_sessions(
    sessions: &[SessionRecord],
    markers: &[IdentityMarker],
    limits: SearchLimits,
) -> SearchDriverOutput {
    let mut output = SearchDriverOutput::default();
    for session in sessions {
        let path = match session.source.kind {
            SourceKind::Json | SourceKind::Jsonl => session.source.locator.clone(),
            SourceKind::Sqlite => continue,
        };
        // One unreadable leaf warns and skips that leaf; sibling records
        // stay. A refused or vanished leaf reports its own code.
        let (bytes, observed_size) = match search_leaf_bytes(&path, limits.max_source_bytes) {
            Ok(scanned) => scanned,
            Err(error) => {
                output
                    .warnings
                    .push(driver_warning(error.warning_code(), error.to_string()));
                continue;
            }
        };
        let scan_truncated = observed_size > limits.max_source_bytes as u64;
        // Caller-bound scan limits are already explicit through
        // `scan_truncated` and the `inconclusive` vector; no warning code
        // describes them, so no prose warning duplicates them here.
        let marker_labels = matching_labels(&bytes, markers);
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
    output
}

/// Bounded leaf read for identity search: no-follow validation, then a
/// before/after stability check around the read. There is no walk-time size
/// here (search re-opens discover-time locators), so only the before/after
/// window is checked; the walk-to-read window is covered in discovery.
fn search_leaf_bytes(path: &Path, max_bytes: usize) -> Result<(Vec<u8>, u64), DriverError> {
    ensure_regular_nofollow(path)?;
    stable_read_bytes(path, None, max_bytes as u64)
}

fn search_opencode_sessions(
    sessions: &[SessionRecord],
    markers: &[IdentityMarker],
    limits: SearchLimits,
) -> Result<SearchDriverOutput, DriverError> {
    let mut output = SearchDriverOutput::default();
    let Some(database) = sessions
        .first()
        .map(|session| session.source.locator.clone())
    else {
        return Ok(output);
    };
    let connection = open_readonly_wal_sqlite(&database)?;
    let sources = [
        ("session_message", "data"),
        ("instruction_entry", "value"),
        ("instruction_state", "initial_values"),
        ("instruction_state", "current_values"),
        ("message", "data"),
        ("part", "data"),
    ];

    for session in sessions {
        // One unscannable session warns and skips that session; siblings
        // stay. Caller-bound scan limits stay on `scan_truncated` and the
        // `inconclusive` vector with no duplicating prose warning.
        let (marker_labels, scan_truncated) = match scan_opencode_session(
            &connection,
            &database,
            &sources,
            &session.session_id,
            markers,
            limits.max_source_bytes,
        ) {
            Ok(scanned) => scanned,
            Err(error) => {
                output
                    .warnings
                    .push(driver_warning(error.warning_code(), error.to_string()));
                continue;
            }
        };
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
    connection
        .execute_batch("COMMIT;")
        .map_err(|source| DriverError::Sqlite {
            path: database.clone(),
            source,
        })?;
    Ok(output)
}

fn scan_opencode_session(
    connection: &Connection,
    database: &Path,
    sources: &[(&str, &str)],
    session_id: &str,
    markers: &[IdentityMarker],
    max_source_bytes: usize,
) -> Result<(Vec<String>, bool), DriverError> {
    let mut bytes_read = 0usize;
    let mut rows_read = 0usize;
    let mut matched = vec![false; markers.len()];
    let mut scan_truncated = false;
    'sources: for (source_index, (table, column)) in sources.iter().enumerate() {
        if matched.iter().all(|value| *value) {
            break;
        }
        if !table_exists(connection, table, database)? {
            continue;
        }
        let sql = format!(
            "SELECT rowid, length(CAST({column} AS BLOB)), \
             CAST(substr(CAST({column} AS BLOB), 1, ?3) AS BLOB) \
             FROM {table} WHERE session_id = ?1 AND {column} IS NOT NULL \
             AND rowid > ?2 ORDER BY rowid LIMIT 1"
        );
        let mut statement = connection
            .prepare(&sql)
            .map_err(|source| DriverError::Sqlite {
                path: database.to_path_buf(),
                source,
            })?;
        let mut last_rowid = i64::MIN;
        loop {
            if rows_read == MAX_SQLITE_ROWS_PER_SESSION {
                scan_truncated = sqlite_sources_have_more(
                    connection,
                    sources,
                    source_index,
                    session_id,
                    last_rowid,
                    database,
                )?;
                break 'sources;
            }
            let remaining = max_source_bytes - bytes_read;
            let row = statement
                .query_row(params![session_id, last_rowid, remaining], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, usize>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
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
                scan_truncated = sqlite_sources_have_more(
                    connection,
                    sources,
                    source_index,
                    session_id,
                    last_rowid,
                    database,
                )?;
                break 'sources;
            }
            if matched.iter().all(|value| *value) {
                break 'sources;
            }
        }
    }
    let labels = markers
        .iter()
        .zip(matched)
        .filter(|(_, found)| *found)
        .map(|(marker, _)| marker.label.clone())
        .collect();
    Ok((labels, scan_truncated))
}

fn sqlite_sources_have_more(
    connection: &Connection,
    sources: &[(&str, &str)],
    source_index: usize,
    session_id: &str,
    last_rowid: i64,
    path: &Path,
) -> Result<bool, DriverError> {
    let (current_table, current_column) = sources[source_index];
    let current_sql = format!(
        "SELECT EXISTS(SELECT 1 FROM {current_table} \
         WHERE session_id = ?1 AND {current_column} IS NOT NULL AND rowid > ?2)"
    );
    let current_has_more = connection
        .query_row(&current_sql, params![session_id, last_rowid], |row| {
            row.get::<_, bool>(0)
        })
        .map_err(|source| DriverError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
    if current_has_more {
        return Ok(true);
    }
    for (table, column) in &sources[source_index + 1..] {
        if !table_exists(connection, table, path)? {
            continue;
        }
        let sql = format!(
            "SELECT EXISTS(SELECT 1 FROM {table} \
             WHERE session_id = ?1 AND {column} IS NOT NULL)"
        );
        let has_rows = connection
            .query_row(&sql, [session_id], |row| row.get::<_, bool>(0))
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

fn matching_labels(bytes: &[u8], markers: &[IdentityMarker]) -> Vec<String> {
    markers
        .iter()
        .filter(|marker| contains_bytes(bytes, marker.exact.as_bytes()))
        .map(|marker| marker.label.clone())
        .collect()
}

pub(super) fn mark_matches(bytes: &[u8], markers: &[IdentityMarker], matched: &mut [bool]) {
    for (index, marker) in markers.iter().enumerate() {
        if !matched[index] && contains_bytes(bytes, marker.exact.as_bytes()) {
            matched[index] = true;
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

struct WalkedFile {
    source_path: PathBuf,
    metadata: WalkedFileMetadata,
}

struct WalkedFileMetadata {
    size: u64,
    modified: Option<String>,
}

fn warn_if_argv_liveness_omitted(
    harness: Harness,
    context: &DriverContext<'_>,
    output: &mut DriverOutput,
) {
    if context.has_omitted_command_line(harness)
        && output
            .sessions
            .iter()
            .any(|record| !record.observed_live && context.request.matches(record))
    {
        output.warnings.push(driver_warning(
            WarningCode::SourcePartiallyEnumerated,
            "process command line omitted; argv session liveness was not evaluated".to_owned(),
        ));
    }
}

struct DiscoveredFiles {
    files: Vec<WalkedFile>,
    walk_warnings: Vec<DriverWarning>,
    /// False when the walk stopped at the caller bound instead of
    /// exhausting the tree: more candidates may exist unexamined.
    complete: bool,
}

#[derive(Clone, Copy, Default)]
struct WalkFilter<'a> {
    depth1_dir_allow: Option<&'a dyn Fn(&str) -> bool>,
    modified_since: Option<OffsetDateTime>,
}

fn discover_files(
    root: &Path,
    include: &str,
    exclude: &[&str],
    limit: usize,
    filter: WalkFilter<'_>,
) -> Result<DiscoveredFiles, DriverError> {
    // An absent root is a missing source, never a clean empty. The registry
    // maps this driver-fatal error to a `source_missing` warning.
    if !root.exists() {
        return Err(DriverError::SourceMissing {
            path: root.to_path_buf(),
        });
    }
    let metadata = fs::symlink_metadata(root).map_err(|source| DriverError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(DriverError::UnsafeSource {
            path: root.to_path_buf(),
        });
    }
    let include = compile_glob(include, root)?;
    let mut exclude_compiled = Vec::with_capacity(exclude.len());
    for pattern in exclude {
        exclude_compiled.push(compile_glob(pattern, root)?);
    }
    let canonical_root = fs::canonicalize(root).map_err(|source| DriverError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    // `bounded_walk` already looks one candidate past the bound internally,
    // so exact-boundary trees stay complete and over-bound walks report
    // incomplete with at most `limit` files returned.
    let walk = bounded_walk(
        &canonical_root,
        &[include],
        &exclude_compiled,
        limit,
        filter,
    );
    // Traversal warnings (unreadable entries, escaping symlinks) mean the
    // walk did not cover everything: surface them so the source output
    // cannot be mistaken for a complete enumeration.
    let walk_warnings = walk
        .warnings
        .into_iter()
        .map(|warning| {
            let detail = match &warning.path {
                Some(path) => format!(
                    "incomplete walk near {}: {}",
                    path_string(path),
                    warning.message
                ),
                None => format!("incomplete walk: {}", warning.message),
            };
            driver_warning(WarningCode::SourcePartiallyEnumerated, detail)
        })
        .collect();
    Ok(DiscoveredFiles {
        files: walk.files,
        walk_warnings,
        complete: walk.complete,
    })
}

fn compile_glob(pattern: &str, root: &Path) -> Result<glob::Pattern, DriverError> {
    // Patterns are hardcoded per driver, so a compile failure is a bug, not
    // caller input; it still fails closed as an unreadable source.
    glob::Pattern::new(pattern).map_err(|source| DriverError::Io {
        path: root.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, source.to_string()),
    })
}

struct WalkWarning {
    path: Option<PathBuf>,
    message: String,
}

struct BoundedWalk {
    files: Vec<WalkedFile>,
    warnings: Vec<WalkWarning>,
    complete: bool,
}

/// Depth-bounded traversal that stops at the caller bound.
///
/// Mirrors the pinned walker's per-entry semantics — canonical root, hidden
/// pruning, link-following with escape refusal, relative-path glob matching,
/// per-entry metadata — except the walk itself stops at the bound instead
/// of draining the whole tree first.
///
/// Deliberately unsorted: `WalkDir::sort_by` would collect each entire
/// directory into memory and sort it before yielding the first child, so
/// one wide directory could force unbounded enumeration, allocation, and
/// sort work before any budget debits. This walk streams entries in
/// filesystem order and stops on its budgets instead; drivers sort the
/// bounded subset afterward for display. A truncated walk therefore
/// returns a bounded encountered subset with honest `complete: false`,
/// never a drained global lexical first-N.
///
/// Two budgets bound actual work, not only accepted output. `limit` caps
/// matched files with a one-candidate look-ahead inside this helper: an
/// exact-boundary tree stays complete, while the (limit+1)th match proves
/// truncation. A separate visit budget caps total filesystem entries
/// examined (directories, nonmatching files, excluded candidates, and walk
/// errors alike), so a wide nonmatching or error-heavy prefix cannot force
/// unbounded traversal before the first match. Warning construction is
/// capped at the same look-ahead ceiling; the registry-level cap then
/// reports the cut through `warnings_truncated`, never through a code.
fn bounded_walk(
    canonical_root: &Path,
    include: &[glob::Pattern],
    exclude: &[glob::Pattern],
    limit: usize,
    filter: WalkFilter<'_>,
) -> BoundedWalk {
    let mut files = Vec::new();
    let mut warnings: Vec<WalkWarning> = Vec::new();
    if limit == 0 {
        return BoundedWalk {
            files,
            warnings,
            complete: false,
        };
    }
    // One past the bound proves truncation without changing the returned
    // selection. `saturating_add` keeps `usize::MAX` honest (walk all).
    let stop_at = limit.saturating_add(1);
    let has_pushdown = filter.depth1_dir_allow.is_some() || filter.modified_since.is_some();
    // Visit budget: every yielded entry debits, not only accepted matches.
    // Unfiltered walks keep 16x the file ceiling plus 64 entries of slack;
    // selective pushdown walks allow up to MAX_FILTERED_STAT_ENTRIES stats
    // before stopping with an honest incomplete.
    let default_visit_budget = stop_at.saturating_mul(16).saturating_add(64);
    let visit_budget = if has_pushdown {
        default_visit_budget.max(MAX_FILTERED_STAT_ENTRIES)
    } else {
        default_visit_budget
    };
    let mut visited: usize = 0;
    // No `sort_by`: sorting would drain each directory (collect + sort the
    // whole `read_dir` before the first yield), defeating the visit budget
    // for one wide directory. Streaming yields keep every debit observable.
    let walker = walkdir::WalkDir::new(canonical_root)
        .follow_links(true)
        .max_depth(8);
    let depth1_allow = filter.depth1_dir_allow;
    let iter = walker.into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let Some(name) = entry.file_name().to_str() else {
            return true;
        };
        if name.starts_with('.') {
            return false;
        }
        if entry.depth() == 1 && entry.file_type().is_dir() {
            if let Some(allow) = depth1_allow {
                return allow(name);
            }
        }
        true
    });
    for entry in iter {
        // Every yielded entry debits the visit budget — directories,
        // nonmatching files, excluded candidates, and errors alike — so a
        // hostile prefix cannot force unbounded work before the first match.
        visited = visited.saturating_add(1);
        if visited > visit_budget {
            files.truncate(limit);
            warnings.truncate(stop_at);
            return BoundedWalk {
                files,
                warnings,
                complete: false,
            };
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                push_walk_warning(
                    &mut warnings,
                    stop_at,
                    WalkWarning {
                        path: error.path().map(Path::to_path_buf),
                        message: format!("walk error: {error}"),
                    },
                );
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if let Some(found) = collect_match(
            entry.path().to_path_buf(),
            canonical_root,
            include,
            exclude,
            filter.modified_since,
            &mut warnings,
            stop_at,
        ) {
            files.push(found);
        }
        // Look-ahead: only the (limit+1)th match proves truncation. An
        // exact-boundary tree never reaches here and falls through to a
        // clean complete.
        if files.len() >= stop_at {
            files.truncate(limit);
            warnings.truncate(stop_at);
            return BoundedWalk {
                files,
                warnings,
                complete: false,
            };
        }
    }
    warnings.truncate(stop_at);
    BoundedWalk {
        files,
        warnings,
        complete: true,
    }
}

/// Construction warning cap: at most the file look-ahead ceiling.
///
/// Beyond this the walk drops further details in memory; the
/// registry-level `cap_warnings` then cuts to the caller bound and reports
/// the cut through `warnings_truncated`, never through a code.
fn push_walk_warning(warnings: &mut Vec<WalkWarning>, cap: usize, warning: WalkWarning) {
    if warnings.len() < cap {
        warnings.push(warning);
    }
}

/// Match one walked file against the query and read its metadata.
///
/// Returns `None` for non-matching, escaping, or unreadable candidates
/// with a warning recorded. Mirrors the pinned walker's per-entry
/// semantics; the caller owns the bound.
#[allow(clippy::too_many_arguments)]
fn collect_match(
    abs_path: PathBuf,
    canonical_root: &Path,
    include: &[glob::Pattern],
    exclude: &[glob::Pattern],
    modified_since: Option<OffsetDateTime>,
    warnings: &mut Vec<WalkWarning>,
    warning_cap: usize,
) -> Option<WalkedFile> {
    let rel_path = match abs_path.strip_prefix(canonical_root) {
        Ok(relative) => relative.to_path_buf(),
        Err(_) => return None,
    };
    if !include.is_empty() && !include.iter().any(|p| p.matches_path(&rel_path)) {
        return None;
    }
    if exclude.iter().any(|p| p.matches_path(&rel_path)) {
        return None;
    }
    // The walker follows links: resolve the candidate and refuse
    // escapes, mirroring the pinned walker's boundary check.
    let canonical = match fs::canonicalize(&abs_path) {
        Ok(canonical) => canonical,
        Err(error) => {
            push_walk_warning(
                warnings,
                warning_cap,
                WalkWarning {
                    path: Some(abs_path),
                    message: format!("cannot resolve symlink: {error}"),
                },
            );
            return None;
        }
    };
    if !canonical.starts_with(canonical_root) {
        push_walk_warning(
            warnings,
            warning_cap,
            WalkWarning {
                path: Some(abs_path),
                message: "symlink target escapes root boundary, skipped".to_owned(),
            },
        );
        return None;
    }
    let metadata = match fs::metadata(&abs_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            push_walk_warning(
                warnings,
                warning_cap,
                WalkWarning {
                    path: Some(abs_path),
                    message: format!("cannot read metadata: {error}"),
                },
            );
            return None;
        }
    };
    let modified = metadata.modified().ok().and_then(system_time_to_rfc3339);
    if let (Some(since), Some(mod_str)) = (modified_since, modified.as_deref()) {
        if parse_timestamp(mod_str).is_some_and(|ts| ts < since) {
            return None;
        }
    }
    Some(WalkedFile {
        source_path: abs_path,
        metadata: WalkedFileMetadata {
            size: metadata.len(),
            modified,
        },
    })
}

/// Whole-second UTC timestamp, mirroring the pinned walker's shape.
fn system_time_to_rfc3339(time: std::time::SystemTime) -> Option<String> {
    let seconds = time.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    OffsetDateTime::from_unix_timestamp(seconds.try_into().ok()?)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// Read up to `max_bytes` from a leaf with a stability check.
///
/// When `expected_size` is `Some` (discovery, from walk-time metadata), a
/// size drift between the walk and this read means the leaf changed under
/// us. Either way the size and modification time are snapshotted before the
/// read and re-checked after: any drift, or a leaf that vanishes mid-read,
/// reports `SourceChangedDuringRead` instead of half-parsed content.
/// Returns the bytes read plus the observed size.
fn stable_read_bytes(
    path: &Path,
    expected_size: Option<u64>,
    max_bytes: u64,
) -> Result<(Vec<u8>, u64), DriverError> {
    // The no-follow open is the only operation that may yield bytes; a
    // symlink at open time is refused here even if planted after the
    // classifier above. Stability metadata comes from fstat on the open
    // descriptor, never from re-statting the path.
    let file = open_leaf(path).map_err(|error| match &error {
        DriverError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::NotFound && expected_size.is_some() =>
        {
            DriverError::SourceChangedDuringRead {
                path: path.to_path_buf(),
            }
        }
        _ => error,
    })?;
    let before = file.metadata().map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !before.is_file() {
        return Err(DriverError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    if expected_size.is_some_and(|expected| expected != before.len()) {
        return Err(DriverError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }
    let before_modified = before.modified().ok();
    let mut bytes = Vec::new();
    (&file)
        .take(max_bytes)
        .read_to_end(&mut bytes)
        .map_err(|source| DriverError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let after = file.metadata().map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if after.len() != before.len() || after.modified().ok() != before_modified {
        return Err(DriverError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }
    Ok((bytes, before.len()))
}

#[derive(Deserialize)]
struct CodexEnvelope {
    #[serde(rename = "type")]
    kind: String,
    payload: CodexMetadata,
}

#[derive(Deserialize)]
struct CodexMetadata {
    id: String,
    timestamp: Option<String>,
    cwd: Option<String>,
    cli_version: Option<String>,
}

fn read_codex_metadata(
    path: &Path,
    expected_size: u64,
) -> Result<Option<CodexMetadata>, DriverError> {
    ensure_regular_nofollow(path)?;
    let (bytes, _) = stable_read_bytes(
        path,
        Some(expected_size),
        (MAX_CODEX_METADATA_BYTES + 1) as u64,
    )?;
    let mut line = bytes;
    if let Some(newline) = line.iter().position(|byte| *byte == b'\n') {
        line.truncate(newline + 1);
    }
    if line.is_empty() {
        return Ok(None);
    }
    if line.len() > MAX_CODEX_METADATA_BYTES {
        return Err(DriverError::MetadataTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_CODEX_METADATA_BYTES,
        });
    }
    let envelope: CodexEnvelope =
        serde_json::from_slice(&line).map_err(|source| DriverError::Json {
            path: path.to_path_buf(),
            source,
        })?;
    if envelope.kind != "session_meta" {
        return Ok(None);
    }
    if let Some(timestamp) = &envelope.payload.timestamp {
        OffsetDateTime::parse(timestamp, &Rfc3339).map_err(|_| DriverError::Timestamp {
            path: path.to_path_buf(),
        })?;
    }
    Ok(Some(envelope.payload))
}

#[derive(Default)]
struct ClaudeMetadata {
    cwd: Option<String>,
    version: Option<String>,
    timestamp: Option<String>,
}

#[derive(Deserialize)]
struct ClaudeLineEnvelope {
    cwd: Option<String>,
    version: Option<String>,
    timestamp: Option<String>,
}

fn claude_compatibility(version: Option<&str>) -> Compatibility {
    match version {
        Some(v) if v.starts_with("2.1.") => Compatibility::Compatible,
        Some(_) => Compatibility::UntestedVersion,
        None => Compatibility::UnknownVersion,
    }
}

/// Forward-encode a normalized working directory or directory name into Claude
/// Code's lossy project-directory slug (percent-decoded, then non-ASCII-alphanumeric
/// characters mapped to `'-'`).
fn claude_project_slug(value: &str) -> String {
    let decoded = percent_decode_str(value).decode_utf8_lossy();
    decoded
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect()
}

fn claude_dir_may_contain_cwd(dir_name: &str, expected_slug: &str) -> bool {
    let dir_slug = claude_project_slug(dir_name);
    let trimmed = expected_slug.trim_end_matches('-');
    if trimmed.is_empty() {
        return true;
    }
    dir_slug == trimmed
        || dir_slug
            .strip_prefix(trimmed)
            .is_some_and(|rest| rest.starts_with('-'))
}

fn parse_claude_header_bytes(
    bytes: &[u8],
    path: &Path,
    strict_timestamp: bool,
) -> Result<ClaudeMetadata, DriverError> {
    let mut meta = ClaudeMetadata::default();
    for raw_line in bytes.split(|b| *b == b'\n').take(MAX_CLAUDE_HEADER_LINES) {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let Ok(envelope) = serde_json::from_slice::<ClaudeLineEnvelope>(line) else {
            continue;
        };
        if meta.cwd.is_none() {
            if let Some(cwd) = envelope.cwd.filter(|s| !s.is_empty()) {
                meta.cwd = Some(cwd);
            }
        }
        if meta.version.is_none() {
            if let Some(ver) = envelope.version.filter(|s| !s.is_empty()) {
                meta.version = Some(ver);
            }
        }
        if meta.timestamp.is_none() {
            if let Some(ts) = envelope.timestamp.filter(|s| !s.is_empty()) {
                if OffsetDateTime::parse(&ts, &Rfc3339).is_ok() {
                    meta.timestamp = Some(ts);
                } else if strict_timestamp {
                    return Err(DriverError::Timestamp {
                        path: path.to_path_buf(),
                    });
                }
            }
        }
        if meta.cwd.is_some() && meta.version.is_some() && meta.timestamp.is_some() {
            break;
        }
    }
    Ok(meta)
}

fn read_claude_metadata(path: &Path, expected_size: u64) -> Result<ClaudeMetadata, DriverError> {
    ensure_regular_nofollow(path)?;
    if expected_size == 0 {
        return Ok(ClaudeMetadata::default());
    }
    let (bytes, _) =
        stable_read_bytes(path, Some(expected_size), MAX_CLAUDE_METADATA_BYTES as u64)?;
    parse_claude_header_bytes(&bytes, path, true)
}

fn recovery_claude_header(
    path: &Path,
    expected_size: u64,
    limit: usize,
    charged_bytes: &mut usize,
) -> Result<ClaudeMetadata, DriverError> {
    let file = open_leaf(path)?;
    let before = file.metadata().map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !before.is_file() || before.len() != expected_size {
        return Err(DriverError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }
    let before_modified = before.modified().ok();
    let mut bytes = Vec::new();
    let mut lines_seen = 0usize;
    let mut reader = &file;
    for _ in 0..limit {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                bytes.push(byte[0]);
                *charged_bytes += 1;
                if byte[0] == b'\n' {
                    lines_seen += 1;
                    if lines_seen >= MAX_CLAUDE_HEADER_LINES {
                        break;
                    }
                }
            }
            Err(source) => {
                return Err(DriverError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        }
    }
    let after = file.metadata().map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if after.len() != before.len() || after.modified().ok() != before_modified {
        return Err(DriverError::SourceChangedDuringRead {
            path: path.to_path_buf(),
        });
    }
    parse_claude_header_bytes(&bytes, path, false)
}

pub(super) fn ensure_regular_nofollow(path: &Path) -> Result<(), DriverError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(DriverError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Open one leaf for reading without following a trailing symlink.
///
/// This is the only operation that may yield leaf bytes: the pre-check in
/// [`ensure_regular_nofollow`] only selects the error (deterministic
/// messages and codes, non-unix parity) and never authorizes the read. On
/// unix the open itself carries `O_NOFOLLOW`, so a symlink planted between
/// the check and the open is refused with `ELOOP` instead of yielding the
/// target's bytes.
fn open_leaf(path: &Path) -> Result<File, DriverError> {
    #[cfg(unix)]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens a planted final reparse point itself.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)
    };
    #[cfg(not(any(unix, windows)))]
    let file = File::open(path);
    file.map_err(|source| {
        if is_nofollow_refusal(&source) {
            DriverError::UnsafeSource {
                path: path.to_path_buf(),
            }
        } else {
            DriverError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })
}

#[cfg(unix)]
fn is_nofollow_refusal(source: &std::io::Error) -> bool {
    // `ErrorKind::FilesystemLoop` is still unstable (`io_error_more`), so
    // match the raw `ELOOP` the no-follow open reports for a symlink leaf.
    source.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(not(unix))]
fn is_nofollow_refusal(_source: &std::io::Error) -> bool {
    false
}

pub(super) fn invalid_record_metadata(
    session_id: &str,
    harness_version: Option<&str>,
    working_directory: Option<&str>,
    locator: &Path,
) -> Option<&'static str> {
    if session_id.is_empty() {
        return Some("session_id must not be empty");
    }
    if session_id.chars().count() > MAX_SESSION_ID_CHARS {
        return Some("session_id exceeds 256 characters");
    }
    if contains_control_characters(session_id) {
        return Some("session_id contains control characters");
    }
    if harness_version.is_some_and(|value| value.chars().count() > MAX_VERSION_CHARS) {
        return Some("harness_version exceeds 128 characters");
    }
    if harness_version.is_some_and(contains_control_characters) {
        return Some("harness_version contains control characters");
    }
    if working_directory.is_some_and(|value| value.chars().count() > MAX_PATH_CHARS) {
        return Some("working_directory exceeds 4096 characters");
    }
    if working_directory.is_some_and(contains_control_characters) {
        return Some("working_directory contains control characters");
    }
    let Some(locator) = locator.to_str() else {
        return Some("source locator is not valid UTF-8");
    };
    if locator.chars().count() > MAX_PATH_CHARS {
        return Some("source locator exceeds 4096 characters");
    }
    if contains_control_characters(locator) {
        return Some("source locator contains control characters");
    }
    None
}

fn contains_control_characters(value: &str) -> bool {
    value.chars().any(char::is_control)
}

pub(super) fn table_exists(
    connection: &Connection,
    table: &str,
    path: &Path,
) -> Result<bool, DriverError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table],
            |row| row.get(0),
        )
        .map_err(|source| DriverError::Sqlite {
            path: path.to_path_buf(),
            source,
        })
}

/// Re-verify the database path after `SQLite` opened it.
///
/// `rusqlite` cannot take an already-open descriptor, so the database keeps
/// check-then-open where file leaves use a single no-follow open. This
/// post-open re-verification narrows the plant-between-check-and-open race
/// to a double-swap inside the open call itself. Residual, documented: a
/// regular file planted between the pre-check and this open is read as the
/// target. Class 5 is closed for file leaves and defense-in-depth here.
pub(super) fn reverify_regular_after_open(path: &Path) -> Result<(), DriverError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            DriverError::SourceChangedDuringRead {
                path: path.to_path_buf(),
            }
        } else {
            DriverError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(DriverError::UnsafeSource {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn format_sqlite_immutable_uri_str(raw: &str, is_windows: bool) -> String {
    let (prefix, cleaned) = if is_windows {
        if raw
            .get(..8)
            .is_some_and(|head| head.eq_ignore_ascii_case(r"\\?\UNC\"))
        {
            ("file:////", &raw[8..])
        } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            ("file:///", stripped)
        } else if raw.starts_with(r"\\") || raw.starts_with("//") {
            ("file:////", raw.trim_start_matches(['\\', '/']))
        } else {
            ("file:///", raw.trim_start_matches(['\\', '/']))
        }
    } else {
        ("file:///", raw.trim_start_matches('/'))
    };
    let mut uri = String::from(prefix);
    for byte in cleaned.bytes() {
        if is_windows && byte == b'\\' {
            uri.push('/');
        } else if is_windows && byte == b':' {
            uri.push(':');
        } else if matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/'
        ) {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?immutable=1");
    uri
}

fn sqlite_immutable_file_uri(path: &Path) -> Result<String, DriverError> {
    let Some(raw) = path.to_str() else {
        return Err(DriverError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "SQLite path is not valid UTF-8",
            ),
        });
    };
    Ok(format_sqlite_immutable_uri_str(raw, cfg!(windows)))
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

/// Open a `SQLite` database strictly read-only without creating `-wal` / `-shm`
/// sidecar litter on cleanly closed WAL-mode databases, while still reading
/// uncheckpointed frames when a live `-wal` sidecar is present on disk.
///
/// Always validates `ensure_regular_nofollow`, rejects symlinked `-wal`/`-shm`
/// sidecars, re-verifies the path after open, and begins a `PRAGMA query_only`
/// snapshot transaction.
pub(super) fn open_readonly_wal_sqlite(path: &Path) -> Result<Connection, DriverError> {
    ensure_regular_nofollow(path)?;
    let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) else {
        return Err(DriverError::UnsafeSource {
            path: path.to_path_buf(),
        });
    };
    let parent_base = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    // Canonicalize only the parent directory so macOS system symlinks (/var ->
    // /private/var, /tmp -> /private/tmp) do not trip SQLITE_CANTOPEN_SYMLINK,
    // while keeping `file_name` unresolved so SQLITE_OPEN_NOFOLLOW still
    // atomically refuses a symlink planted at the database leaf.
    let canonical_parent = fs::canonicalize(parent_base).map_err(|source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let open_path = canonical_parent.join(file_name);
    ensure_regular_nofollow(&open_path)?;
    let wal_path = sidecar_path(&open_path, "-wal");
    let shm_path = sidecar_path(&open_path, "-shm");
    for sidecar in [&shm_path, &wal_path] {
        if let Ok(meta) = fs::symlink_metadata(sidecar) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DriverError::UnsafeSource {
                    path: sidecar.clone(),
                });
            }
        }
    }
    let wal_present = match fs::symlink_metadata(&wal_path) {
        Ok(meta) => meta.is_file() && !meta.file_type().is_symlink(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(DriverError::Io {
                path: wal_path,
                source,
            })
        }
    };
    let connection = if wal_present {
        Connection::open_with_flags(
            &open_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
    } else {
        let uri = sqlite_immutable_file_uri(&open_path)?;
        Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
    }
    .map_err(|source| {
        if matches!(
            &source,
            rusqlite::Error::SqliteFailure(err, _) if err.extended_code == 1550
        ) {
            DriverError::UnsafeSource {
                path: path.to_path_buf(),
            }
        } else {
            DriverError::Sqlite {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    reverify_regular_after_open(&open_path)?;
    connection
        .execute_batch("PRAGMA query_only = ON; BEGIN;")
        .map_err(|source| DriverError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(connection)
}

fn opencode_session_table(
    connection: &Connection,
    path: &Path,
) -> Result<Option<&'static str>, DriverError> {
    if table_exists(connection, "session_v2", path)? {
        Ok(Some("session_v2"))
    } else if table_exists(connection, "session", path)? {
        Ok(Some("session"))
    } else {
        Ok(None)
    }
}

#[derive(Serialize)]
struct OpenCodeMetadata {
    id: String,
    directory: String,
    version: String,
    created_ms: i64,
    updated_ms: i64,
}

fn opencode_session_record(
    metadata: OpenCodeMetadata,
    database: &Path,
    context: &DriverContext<'_>,
) -> Result<SessionRecord, DriverWarning> {
    if let Some(reason) = invalid_record_metadata(
        &metadata.id,
        Some(&metadata.version),
        Some(&metadata.directory),
        database,
    ) {
        return Err(driver_warning(
            WarningCode::SourceUnreadable,
            format!("skipped OpenCode session with out-of-contract metadata: {reason}"),
        ));
    }
    let pid = observed_pid_in_context(Harness::OpenCode, &metadata.id, context);
    let compatibility = if metadata.version.starts_with("1.18.") {
        Compatibility::Compatible
    } else {
        Compatibility::UntestedVersion
    };
    // Invalid epochs exclude the record with an explicit warning; they
    // never collapse into a silent null timestamp on an emitted record.
    let created_at = match epoch_millis(metadata.created_ms) {
        Ok(value) => value,
        Err(error) => {
            return Err(driver_warning(
                error.warning_code(),
                format!("excluded OpenCode session with out-of-range created epoch: {error}"),
            ));
        }
    };
    let updated_at = match epoch_millis(metadata.updated_ms) {
        Ok(value) => value,
        Err(error) => {
            return Err(driver_warning(
                error.warning_code(),
                format!("excluded OpenCode session with out-of-range updated epoch: {error}"),
            ));
        }
    };
    Ok(SessionRecord {
        contract: SESSION_RECORD_CONTRACT,
        driver: "opencode-sqlite-v2",
        harness: Harness::OpenCode,
        session_id: metadata.id,
        harness_version: Some(metadata.version),
        working_directory: Some(PathBuf::from(metadata.directory)),
        created_at: Some(created_at),
        updated_at: Some(updated_at),
        provenance: SessionProvenance {
            working_directory: Some(MetadataProvenance::HarnessMetadata),
            created_at: Some(MetadataProvenance::HarnessMetadata),
            updated_at: Some(MetadataProvenance::HarnessMetadata),
        },
        source: SessionSource {
            kind: SourceKind::Sqlite,
            locator: database.to_path_buf(),
        },
        compatibility,
        observed_live: pid.is_some(),
        pid,
    })
}

/// Largest millisecond epoch that still formats as RFC 3339
/// (9999-12-31T23:59:59.999Z).
const MAX_EPOCH_MILLIS: i64 = 253_402_300_799_999;

/// Convert a millisecond epoch to RFC 3339, refusing anything that is not a
/// real session time. Zero, negatives, and values beyond the representable
/// range all exclude the record with an explicit warning instead of
/// collapsing into a silent null timestamp.
pub(super) fn epoch_millis(value: i64) -> Result<String, DriverError> {
    if !(1..=MAX_EPOCH_MILLIS).contains(&value) {
        return Err(DriverError::InvalidEpoch { value });
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(value) * 1_000_000)
        .map_err(|_| DriverError::InvalidEpoch { value })?
        .format(&Rfc3339)
        .map_err(|_| DriverError::InvalidEpoch { value })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{driver_complete, DiscoveryRequest, DriverRegistry, WarningCode};
    use crowprims_testkit::FixtureHome;

    #[test]
    fn percent_decodes_grok_working_directory() {
        let value = percent_decode_str("%2FUsers%2Fexample%2Fwork")
            .decode_utf8()
            .unwrap();
        assert_eq!(value, "/Users/example/work");
    }

    fn record_for(id: &str, locator: std::path::PathBuf) -> SessionRecord {
        SessionRecord {
            contract: SESSION_RECORD_CONTRACT,
            driver: "codex-session-meta-v1",
            harness: Harness::Codex,
            session_id: id.to_owned(),
            harness_version: None,
            working_directory: None,
            created_at: None,
            updated_at: None,
            provenance: SessionProvenance {
                working_directory: None,
                created_at: None,
                updated_at: None,
            },
            source: SessionSource {
                kind: SourceKind::Jsonl,
                locator,
            },
            compatibility: Compatibility::UnknownVersion,
            observed_live: false,
            pid: None,
        }
    }

    #[test]
    fn epoch_millis_accepts_real_session_times() {
        assert_eq!(
            epoch_millis(1_788_084_000_000).unwrap(),
            "2026-08-30T10:00:00Z"
        );
    }

    #[test]
    fn epoch_millis_rejects_non_times() {
        for value in [0, -7, i64::MIN, i64::MAX, MAX_EPOCH_MILLIS + 1] {
            assert!(
                matches!(
                    epoch_millis(value),
                    Err(DriverError::InvalidEpoch { value: rejected }) if rejected == value
                ),
                "epoch {value} must be refused"
            );
        }
    }

    #[test]
    fn stable_read_accepts_an_unchanged_leaf() {
        let home = FixtureHome::new().unwrap();
        let path = home.write("leaf.jsonl", b"{\"a\":1}\n").unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let (bytes, observed) = stable_read_bytes(&path, Some(size), 1024).unwrap();
        assert_eq!(bytes, b"{\"a\":1}\n");
        assert_eq!(observed, size);
    }

    #[test]
    fn sqlite_immutable_uri_normalizes_windows_verbatim_drive_and_unc_paths() {
        assert_eq!(
            format_sqlite_immutable_uri_str(
                r"\\?\C:\Users\RUNNER~1\AppData\Local\Temp\.tmp123\clean_wal.sqlite",
                true
            ),
            "file:///C:/Users/RUNNER~1/AppData/Local/Temp/.tmp123/clean_wal.sqlite?immutable=1"
        );
        assert_eq!(
            format_sqlite_immutable_uri_str(r"C:\work\café # % & space\store.sqlite", true),
            "file:///C:/work/caf%C3%A9%20%23%20%25%20%26%20space/store.sqlite?immutable=1"
        );
        assert_eq!(
            format_sqlite_immutable_uri_str(r"\\?\UNC\fileserver\share\dir\data.sqlite", true),
            "file:////fileserver/share/dir/data.sqlite?immutable=1"
        );
        assert_eq!(
            format_sqlite_immutable_uri_str(r"\\fileserver\share\dir\data.sqlite", true),
            "file:////fileserver/share/dir/data.sqlite?immutable=1"
        );
        assert_eq!(
            format_sqlite_immutable_uri_str("/tmp/café ?# % space/store.sqlite", false),
            "file:///tmp/caf%C3%A9%20%3F%23%20%25%20space/store.sqlite?immutable=1"
        );
    }

    #[test]
    fn stable_read_rejects_walk_to_read_size_drift() {
        let home = FixtureHome::new().unwrap();
        let path = home.write("leaf.jsonl", b"{\"a\":1}\n").unwrap();
        let stale_size = std::fs::metadata(&path).unwrap().len() + 40;
        assert!(matches!(
            stable_read_bytes(&path, Some(stale_size), 1024),
            Err(DriverError::SourceChangedDuringRead { .. })
        ));
    }

    #[test]
    fn stable_read_reports_a_leaf_that_vanished_mid_read() {
        let home = FixtureHome::new().unwrap();
        let missing = home.path().join("already-gone.jsonl");
        assert!(matches!(
            stable_read_bytes(&missing, Some(10), 1024),
            Err(DriverError::SourceChangedDuringRead { .. })
        ));
    }

    #[test]
    fn search_skips_a_refused_leaf_and_keeps_its_sibling() {
        let home = FixtureHome::new().unwrap();
        let good = home
            .write("good.jsonl", b"{\"note\":\"marker-alpha-present\"}\n")
            .unwrap();
        // A directory where a file is expected: the no-follow check refuses
        // it, which exercises the per-leaf skip without touching permissions.
        let refused = home.path().join("refused.jsonl");
        std::fs::create_dir(&refused).unwrap();

        let sessions = vec![
            record_for("refused-session", refused),
            record_for("good-session", good),
        ];
        let markers = vec![crate::IdentityMarker {
            label: "note".to_owned(),
            exact: "marker-alpha-present".to_owned(),
        }];
        let output = search_file_sessions(&sessions, &markers, SearchLimits::default());
        assert_eq!(output.matches.len(), 1);
        assert_eq!(output.matches[0].session.session_id, "good-session");
        assert_eq!(output.warnings.len(), 1);
        assert_eq!(output.warnings[0].code, WarningCode::SourceRefusedUnsafe);
    }

    #[test]
    fn bounded_walk_stops_enumeration_at_the_bound() {
        let home = FixtureHome::new().unwrap();
        for index in 0..10 {
            home.write(
                format!("sessions/2026/08/30/rollout-{index:02}.jsonl"),
                b"{}\n",
            )
            .unwrap();
        }
        let root = home.path().join("sessions");
        let canonical = std::fs::canonicalize(&root).unwrap();
        let include = glob::Pattern::new("**/*.jsonl").unwrap();
        // Ten matches, bound three: exactly three files, incomplete. The
        // walk streams in filesystem order (deliberately unsorted, so one
        // wide directory cannot force a drain-and-sort before the budget
        // debits); drivers sort the bounded subset afterward for display.
        let walk = bounded_walk(
            &canonical,
            std::slice::from_ref(&include),
            &[],
            3,
            WalkFilter::default(),
        );
        assert_eq!(walk.files.len(), 3);
        assert!(!walk.complete);
        assert!(walk.warnings.is_empty());
        for file in &walk.files {
            assert!(
                file.source_path
                    .extension()
                    .is_some_and(|ext| ext == "jsonl"),
                "only matching files may be returned: {}",
                file.source_path.display()
            );
        }
        // Exact boundary (10 matches, bound 10) stays complete: the
        // one-candidate look-ahead inside `bounded_walk` proves nothing
        // lies beyond, so no false truncation is reported.
        let walk = bounded_walk(
            &canonical,
            std::slice::from_ref(&include),
            &[],
            10,
            WalkFilter::default(),
        );
        assert_eq!(walk.files.len(), 10);
        assert!(walk.complete, "exact-boundary must stay complete");
        // Bound above the tree: everything, complete.
        let walk = bounded_walk(&canonical, &[include], &[], 20, WalkFilter::default());
        assert_eq!(walk.files.len(), 10);
        assert!(walk.complete);
    }

    #[test]
    fn wide_single_directory_does_not_drain_before_the_bound() {
        let home = FixtureHome::new().unwrap();
        // 500 matches in ONE directory: with `sort_by` the walker would
        // collect and sort all 500 before yielding the first child, so no
        // visit debit could stop it. Streaming yields must return the first
        // 3 encountered with honest incomplete instead.
        for index in 0..500 {
            home.write(format!("sessions/wide-{index:03}.jsonl"), b"{}\n")
                .unwrap();
        }
        let root = home.path().join("sessions");
        let canonical = std::fs::canonicalize(&root).unwrap();
        let include = glob::Pattern::new("*.jsonl").unwrap();
        let walk = bounded_walk(
            &canonical,
            std::slice::from_ref(&include),
            &[],
            3,
            WalkFilter::default(),
        );
        assert_eq!(walk.files.len(), 3);
        assert!(
            !walk.complete,
            "wide directory must truncate at the bound, not drain it"
        );
    }

    #[test]
    fn visit_budget_stops_a_hostile_nonmatching_prefix() {
        let home = FixtureHome::new().unwrap();
        // 150 nonmatching files plus 5 matches in one directory: a
        // match-count-only walker would drain all 150 nonmatches before it
        // could prove anything. The visit budget (16x file ceiling + 64)
        // must stop first with an honest incomplete instead. The walk is
        // deliberately unsorted, so no lexical-order assumption is made
        // about which entries are encountered first.
        for index in 0..150 {
            home.write(
                format!("sessions/2026/08/30/a-nonmatch-{index:03}.txt"),
                b"not a session\n",
            )
            .unwrap();
        }
        for index in 0..5 {
            home.write(
                format!("sessions/2026/08/30/z-match-{index:02}.jsonl"),
                b"{}\n",
            )
            .unwrap();
        }
        let root = home.path().join("sessions");
        let canonical = std::fs::canonicalize(&root).unwrap();
        let include = glob::Pattern::new("**/*.jsonl").unwrap();
        // Limit 3 allows a 128-entry visit budget: 155 entries plus
        // directories exceed it, so the walk must stop incomplete with at
        // most the caller bound returned.
        let walk = bounded_walk(
            &canonical,
            std::slice::from_ref(&include),
            &[],
            3,
            WalkFilter::default(),
        );
        assert!(
            !walk.complete,
            "hostile prefix must report incomplete, not drain unbounded"
        );
        assert!(
            walk.files.len() <= 3,
            "at most the caller bound may be returned: {}",
            walk.files.len()
        );
        // A generous bound covers the same tree cleanly: the budget scales
        // with the caller limit instead of blocking legitimate trees.
        let walk = bounded_walk(&canonical, &[include], &[], 200, WalkFilter::default());
        assert_eq!(walk.files.len(), 5);
        assert!(walk.complete);
    }

    #[cfg(unix)]
    #[test]
    fn warning_construction_is_capped_at_the_lookahead_ceiling() {
        use std::os::unix::fs::symlink;
        let home = FixtureHome::new().unwrap();
        let outside = home.write("outside.jsonl", b"{}\n").unwrap();
        let root = home.path().join("sessions");
        std::fs::create_dir_all(&root).unwrap();
        // 10 escaping symlinks: each would warn, but construction keeps at
        // most limit+1 details in memory. The registry-level cap then cuts
        // to the caller bound with `warnings_truncated`, never a code.
        for index in 0..10 {
            symlink(&outside, root.join(format!("escape-{index:02}.jsonl"))).unwrap();
        }
        let canonical = std::fs::canonicalize(&root).unwrap();
        let include = glob::Pattern::new("**/*.jsonl").unwrap();
        let walk = bounded_walk(
            &canonical,
            std::slice::from_ref(&include),
            &[],
            3,
            WalkFilter::default(),
        );
        assert_eq!(
            walk.files.len(),
            0,
            "escaping links yield no files, only warnings"
        );
        assert_eq!(
            walk.warnings.len(),
            4,
            "construction keeps limit+1 details: {}",
            walk.warnings.len()
        );
        assert!(
            walk.complete,
            "no file or visit budget was hit; output truncation is reported downstream"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_leaf_itself_refuses_a_symlink() {
        // No `ensure_regular_nofollow` on this path: the refusal must come
        // from the no-follow open alone, or a planted-between-check-and-open
        // link would yield the target's bytes.
        let home = FixtureHome::new().unwrap();
        let target = home.write("target.jsonl", b"{\"a\":1}\n").unwrap();
        let link = home.path().join("link.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            open_leaf(&link),
            Err(DriverError::UnsafeSource { .. })
        ));
        assert!(open_leaf(&target).is_ok());
    }

    #[test]
    fn missing_roots_are_driver_fatal_but_keep_the_driver_listed() {
        let home = FixtureHome::new().unwrap();
        let report = DriverRegistry::with_default_drivers()
            .discover(&DiscoveryRequest::new(home.path().to_path_buf()))
            .unwrap();
        assert!(report.sessions.is_empty());
        assert_eq!(report.drivers.len(), 6);
        for id in [
            "grok-sqlite-v1",
            "agy-sqlite-v1",
            "claude-code-jsonl-v1",
            "codex-session-meta-v1",
            "grok-session-directory-v1",
            "opencode-sqlite-v2",
        ] {
            assert!(
                report
                    .warnings
                    .iter()
                    .any(|warning| warning.driver == id
                        && warning.code == WarningCode::SourceMissing),
                "expected a source_missing warning for {id}: {:?}",
                report.warnings
            );
            assert!(!driver_complete(&report, id));
        }
    }
}
