//! Codex rollout `JSONL` transcript reader (`codex-session-meta-v1`).
//!
//! Strict `DDR-0004` allowlist:
//! - Opens **only** `YYYY/MM/DD/rollout-*-<validated_id>.jsonl` under
//!   `.codex/sessions/` via directory-fd-bound `AdmittedDir` traversal, verifying
//!   line-1 `session_meta.payload.id == request.session_id` and paginating **on
//!   that exact same open `File` handle**.
//! - Keeps `auth.json`, `config.toml`, `history.jsonl`, and `SQLite` caches closed.

use crate::cursor::CursorPayload;
use crate::drivers::{
    build_session_record, is_not_found_err, json_value_to_preview, sanitize_harness_version,
    sanitize_working_directory,
};
use crate::fs_pinned::{AdmittedDir, DirEntryKind};
use crate::jsonl::{paginate_jsonl_file, ParsedJsonlLine};
use crate::{
    parse_rfc3339_normalized, system_time_to_rfc3339, PageReadStats, PageStop, RawTurnBlock,
    TranscriptError, TranscriptPage, TranscriptPageRequest, TranscriptRoot,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SourceKind};
use serde_json::Value;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

const DRIVER_ID: &str = "codex-session-meta-v1";
const MAX_CODEX_META_LINE_BYTES: usize = 65_536;
const MAX_ROLLOUT_WALK_ENTRIES: usize = 65_536;

struct CodexVerifiedMeta {
    cwd: Option<PathBuf>,
    cli_version: Option<String>,
    created_at: Option<String>,
}

pub(crate) fn read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    if let Some(c) = validated_cursor {
        if c.driver != DRIVER_ID {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match codex-session-meta-v1",
            ));
        }
    }

    let Some(sessions_dir) = open_codex_sessions_dir(&request.root)? else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::Codex,
            session_id: request.session_id.clone(),
        });
    };
    // Verify line-1 `session_meta.payload.id` within `remaining_scan`,
    // retain the prefetched prefix bytes so header digest and forward pagination
    // never re-read them, and paginate using the SAME open `File` descriptor.
    let initial_budget = request.limits.max_source_scan_bytes;
    let mut remaining_scan = initial_budget;
    let found = find_and_open_verified_codex_rollout(
        &sessions_dir,
        &request.session_id,
        &mut remaining_scan,
    );
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);
    let Some((file, rollout_path, meta, prefetched_head)) = found? else {
        if remaining_scan == 0 {
            stats.budget_exhausted = true;
            stats.scanned_source_bytes = initial_budget;
        }
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::Codex,
            session_id: request.session_id.clone(),
        });
    };

    let fs_updated = file
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(system_time_to_rfc3339);
    let compatibility = match meta.cli_version.as_deref() {
        Some(v) if v.starts_with("0.151.") => Compatibility::Compatible,
        Some(_) => Compatibility::UntestedVersion,
        None => Compatibility::UnknownVersion,
    };
    let session = build_session_record(
        DRIVER_ID,
        Harness::Codex,
        &request.session_id,
        meta.cli_version,
        meta.cwd.map(|p| (p, MetadataProvenance::HarnessMetadata)),
        meta.created_at
            .map(|ts| (ts, MetadataProvenance::HarnessMetadata)),
        fs_updated.map(|ts| (ts, MetadataProvenance::FilesystemMetadata)),
        SourceKind::Jsonl,
        &rollout_path,
        compatibility,
    )?;

    let res = paginate_jsonl_file(
        file,
        &rollout_path,
        &prefetched_head,
        &mut remaining_scan,
        stop,
        stats,
        session,
        None,
        &request.mode,
        validated_cursor,
        request.limits,
        |line, _| parse_codex_line(line),
    );
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);
    res
}

fn open_codex_sessions_dir(root: &TranscriptRoot) -> Result<Option<AdmittedDir>, TranscriptError> {
    match root {
        TranscriptRoot::Home(home) => {
            let home_dir = match AdmittedDir::open_root(home, false) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            match home_dir.open_relative_dir(Path::new(".codex/sessions")) {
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

fn is_four_ascii_digits(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_two_ascii_digits(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit())
}

type VerifiedCodexRollout = (File, PathBuf, CodexVerifiedMeta, Vec<u8>);

fn find_and_open_verified_codex_rollout(
    sessions_dir: &AdmittedDir,
    session_id: &str,
    remaining_scan: &mut usize,
) -> Result<Option<VerifiedCodexRollout>, TranscriptError> {
    let suffix = format!("-{session_id}.jsonl");
    let mut remaining_entries = MAX_ROLLOUT_WALK_ENTRIES;

    let (years, v_years) = sessions_dir.read_entries_with_visited(remaining_entries)?;
    remaining_entries = remaining_entries.saturating_sub(v_years);

    for (year, ykind) in years {
        if remaining_entries == 0 {
            break;
        }
        if ykind != DirEntryKind::Directory || !is_four_ascii_digits(&year) {
            continue;
        }
        let year_dir = sessions_dir.open_relative_dir(Path::new(&year))?;
        let (months, v_months) = year_dir.read_entries_with_visited(remaining_entries)?;
        remaining_entries = remaining_entries.saturating_sub(v_months);

        for (month, mkind) in months {
            if remaining_entries == 0 {
                break;
            }
            if mkind != DirEntryKind::Directory || !is_two_ascii_digits(&month) {
                continue;
            }
            let month_dir = year_dir.open_relative_dir(Path::new(&month))?;
            let (days, v_days) = month_dir.read_entries_with_visited(remaining_entries)?;
            remaining_entries = remaining_entries.saturating_sub(v_days);

            for (day, dkind) in days {
                if remaining_entries == 0 {
                    break;
                }
                if dkind != DirEntryKind::Directory || !is_two_ascii_digits(&day) {
                    continue;
                }
                let day_dir = month_dir.open_relative_dir(Path::new(&day))?;
                let (files, v_files) = day_dir.read_entries_with_visited(remaining_entries)?;
                remaining_entries = remaining_entries.saturating_sub(v_files);

                for (fname, fkind) in files {
                    if *remaining_scan == 0 {
                        break;
                    }
                    if fkind != DirEntryKind::RegularFile {
                        continue;
                    }
                    if fname.starts_with("rollout-") && fname.ends_with(&suffix) {
                        let mut file = match day_dir.open_regular_leaf(&fname) {
                            Ok(f) => f,
                            Err(err) if is_not_found_err(&err) => continue,
                            Err(err) => return Err(err),
                        };
                        let full_path = day_dir.path().join(&fname);
                        if let Some((meta, prefetched)) = verify_codex_line1_on_handle(
                            &mut file,
                            &full_path,
                            session_id,
                            remaining_scan,
                        )? {
                            return Ok(Some((file, full_path, meta, prefetched)));
                        }
                    }
                }
            }
        }
    }
    Ok(None)
}

fn verify_codex_line1_on_handle(
    file: &mut File,
    path: &Path,
    expected_session_id: &str,
    remaining_scan: &mut usize,
) -> Result<Option<(CodexVerifiedMeta, Vec<u8>)>, TranscriptError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| TranscriptError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let cap = (MAX_CODEX_META_LINE_BYTES + 1).min(*remaining_scan);
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 256];
    let mut line_end: Option<usize> = None;
    while buf.len() < cap {
        let want = tmp.len().min(cap - buf.len());
        let n = file
            .read(&mut tmp[..want])
            .map_err(|source| TranscriptError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        *remaining_scan = remaining_scan.saturating_sub(n);
        let prev_len = buf.len();
        buf.extend_from_slice(&tmp[..n]);
        if let Some(rel) = tmp[..n].iter().position(|b| *b == b'\n') {
            line_end = Some(prev_len + rel);
            break;
        }
    }

    let first_line = match line_end {
        Some(pos) => &buf[..pos],
        None if buf.len() < cap && buf.len() <= MAX_CODEX_META_LINE_BYTES => &buf[..],
        None => return Ok(None),
    };
    let trimmed = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) else {
        return Ok(None);
    };
    if obj.get("type").and_then(Value::as_str) != Some("session_meta") {
        return Ok(None);
    }
    let Some(payload) = obj.get("payload").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(actual_id) = payload.get("id").and_then(Value::as_str) else {
        return Ok(None);
    };
    if actual_id != expected_session_id {
        return Ok(None);
    }
    let cwd = sanitize_working_directory(payload.get("cwd").and_then(Value::as_str));
    let cli_version = sanitize_harness_version(payload.get("cli_version").and_then(Value::as_str));
    let created_at = payload
        .get("timestamp")
        .or_else(|| obj.get("timestamp"))
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);
    Ok(Some((
        CodexVerifiedMeta {
            cwd,
            cli_version,
            created_at,
        },
        buf,
    )))
}

fn parse_codex_line(line: &[u8]) -> ParsedJsonlLine {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return ParsedJsonlLine {
            discovered_title: None,
            blocks: Vec::new(),
            malformed: true,
        };
    };
    let Some(top_type) = obj.get("type").and_then(Value::as_str) else {
        return ParsedJsonlLine {
            discovered_title: None,
            blocks: Vec::new(),
            malformed: true,
        };
    };
    let timestamp = obj
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);
    let mut blocks = Vec::new();

    match top_type {
        "response_item" => {
            if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
                parse_codex_response_item(payload, timestamp, &mut blocks);
            }
        }
        "event_msg" => {
            if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
                if payload.get("type").and_then(Value::as_str) == Some("turn_aborted") {
                    let detail = payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    blocks.push(RawTurnBlock::SystemEvent {
                        timestamp,
                        event_kind: "turn_aborted".to_owned(),
                        detail,
                        pre_truncated: false,
                    });
                }
            }
        }
        _ => {}
    }

    ParsedJsonlLine {
        discovered_title: None,
        blocks,
        malformed: false,
    }
}

#[allow(clippy::too_many_lines)]
fn parse_codex_response_item(
    payload: &serde_json::Map<String, Value>,
    timestamp: Option<String>,
    blocks: &mut Vec<RawTurnBlock>,
) {
    match payload.get("type").and_then(Value::as_str) {
        Some("message") => {
            let role = payload.get("role").and_then(Value::as_str).unwrap_or("");
            let model = payload
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_owned);
            match role {
                "user" => {
                    if let Some(text) = extract_codex_message_text(payload.get("content")) {
                        blocks.push(RawTurnBlock::User {
                            timestamp,
                            text,
                            pre_truncated: false,
                        });
                    }
                }
                "assistant" => {
                    if let Some(text) = extract_codex_message_text(payload.get("content")) {
                        blocks.push(RawTurnBlock::Assistant {
                            timestamp,
                            text,
                            model,
                            pre_truncated: false,
                        });
                    }
                }
                _ => {}
            }
        }
        Some("reasoning") => {
            let mut joined_summary = String::new();
            if let Some(arr) = payload.get("summary").and_then(Value::as_array) {
                for item in arr {
                    if let Some(t) = item
                        .as_object()
                        .and_then(|o| o.get("text"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        if !joined_summary.is_empty() {
                            joined_summary.push('\n');
                        }
                        joined_summary.push_str(t);
                    }
                }
            }
            let has_encrypted = payload
                .get("encrypted_content")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !joined_summary.is_empty() {
                blocks.push(RawTurnBlock::Reasoning {
                    timestamp,
                    summary_text: Some(joined_summary),
                    redacted: false,
                    pre_truncated: false,
                });
            } else if has_encrypted {
                blocks.push(RawTurnBlock::Reasoning {
                    timestamp,
                    summary_text: None,
                    redacted: true,
                    pre_truncated: false,
                });
            }
        }
        Some("function_call" | "custom_tool_call") => {
            let name = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("tool");
            let call_id = payload
                .get("call_id")
                .or_else(|| payload.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let args = payload
                .get("arguments")
                .or_else(|| payload.get("input"))
                .and_then(json_value_to_preview);
            blocks.push(RawTurnBlock::ToolCall {
                timestamp,
                tool_name: name.to_owned(),
                call_id,
                arguments_preview: args,
                pre_truncated: false,
            });
        }
        Some("function_call_output" | "custom_tool_call_output") => {
            let call_id = payload
                .get("call_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let output = payload.get("output").and_then(json_value_to_preview);
            blocks.push(RawTurnBlock::ToolResult {
                timestamp,
                tool_name: None,
                call_id,
                is_error: None,
                output_preview: output,
                pre_truncated: false,
            });
        }
        _ => {}
    }
}

fn extract_codex_message_text(content: Option<&Value>) -> Option<String> {
    match content? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Array(items) => {
            let mut out = String::new();
            for item in items {
                let Some(b) = item.as_object() else {
                    continue;
                };
                if matches!(
                    b.get("type").and_then(Value::as_str),
                    Some("input_text" | "output_text" | "text")
                ) {
                    if let Some(t) = b
                        .get("text")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(t);
                    }
                }
            }
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}
