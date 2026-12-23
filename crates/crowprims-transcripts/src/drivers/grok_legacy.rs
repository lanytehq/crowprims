//! Grok 1.x session-directory transcript reader (`grok-session-directory-v1`).
//!
//! Strict `DDR-0004` allowlist:
//! - Within `<percent_encoded_cwd>/<validated_id>/`, opens **only** `summary.json`
//!   and `chat_history.jsonl` via directory-fd-bound `AdmittedDir` resolution.
//! - Never opens `system_prompt.txt`, `prompt_context.json`, `tool_definitions.json`,
//!   `events.jsonl`, `updates.jsonl`, or lock files.
//! - Skips `type == "system"` rows and returns `transcript_unavailable` when
//!   `chat_history.jsonl` is absent.

use crate::cursor::CursorPayload;
use crate::drivers::{
    build_session_record, is_not_found_err, json_value_to_preview, sanitize_working_directory,
    scrub_optional_title,
};
use crate::fs_pinned::{AdmittedDir, DirEntryKind};
use crate::jsonl::{paginate_jsonl_file, ParsedJsonlLine};
use crate::{
    parse_rfc3339_normalized, system_time_to_rfc3339, PageReadStats, PageStop, RawTurnBlock,
    TranscriptError, TranscriptPage, TranscriptPageRequest, TranscriptRoot,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SourceKind};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use std::io::Read as _;
use std::path::Path;

const DRIVER_ID: &str = "grok-session-directory-v1";
const MAX_SUMMARY_JSON_BYTES: usize = 65_536;
const MAX_DIR_SCAN_ENTRIES: usize = 16_384;

pub(crate) fn read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
) -> Result<TranscriptPage, TranscriptError> {
    if let Some(c) = validated_cursor {
        if c.driver != DRIVER_ID {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match resolved grok-session-directory-v1 session",
            ));
        }
    }

    let Some(legacy_root) = open_grok_legacy_root(&request.root)? else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::Grok,
            session_id: request.session_id.clone(),
        });
    };
    let Some((encoded_cwd, session_dir)) =
        find_grok_session_dir(&legacy_root, &request.session_id)?
    else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::Grok,
            session_id: request.session_id.clone(),
        });
    };

    let decoded_cwd = percent_decode_str(&encoded_cwd)
        .decode_utf8()
        .ok()
        .and_then(|s| sanitize_working_directory(Some(s.as_ref())));

    let summary_path = session_dir.path().join("summary.json");
    let chat_path = session_dir.path().join("chat_history.jsonl");

    let initial_budget = request.limits.max_source_scan_bytes;
    let mut remaining_scan = initial_budget;
    let (title, summary_created, summary_updated, summary_mtime, summary_exists) =
        read_optional_summary(&session_dir, &mut remaining_scan)?;
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);

    let chat_file = match session_dir.open_regular_leaf("chat_history.jsonl") {
        Ok(f) => Some(f),
        Err(err) if is_not_found_err(&err) => None,
        Err(err) => return Err(err),
    };
    let chat_mtime = chat_file
        .as_ref()
        .and_then(|f| f.metadata().ok())
        .and_then(|m| m.modified().ok())
        .and_then(system_time_to_rfc3339);

    let (locator, source_kind, fs_updated) = if summary_exists || chat_file.is_none() {
        (&summary_path, SourceKind::Json, summary_mtime)
    } else {
        (&chat_path, SourceKind::Jsonl, chat_mtime)
    };

    let created = summary_created.map(|ts| (ts, MetadataProvenance::HarnessMetadata));
    let updated = summary_updated
        .map(|ts| (ts, MetadataProvenance::HarnessMetadata))
        .or_else(|| fs_updated.map(|ts| (ts, MetadataProvenance::FilesystemMetadata)));

    let session = build_session_record(
        DRIVER_ID,
        Harness::Grok,
        &request.session_id,
        None,
        decoded_cwd.map(|p| (p, MetadataProvenance::SourcePath)),
        created,
        updated,
        source_kind,
        locator,
        Compatibility::UnknownVersion,
    )?;

    let Some(file) = chat_file else {
        return Ok(TranscriptPage::unavailable(
            session,
            title,
            Vec::new(),
            false,
        ));
    };

    let res = paginate_jsonl_file(
        file,
        &chat_path,
        &[],
        &mut remaining_scan,
        stop,
        stats,
        session,
        title,
        &request.mode,
        validated_cursor,
        request.limits,
        |line, _| parse_grok_legacy_line(line),
    );
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);
    res
}

fn open_grok_legacy_root(root: &TranscriptRoot) -> Result<Option<AdmittedDir>, TranscriptError> {
    match root {
        TranscriptRoot::Home(home) => {
            let home_dir = match AdmittedDir::open_root(home, false) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            match home_dir.open_relative_dir(Path::new(".grok/sessions")) {
                Ok(d) => Ok(Some(d)),
                Err(err) if is_not_found_err(&err) => Ok(None),
                Err(err) => Err(err),
            }
        }
        TranscriptRoot::SourceRoot(src) => {
            let base = match AdmittedDir::open_root(src, true) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            // If `src` is `~/.grok` (has `agent-host`), step into `sessions` when present.
            match base.open_relative_dir(Path::new("agent-host")) {
                Ok(_) => match base.open_relative_dir(Path::new("sessions")) {
                    Ok(s) => Ok(Some(s)),
                    Err(err) if is_not_found_err(&err) => Ok(None),
                    Err(err) => Err(err),
                },
                Err(err) if is_not_found_err(&err) => Ok(Some(base)),
                Err(err) => Err(err),
            }
        }
    }
}

fn find_grok_session_dir(
    sessions_dir: &AdmittedDir,
    session_id: &str,
) -> Result<Option<(String, AdmittedDir)>, TranscriptError> {
    let entries = sessions_dir.read_entries(MAX_DIR_SCAN_ENTRIES)?;
    for (encoded_cwd, kind) in entries {
        if kind != DirEntryKind::Directory {
            continue;
        }
        let rel = Path::new(&encoded_cwd).join(session_id);
        match sessions_dir.open_relative_dir(&rel) {
            Ok(dir) => return Ok(Some((encoded_cwd, dir))),
            Err(err) if is_not_found_err(&err) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

#[allow(clippy::type_complexity)]
fn read_optional_summary(
    session_dir: &AdmittedDir,
    remaining_scan: &mut usize,
) -> Result<
    (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    ),
    TranscriptError,
> {
    let file = match session_dir.open_regular_leaf("summary.json") {
        Ok(f) => f,
        Err(err) if is_not_found_err(&err) => return Ok((None, None, None, None, false)),
        Err(err) => return Err(err),
    };
    let meta = file.metadata().ok();
    let mtime = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(system_time_to_rfc3339);
    let file_len = meta.map_or(u64::MAX, |m| m.len());
    let summary_path = session_dir.path().join("summary.json");
    // Bound optional `summary.json` read to a quarter of
    // `remaining_scan` (up to 64 KiB) and skip oversized summaries without
    // consuming scan budget so tight `Around`/`Tail` budgets retain room for records.
    let summary_budget = MAX_SUMMARY_JSON_BYTES.min(*remaining_scan / 4);
    if summary_budget == 0 || file_len > u64::try_from(summary_budget).unwrap_or(0) {
        return Ok((None, None, None, mtime, true));
    }
    let mut bytes = Vec::new();
    file.take((summary_budget + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| TranscriptError::Io {
            path: summary_path,
            source,
        })?;
    *remaining_scan = remaining_scan.saturating_sub(bytes.len());
    if bytes.len() > summary_budget {
        return Ok((None, None, None, mtime, true));
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok((None, None, None, mtime, true));
    };
    let title = scrub_optional_title(
        obj.get("generated_title")
            .or_else(|| obj.get("title"))
            .and_then(Value::as_str),
    );
    let created = obj
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);
    let updated = obj
        .get("updated_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);
    Ok((title, created, updated, mtime, true))
}

#[allow(clippy::too_many_lines)]
fn parse_grok_legacy_line(line: &[u8]) -> ParsedJsonlLine {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return ParsedJsonlLine {
            discovered_title: None,
            blocks: Vec::new(),
            malformed: true,
        };
    };
    let Some(kind) = obj
        .get("type")
        .or_else(|| obj.get("role"))
        .and_then(Value::as_str)
    else {
        return ParsedJsonlLine {
            discovered_title: None,
            blocks: Vec::new(),
            malformed: true,
        };
    };
    let timestamp = obj
        .get("timestamp")
        .or_else(|| obj.get("created_at"))
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);

    let mut blocks = Vec::new();
    match kind {
        "user" => {
            if let Some(text) = obj.get("content").and_then(Value::as_str) {
                blocks.push(RawTurnBlock::User {
                    timestamp,
                    text: text.to_owned(),
                    pre_truncated: false,
                });
            }
        }
        "reasoning" => {
            let summary = obj
                .get("summary")
                .or_else(|| obj.get("content"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let has_encrypted = obj
                .get("encrypted_content")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if let Some(s) = summary {
                blocks.push(RawTurnBlock::Reasoning {
                    timestamp,
                    summary_text: Some(s.to_owned()),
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
        "assistant" => {
            let model = obj
                .get("model_id")
                .or_else(|| obj.get("model"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(content) = obj
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                blocks.push(RawTurnBlock::Assistant {
                    timestamp: timestamp.clone(),
                    text: content.to_owned(),
                    model,
                    pre_truncated: false,
                });
            }
            if let Some(calls) = obj.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    let Some(c) = call.as_object() else {
                        continue;
                    };
                    let fn_obj = c.get("function").and_then(Value::as_object);
                    let name = c
                        .get("name")
                        .and_then(Value::as_str)
                        .or_else(|| fn_obj.and_then(|f| f.get("name").and_then(Value::as_str)))
                        .unwrap_or("tool");
                    let call_id = c.get("id").and_then(Value::as_str).map(str::to_owned);
                    let args = c
                        .get("arguments")
                        .or_else(|| fn_obj.and_then(|f| f.get("arguments")))
                        .and_then(json_value_to_preview);
                    blocks.push(RawTurnBlock::ToolCall {
                        timestamp: timestamp.clone(),
                        tool_name: name.to_owned(),
                        call_id,
                        arguments_preview: args,
                        pre_truncated: false,
                    });
                }
            }
        }
        "tool_result" | "tool" => {
            let call_id = obj
                .get("tool_call_id")
                .or_else(|| obj.get("call_id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let tool_name = obj
                .get("tool_name")
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let is_error = obj.get("is_error").and_then(Value::as_bool);
            let output = obj
                .get("content")
                .or_else(|| obj.get("output"))
                .and_then(json_value_to_preview);
            blocks.push(RawTurnBlock::ToolResult {
                timestamp,
                tool_name,
                call_id,
                is_error,
                output_preview: output,
                pre_truncated: false,
            });
        }
        _ => {}
    }

    ParsedJsonlLine {
        discovered_title: None,
        blocks,
        malformed: false,
    }
}
