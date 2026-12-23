//! Claude Code `JSONL` transcript reader (`claude-code-jsonl-v1`).
//!
//! Strict `DDR-0004` allowlist:
//! - Opens **only** `<encoded_cwd>/<validated_id>.jsonl` directly under
//!   `.claude/projects/`, excluding `**/subagents/**` and all files outside
//!   `projects/<slug>/<validated_id>.jsonl`, using a single handle-bound file open
//!   for both header metadata probing and pagination.

use crate::cursor::CursorPayload;
use crate::drivers::{
    build_session_record, is_not_found_err, json_value_to_preview, sanitize_harness_version,
    sanitize_working_directory, scrub_optional_title,
};
use crate::fs_pinned::{AdmittedDir, DirEntryKind};
use crate::jsonl::{paginate_jsonl_file, ParsedJsonlLine};
use crate::{
    parse_rfc3339_normalized, system_time_to_rfc3339, PageMode, PageReadStats, PageStop,
    RawTurnBlock, TranscriptError, TranscriptPage, TranscriptPageRequest, TranscriptRoot,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SourceKind};
use serde_json::Value;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

const DRIVER_ID: &str = "claude-code-jsonl-v1";
const MAX_HEADER_PROBE_BYTES: usize = 65_536;
const MAX_PROJECT_DIR_SCAN_ENTRIES: usize = 16_384;

#[derive(Default)]
struct ClaudeHeaderMeta {
    title: Option<String>,
    cwd: Option<PathBuf>,
    version: Option<String>,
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
                "cursor driver does not match claude-code-jsonl-v1",
            ));
        }
    }

    let Some(projects_dir) = open_claude_projects_dir(&request.root)? else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::ClaudeCode,
            session_id: request.session_id.clone(),
        });
    };
    let Some((mut file, transcript_path)) =
        find_and_open_claude_transcript(&projects_dir, &request.session_id)?
    else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::ClaudeCode,
            session_id: request.session_id.clone(),
        });
    };

    let initial_budget = request.limits.max_source_scan_bytes;
    let mut remaining_scan = initial_budget;
    let is_unanchored_forward = matches!(request.mode, PageMode::Forward { after_cursor: None });
    let (header, prefetched_head) = probe_claude_header(
        &mut file,
        &transcript_path,
        is_unanchored_forward,
        &mut remaining_scan,
    )?;
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);
    let fs_updated = file
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(system_time_to_rfc3339);
    let compatibility = match header.version.as_deref() {
        Some(_) => Compatibility::UntestedVersion,
        None => Compatibility::UnknownVersion,
    };
    let session = build_session_record(
        DRIVER_ID,
        Harness::ClaudeCode,
        &request.session_id,
        header.version,
        header.cwd.map(|p| (p, MetadataProvenance::HarnessMetadata)),
        header
            .created_at
            .map(|ts| (ts, MetadataProvenance::HarnessMetadata)),
        fs_updated.map(|ts| (ts, MetadataProvenance::FilesystemMetadata)),
        SourceKind::Jsonl,
        &transcript_path,
        compatibility,
    )?;

    let res = paginate_jsonl_file(
        file,
        &transcript_path,
        &prefetched_head,
        &mut remaining_scan,
        stop,
        stats,
        session,
        header.title,
        &request.mode,
        validated_cursor,
        request.limits,
        |line, _| parse_claude_line(line),
    );
    stats.scanned_source_bytes = initial_budget.saturating_sub(remaining_scan);
    res
}

fn open_claude_projects_dir(root: &TranscriptRoot) -> Result<Option<AdmittedDir>, TranscriptError> {
    match root {
        TranscriptRoot::Home(home) => {
            let home_dir = match AdmittedDir::open_root(home, false) {
                Ok(d) => d,
                Err(err) if is_not_found_err(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            match home_dir.open_relative_dir(Path::new(".claude/projects")) {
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

fn find_and_open_claude_transcript(
    projects_dir: &AdmittedDir,
    session_id: &str,
) -> Result<Option<(File, PathBuf)>, TranscriptError> {
    let leaf_name = format!("{session_id}.jsonl");
    let entries = projects_dir.read_entries(MAX_PROJECT_DIR_SCAN_ENTRIES)?;
    for (slug, kind) in entries {
        if kind != DirEntryKind::Directory || slug == "subagents" {
            continue;
        }
        let slug_dir = projects_dir.open_relative_dir(Path::new(&slug))?;
        match slug_dir.open_regular_leaf(&leaf_name) {
            Ok(file) => return Ok(Some((file, slug_dir.path().join(&leaf_name)))),
            Err(err) if is_not_found_err(&err) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

fn probe_claude_header(
    file: &mut File,
    path: &Path,
    is_unanchored_forward: bool,
    remaining_scan: &mut usize,
) -> Result<(ClaudeHeaderMeta, Vec<u8>), TranscriptError> {
    // Bound header probing strictly by `remaining_scan` (reserving at least
    // 3/4 of small budgets for Tail/Around/After while allowing unanchored Forward
    // to stream and reuse the prefetched prefix directly without re-reading).
    let probe_cap = if is_unanchored_forward {
        MAX_HEADER_PROBE_BYTES.min(*remaining_scan)
    } else {
        MAX_HEADER_PROBE_BYTES
            .min(*remaining_scan / 4)
            .max(256.min(*remaining_scan))
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|source| TranscriptError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let mut newlines = 0_usize;
    while buf.len() < probe_cap {
        let want = tmp.len().min(probe_cap - buf.len());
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
        for b in &tmp[..n] {
            if *b == b'\n' {
                newlines += 1;
            }
        }
        buf.extend_from_slice(&tmp[..n]);
        if newlines >= 16 {
            break;
        }
    }
    let mut meta = ClaudeHeaderMeta::default();
    let has_trailing_nl = buf.ends_with(b"\n");
    let lines: Vec<&[u8]> = buf.split(|b| *b == b'\n').collect();
    let complete_count = if has_trailing_nl {
        lines.len()
    } else {
        lines.len().saturating_sub(1)
    };
    // Parse complete lines (or single EOF line when probe didn't hit probe_cap).
    let limit = if buf.len() < probe_cap {
        lines.len()
    } else {
        complete_count
    };
    for raw_line in lines.into_iter().take(limit.min(16)) {
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) else {
            continue;
        };
        if meta.title.is_none() && obj.get("type").and_then(Value::as_str) == Some("ai-title") {
            meta.title = scrub_optional_title(obj.get("aiTitle").and_then(Value::as_str));
        }
        if meta.cwd.is_none() {
            meta.cwd = sanitize_working_directory(obj.get("cwd").and_then(Value::as_str));
        }
        if meta.version.is_none() {
            meta.version = sanitize_harness_version(obj.get("version").and_then(Value::as_str));
        }
        if meta.created_at.is_none() {
            meta.created_at = obj
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_normalized);
        }
    }
    Ok((meta, buf))
}

#[allow(clippy::too_many_lines)]
fn parse_claude_line(line: &[u8]) -> ParsedJsonlLine {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return ParsedJsonlLine {
            discovered_title: None,
            blocks: Vec::new(),
            malformed: true,
        };
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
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
    let mut discovered_title = None;
    let mut blocks = Vec::new();

    match kind {
        "ai-title" => {
            discovered_title = scrub_optional_title(obj.get("aiTitle").and_then(Value::as_str));
        }
        "user" => {
            let content = obj
                .get("message")
                .and_then(Value::as_object)
                .and_then(|m| m.get("content"))
                .or_else(|| obj.get("content"));
            match content {
                Some(Value::String(s)) => {
                    blocks.push(RawTurnBlock::User {
                        timestamp,
                        text: s.clone(),
                        pre_truncated: false,
                    });
                }
                Some(Value::Array(items)) => {
                    for item in items {
                        let Some(b) = item.as_object() else {
                            continue;
                        };
                        match b.get("type").and_then(Value::as_str) {
                            Some("text") => {
                                if let Some(t) = b.get("text").and_then(Value::as_str) {
                                    blocks.push(RawTurnBlock::User {
                                        timestamp: timestamp.clone(),
                                        text: t.to_owned(),
                                        pre_truncated: false,
                                    });
                                }
                            }
                            Some("tool_result") => {
                                let call_id = b
                                    .get("tool_use_id")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                let is_error = b.get("is_error").and_then(Value::as_bool);
                                let output =
                                    b.get("content").and_then(claude_tool_result_content_str);
                                blocks.push(RawTurnBlock::ToolResult {
                                    timestamp: timestamp.clone(),
                                    tool_name: None,
                                    call_id,
                                    is_error,
                                    output_preview: output,
                                    pre_truncated: false,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        "assistant" => {
            let msg = obj.get("message").and_then(Value::as_object);
            let model = msg
                .and_then(|m| m.get("model"))
                .or_else(|| obj.get("model"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let content = msg
                .and_then(|m| m.get("content"))
                .or_else(|| obj.get("content"));
            match content {
                Some(Value::String(s)) if !s.is_empty() => {
                    blocks.push(RawTurnBlock::Assistant {
                        timestamp,
                        text: s.clone(),
                        model,
                        pre_truncated: false,
                    });
                }
                Some(Value::Array(items)) => {
                    for item in items {
                        let Some(b) = item.as_object() else {
                            continue;
                        };
                        match b.get("type").and_then(Value::as_str) {
                            Some("thinking") => {
                                let thinking = b
                                    .get("thinking")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty());
                                let has_sig = b
                                    .get("signature")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| !s.is_empty());
                                if let Some(t) = thinking {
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
                            Some("redacted_thinking") => {
                                blocks.push(RawTurnBlock::Reasoning {
                                    timestamp: timestamp.clone(),
                                    summary_text: None,
                                    redacted: true,
                                    pre_truncated: false,
                                });
                            }
                            Some("text") => {
                                if let Some(t) = b
                                    .get("text")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                {
                                    blocks.push(RawTurnBlock::Assistant {
                                        timestamp: timestamp.clone(),
                                        text: t.to_owned(),
                                        model: model.clone(),
                                        pre_truncated: false,
                                    });
                                }
                            }
                            Some("tool_use") => {
                                let name = b.get("name").and_then(Value::as_str).unwrap_or("tool");
                                let call_id =
                                    b.get("id").and_then(Value::as_str).map(str::to_owned);
                                let args = b.get("input").and_then(json_value_to_preview);
                                blocks.push(RawTurnBlock::ToolCall {
                                    timestamp: timestamp.clone(),
                                    tool_name: name.to_owned(),
                                    call_id,
                                    arguments_preview: args,
                                    pre_truncated: false,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }

    ParsedJsonlLine {
        discovered_title,
        blocks,
        malformed: false,
    }
}

fn claude_tool_result_content_str(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Array(items) => {
            let mut joined = String::new();
            for item in items {
                if let Some(t) = item
                    .as_object()
                    .and_then(|o| o.get("text"))
                    .and_then(Value::as_str)
                {
                    if !joined.is_empty() {
                        joined.push('\n');
                    }
                    joined.push_str(t);
                }
            }
            if joined.is_empty() {
                serde_json::to_string(val).ok()
            } else {
                Some(joined)
            }
        }
        other => serde_json::to_string(other).ok(),
    }
}
