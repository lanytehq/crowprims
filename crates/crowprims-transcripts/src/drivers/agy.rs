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
use crate::jsonl::{paginate_jsonl_file, ParsedJsonlLine};
use crate::{
    parse_rfc3339_normalized, system_time_to_rfc3339, RawTurnBlock, TranscriptError,
    TranscriptPage, TranscriptPageRequest, TranscriptRoot,
};
use crowprims_sessions::{Compatibility, Harness, MetadataProvenance, SourceKind};
use percent_encoding::percent_decode_str;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use std::path::{Path, PathBuf};

const DRIVER_ID: &str = "agy-sqlite-v1";
const MAX_SUMMARY_FIELD_BYTES: i64 = 65_536;
type AgySummaryRow = (
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    i64,
    String,
);

struct AgySummaryMeta {
    title: Option<String>,
    working_directory: Option<PathBuf>,
    updated_at: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
) -> Result<TranscriptPage, TranscriptError> {
    if let Some(c) = validated_cursor {
        if c.driver != DRIVER_ID {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match agy-sqlite-v1",
            ));
        }
    }

    let Some(store_dir) = open_agy_store_dir(&request.root)? else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::Agy,
            session_id: request.session_id.clone(),
        });
    };
    let summaries_db_path = store_dir.path().join("conversation_summaries.db");
    let Some(meta) = lookup_top_level_summary(
        &store_dir,
        &request.session_id,
        request.limits.max_source_scan_bytes,
    )?
    else {
        return Err(TranscriptError::SessionNotFound {
            harness: Harness::Agy,
            session_id: request.session_id.clone(),
        });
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

    let transcript_path = logs_dir.path().join("transcript.jsonl");
    paginate_jsonl_file(
        file,
        &transcript_path,
        &[],
        request.limits.max_source_scan_bytes,
        session_with_fs_time,
        meta.title,
        &request.mode,
        validated_cursor,
        request.limits,
        |line, _| parse_agy_transcript_line(line),
    )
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

fn lookup_top_level_summary(
    store_dir: &AdmittedDir,
    session_id: &str,
    max_source_scan_bytes: usize,
) -> Result<Option<AgySummaryMeta>, TranscriptError> {
    if !store_dir.check_optional_regular_leaf("conversation_summaries.db")? {
        return Ok(None);
    }
    let summaries_db = store_dir.path().join("conversation_summaries.db");
    let mut conn = store_dir.open_sqlite_leaf_250ms("conversation_summaries.db")?;
    conn.install_scan_budget(max_source_scan_bytes);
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

    let row: Option<AgySummaryRow> = conn
        .query_row(
            "SELECT substr(CAST(title AS TEXT), 1, ?1), \
                    substr(CAST(workspace_uris AS TEXT), 1, ?1), \
                    substr(CAST(last_modified_time AS TEXT), 1, 128), \
                    typeof(nesting_depth), \
                    CASE WHEN typeof(nesting_depth) = 'integer' THEN nesting_depth ELSE -1 END, \
                    substr(CAST(COALESCE(parent_conversation_id, '') AS TEXT), 1, 512) \
             FROM conversation_summaries \
             WHERE conversation_id = ?2 \
             LIMIT 1",
            params![MAX_SUMMARY_FIELD_BYTES, session_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(|source| TranscriptError::Sqlite {
            path: summaries_db,
            source,
        })?;
    drop(conn);

    let Some((raw_title, raw_workspaces, raw_modified, depth_type, nesting_depth, parent_id)) = row
    else {
        return Ok(None);
    };
    let is_top_level_depth =
        depth_type == "null" || (depth_type == "integer" && nesting_depth == 0);
    if !is_top_level_depth || !parent_id.trim().is_empty() {
        return Ok(None);
    }
    let working_directory = raw_workspaces
        .as_deref()
        .and_then(parse_first_workspace_uri);
    let updated_at = raw_modified.as_deref().and_then(parse_rfc3339_normalized);
    Ok(Some(AgySummaryMeta {
        title: scrub_optional_title(raw_title.as_deref()),
        working_directory,
        updated_at,
    }))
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
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_normalized);
    let mut blocks = Vec::new();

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
            if let Some(calls) = obj.get("tool_calls").and_then(Value::as_array) {
                let tc_trunc = has_truncated_field(&obj, "tool_calls");
                for call in calls {
                    if let Some(call_obj) = call.as_object() {
                        let name = call_obj
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("tool");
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
        }
        "GENERIC" => {
            let status_err = obj.get("status").and_then(Value::as_str).is_some_and(|st| {
                st.eq_ignore_ascii_case("error") || st.eq_ignore_ascii_case("failed")
            });
            let has_error_field = obj.get("error").is_some_and(|v| !v.is_null());
            let non_zero_exit = obj
                .get("exit_code")
                .and_then(Value::as_i64)
                .is_some_and(|c| c != 0);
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
                .map(str::to_owned);
            let call_id = obj
                .get("call_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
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
    }
}
