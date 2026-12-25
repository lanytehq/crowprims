//! Per-harness allowlisted transcript readers (`DDR-0004`).

pub(crate) mod agy;
pub(crate) mod claude;
pub(crate) mod codex;
pub(crate) mod grok_legacy;
pub(crate) mod grok_sqlite;
pub(crate) mod opencode;

use crate::cursor::CursorPayload;
use crate::scrub::{clamp_optional_identifier, scrub_display_text};
use crate::{
    PageReadStats, PageStop, TranscriptError, TranscriptPage, TranscriptPageRequest,
    MAX_TITLE_SCALARS,
};
use crowprims_sessions::{
    Compatibility, Harness, MetadataProvenance, SessionProvenance, SessionRecord, SessionSource,
    SourceKind, MAX_PATH_CHARS, MAX_VERSION_CHARS, SESSION_RECORD_CONTRACT,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(crate) fn is_not_found_err(err: &TranscriptError) -> bool {
    matches!(
        err,
        TranscriptError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound
    )
}

pub(crate) fn scrub_optional_title(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    let clean = scrub_display_text(s, MAX_TITLE_SCALARS);
    (!clean.is_empty()).then_some(clean)
}

pub(crate) fn sanitize_working_directory(raw: Option<&str>) -> Option<PathBuf> {
    let val = raw?.trim();
    if val.is_empty() || val.chars().count() > MAX_PATH_CHARS || val.chars().any(char::is_control) {
        return None;
    }
    Some(PathBuf::from(val))
}

pub(crate) fn sanitize_harness_version(raw: Option<&str>) -> Option<String> {
    clamp_optional_identifier(
        raw.filter(|v| !v.chars().any(char::is_control)),
        MAX_VERSION_CHARS,
    )
}

pub(crate) fn validate_locator_path(path: &Path) -> Result<PathBuf, TranscriptError> {
    let Some(s) = path.to_str() else {
        return Err(TranscriptError::InvalidRequest(
            "resolved source locator is not valid UTF-8",
        ));
    };
    if s.is_empty() || s.chars().count() > MAX_PATH_CHARS || s.chars().any(char::is_control) {
        return Err(TranscriptError::InvalidRequest(
            "resolved source locator violates session-record path constraints",
        ));
    }
    Ok(path.to_path_buf())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_record(
    driver: &'static str,
    harness: Harness,
    session_id: &str,
    harness_version: Option<String>,
    working_directory: Option<(PathBuf, MetadataProvenance)>,
    created_at: Option<(String, MetadataProvenance)>,
    updated_at: Option<(String, MetadataProvenance)>,
    source_kind: SourceKind,
    locator: &Path,
    compatibility: Compatibility,
) -> Result<SessionRecord, TranscriptError> {
    let locator_buf = validate_locator_path(locator)?;
    let (wd_val, wd_prov) = match working_directory {
        Some((p, prov))
            if p.to_str().is_some_and(|s| {
                !s.is_empty()
                    && s.chars().count() <= MAX_PATH_CHARS
                    && !s.chars().any(char::is_control)
            }) =>
        {
            (Some(p), Some(prov))
        }
        _ => (None, None),
    };
    let (created_val, created_prov) = match created_at {
        Some((ts, prov)) => (Some(ts), Some(prov)),
        None => (None, None),
    };
    let (updated_val, updated_prov) = match updated_at {
        Some((ts, prov)) => (Some(ts), Some(prov)),
        None => (None, None),
    };
    Ok(SessionRecord {
        contract: SESSION_RECORD_CONTRACT,
        driver,
        harness,
        session_id: session_id.to_owned(),
        harness_version,
        working_directory: wd_val,
        created_at: created_val,
        updated_at: updated_val,
        provenance: SessionProvenance {
            working_directory: wd_prov,
            created_at: created_prov,
            updated_at: updated_prov,
        },
        source: SessionSource {
            kind: source_kind,
            locator: locator_buf,
        },
        compatibility,
        observed_live: false,
        pid: None,
    })
}

pub(crate) fn json_value_to_preview(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => serde_json::to_string(other).ok(),
    }
}

pub(crate) fn dispatch_read_page(
    request: &TranscriptPageRequest,
    validated_cursor: Option<&CursorPayload>,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
    agy_batch: Option<&agy::AgySummaryBatch>,
) -> Result<TranscriptPage, TranscriptError> {
    match request.harness {
        Harness::Agy => agy::read_page(request, validated_cursor, stop, stats, agy_batch),
        Harness::OpenCode => opencode::read_page(request, validated_cursor, stop, stats),
        Harness::Grok => {
            if let Some(page) = grok_sqlite::try_read_page(request, validated_cursor, stop, stats)?
            {
                return Ok(page);
            }
            grok_legacy::read_page(request, validated_cursor, stop, stats)
        }
        Harness::ClaudeCode => claude::read_page(request, validated_cursor, stop, stats),
        Harness::Codex => codex::read_page(request, validated_cursor, stop, stats),
    }
}
