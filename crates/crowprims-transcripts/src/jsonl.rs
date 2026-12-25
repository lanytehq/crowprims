//! Bounded `64 KiB` chunked forward, `Around`, and `Tail` backward `JSONL` engine
//! with unified end-to-end `remaining_scan` byte accounting.

use crate::cursor::{encode_cursor, sha256_hex, CursorAnchor, CursorPayload};
use crate::scrub::clamp_optional_identifier;
use crate::{
    encode_seq, estimate_item_json_bytes, materialize_raw_block, now_rfc3339, push_warning,
    PageMode, PageReadStats, PageStop, RawTurnBlock, TranscriptError, TranscriptItem,
    TranscriptLimits, TranscriptPage, TranscriptStatus, TranscriptWarning, TranscriptWarningCode,
    MAX_PRIMARY_POS, MAX_SUB_ITEMS_PER_RECORD, SESSION_TRANSCRIPT_PAGE_CONTRACT,
};
use crowprims_sessions::SessionRecord;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

const CHUNK_BYTES: usize = 65_536;
/// Maximum in-memory buffer for a single `JSONL` line (`8 MiB`). Lines exceeding
/// this cap are drained in `64 KiB` chunks without further heap allocation and
/// skipped with `malformed_item_skipped`.
const MAX_JSONL_LINE_BUFFER_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub(crate) enum JsonlToolPairing {
    #[default]
    None,
    OfferToolCalls(Vec<String>),
    ConsumeNextToolCall,
    Reset,
}

#[derive(Default)]
pub(crate) struct ParsedJsonlLine {
    pub(crate) discovered_title: Option<String>,
    pub(crate) blocks: Vec<RawTurnBlock>,
    pub(crate) malformed: bool,
    pub(crate) tool_pairing: JsonlToolPairing,
}

struct LinePairingEvent {
    line_offset: u64,
    pairing: JsonlToolPairing,
}

fn apply_forward_tool_pairing(
    pending_tools: &mut VecDeque<String>,
    pairing: JsonlToolPairing,
    blocks: &mut [RawTurnBlock],
) {
    match pairing {
        JsonlToolPairing::None => {}
        JsonlToolPairing::Reset => pending_tools.clear(),
        JsonlToolPairing::OfferToolCalls(names) => {
            pending_tools.clear();
            pending_tools.extend(names);
        }
        JsonlToolPairing::ConsumeNextToolCall => {
            if let Some(inherited) = pending_tools.pop_front() {
                for block in blocks {
                    if let RawTurnBlock::ToolResult { tool_name, .. } = block {
                        if tool_name.is_none() {
                            *tool_name = Some(inherited);
                        }
                        break;
                    }
                }
            }
        }
    }
}

fn apply_chronological_pairing_to_items(
    mut events: Vec<LinePairingEvent>,
    items: &mut [EmittedJsonlItem],
) {
    if events.is_empty() || items.is_empty() {
        return;
    }
    events.sort_by_key(|ev| ev.line_offset);
    let mut pending_tools: VecDeque<String> = VecDeque::new();
    let mut assigned_by_line: HashMap<u64, String> = HashMap::new();
    let mut last_offset: Option<u64> = None;
    for ev in events {
        if last_offset == Some(ev.line_offset) {
            continue;
        }
        last_offset = Some(ev.line_offset);
        match ev.pairing {
            JsonlToolPairing::None => {}
            JsonlToolPairing::Reset => pending_tools.clear(),
            JsonlToolPairing::OfferToolCalls(names) => {
                pending_tools.clear();
                pending_tools.extend(names);
            }
            JsonlToolPairing::ConsumeNextToolCall => {
                if let Some(inherited) = pending_tools.pop_front() {
                    if let Some(clamped) = clamp_optional_identifier(Some(&inherited), 256) {
                        assigned_by_line.insert(ev.line_offset, clamped);
                    }
                }
            }
        }
    }
    if assigned_by_line.is_empty() {
        return;
    }
    for entry in items {
        if let TranscriptItem::ToolResult { tool_name, .. } = &mut entry.item {
            if tool_name.is_none() {
                if let Some(inherited) = assigned_by_line.get(&entry.line_offset) {
                    *tool_name = Some(inherited.clone());
                }
            }
        }
    }
}

enum BackwardSeedOutcome {
    Complete,
    StoppedByCaller,
    BudgetClipped,
}

fn assemble_backward_line(
    head_piece: &[u8],
    carry_pieces_rev: &[Vec<u8>],
    carry_total_len: usize,
    carry_overflowed: bool,
) -> Option<Vec<u8>> {
    if carry_overflowed {
        return None;
    }
    let total = head_piece.len().saturating_add(carry_total_len);
    if total > MAX_JSONL_LINE_BUFFER_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(head_piece);
    for piece in carry_pieces_rev.iter().rev() {
        out.extend_from_slice(piece);
    }
    Some(out)
}

/// Lazily recover FIFO tool-call names across a `Forward` / `After` cursor
/// boundary strictly when the first non-whitespace line at `start_offset > 0`
/// is a `ConsumeNextToolCall` record. Walks backward in `4 KiB` slices up to
/// half of `remaining_scan` (reusing `effective_head` for free when overlapping,
/// assembling multi-chunk lines in `O(N)` linear time, and polling `stop` per
/// slice) until hitting the nearest non-whitespace non-`ConsumeNextToolCall`
/// line: if that line is `OfferToolCalls(names)`, drops the intermediate
/// consumed count and seeds `pending_tools`; if the backward allowance runs out
/// before reaching byte `0` or a resolving boundary, returns
/// `BackwardSeedOutcome::BudgetClipped`.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn seed_resumed_tool_pairing_backward<F>(
    file: &mut File,
    path: &Path,
    effective_head: &[u8],
    remaining_scan: &mut usize,
    stop: Option<&PageStop<'_>>,
    start_offset: u64,
    pending_tools: &mut VecDeque<String>,
    parse_line: &mut F,
) -> Result<BackwardSeedOutcome, TranscriptError>
where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    const BACKWARD_PAIRING_STEP: usize = 4_096;

    if start_offset == 0 {
        return Ok(BackwardSeedOutcome::Complete);
    }
    let head_end = u64::try_from(effective_head.len()).unwrap_or(0);
    let max_backward_charge = (*remaining_scan) / 2;
    let mut backward_allowance = max_backward_charge;
    let uncached_before = start_offset.saturating_sub(head_end);
    let allow_u64 = u64::try_from(backward_allowance).unwrap_or(u64::MAX);
    let scan_floor = if uncached_before <= allow_u64 {
        0_u64
    } else if backward_allowance <= 1 {
        start_offset
    } else {
        start_offset.saturating_sub(allow_u64 - 1)
    };

    let mut pos = start_offset;
    let mut carry_pieces_rev: Vec<Vec<u8>> = Vec::new();
    let mut carry_total_len: usize = 0;
    let mut carry_overflowed = false;
    let mut carry_has_line = false;
    let mut prior_consumed: usize = 0;

    let eval_prev_line = |raw_opt: Option<&[u8]>,
                          line_off: u64,
                          consumed: &mut usize,
                          out_queue: &mut VecDeque<String>,
                          parser: &mut F|
     -> bool {
        let Some(raw) = raw_opt else {
            return true; // overflowed line resets pairing -> stop
        };
        let trimmed = trim_cr(raw);
        if trimmed.iter().all(u8::is_ascii_whitespace) {
            return false; // ignore blank line, keep scanning backward
        }
        let parsed = parser(trimmed, line_off);
        if parsed.malformed {
            return true;
        }
        match parsed.tool_pairing {
            JsonlToolPairing::ConsumeNextToolCall => {
                *consumed = consumed.saturating_add(1);
                false
            }
            JsonlToolPairing::OfferToolCalls(names) => {
                out_queue.clear();
                out_queue.extend(names.into_iter().skip(*consumed));
                true
            }
            JsonlToolPairing::Reset | JsonlToolPairing::None => true,
        }
    };

    while pos > scan_floor {
        if stop.is_some_and(PageStop::should_stop) {
            return Ok(BackwardSeedOutcome::StoppedByCaller);
        }
        let slice_len = u64::try_from(BACKWARD_PAIRING_STEP)
            .unwrap_or(4_096)
            .min(pos - scan_floor);
        let chunk_start = pos - slice_len;
        let slice_usize = usize::try_from(slice_len).unwrap_or(0);
        let before_allowance = backward_allowance;
        let Some(buf) = read_exact_range_budgeted(
            file,
            path,
            effective_head,
            chunk_start,
            slice_usize,
            &mut backward_allowance,
        )?
        else {
            *remaining_scan = remaining_scan.saturating_sub(before_allowance);
            return Ok(BackwardSeedOutcome::BudgetClipped);
        };
        *remaining_scan = remaining_scan.saturating_sub(before_allowance - backward_allowance);

        let mut seg_end = slice_usize;
        for idx in (0..slice_usize).rev() {
            if buf[idx] == b'\n' {
                if seg_end == slice_usize {
                    if carry_has_line {
                        let head_piece = &buf[idx + 1..slice_usize];
                        let lstart = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                        let complete = assemble_backward_line(
                            head_piece,
                            &carry_pieces_rev,
                            carry_total_len,
                            carry_overflowed,
                        );
                        if eval_prev_line(
                            complete.as_deref(),
                            lstart,
                            &mut prior_consumed,
                            pending_tools,
                            parse_line,
                        ) {
                            return Ok(BackwardSeedOutcome::Complete);
                        }
                    }
                    carry_pieces_rev.clear();
                    carry_total_len = 0;
                    carry_overflowed = false;
                } else {
                    let lstart = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                    let slice = &buf[idx + 1..seg_end];
                    let line_opt = (slice.len() <= MAX_JSONL_LINE_BUFFER_BYTES).then_some(slice);
                    if eval_prev_line(
                        line_opt,
                        lstart,
                        &mut prior_consumed,
                        pending_tools,
                        parse_line,
                    ) {
                        return Ok(BackwardSeedOutcome::Complete);
                    }
                }
                seg_end = idx;
                carry_has_line = true;
            }
        }

        let prefix = &buf[..seg_end];
        if seg_end == slice_usize {
            if pos == start_offset {
                carry_has_line = true;
            }
            if !carry_overflowed && !prefix.is_empty() {
                if carry_total_len.saturating_add(prefix.len()) <= MAX_JSONL_LINE_BUFFER_BYTES {
                    carry_total_len += prefix.len();
                    carry_pieces_rev.push(prefix.to_vec());
                } else {
                    carry_pieces_rev.clear();
                    carry_total_len = 0;
                    carry_overflowed = true;
                }
            }
        } else {
            carry_has_line = true;
            carry_pieces_rev.clear();
            carry_total_len = 0;
            if prefix.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                if !prefix.is_empty() {
                    carry_total_len = prefix.len();
                    carry_pieces_rev.push(prefix.to_vec());
                }
                carry_overflowed = false;
            } else {
                carry_overflowed = true;
            }
        }
        pos = chunk_start;
    }

    if pos == scan_floor && carry_has_line {
        let floor_is_line_start = if scan_floor == 0 {
            true
        } else {
            let before_allowance = backward_allowance;
            if let Some(prev) = read_exact_range_budgeted(
                file,
                path,
                effective_head,
                scan_floor - 1,
                1,
                &mut backward_allowance,
            )? {
                *remaining_scan =
                    remaining_scan.saturating_sub(before_allowance - backward_allowance);
                prev[0] == b'\n'
            } else {
                false
            }
        };
        if floor_is_line_start {
            let complete =
                assemble_backward_line(&[], &carry_pieces_rev, carry_total_len, carry_overflowed);
            if eval_prev_line(
                complete.as_deref(),
                scan_floor,
                &mut prior_consumed,
                pending_tools,
                parse_line,
            ) {
                return Ok(BackwardSeedOutcome::Complete);
            }
            if scan_floor == 0 {
                return Ok(BackwardSeedOutcome::Complete);
            }
        }
    }
    if scan_floor > 0 {
        Ok(BackwardSeedOutcome::BudgetClipped)
    } else {
        Ok(BackwardSeedOutcome::Complete)
    }
}

#[derive(Clone)]
struct EmittedJsonlItem {
    item: TranscriptItem,
    line_offset: u64,
    next_line_offset: u64,
    sub_ordinal: u16,
    has_more_on_same_line: bool,
    terminated_by_newline: bool,
    /// Up to `256` raw trailing bytes of this line ending at `next_line_offset`
    /// (including `b'\n'` when `terminated_by_newline` is true), shared across
    /// sub-items on the same line so cursor minting requires zero disk reads.
    line_window_tail: Arc<[u8]>,
}

struct FileHeaderDigest {
    len: u16,
    sha256: String,
}

fn build_line_window_tail(raw_line: &[u8], terminated_by_newline: bool) -> Arc<[u8]> {
    let total = raw_line.len() + usize::from(terminated_by_newline);
    let keep = total.min(256);
    let mut v = Vec::with_capacity(keep);
    if terminated_by_newline {
        let from_line = keep.saturating_sub(1);
        let start = raw_line.len().saturating_sub(from_line);
        v.extend_from_slice(&raw_line[start..]);
        if keep > 0 {
            v.push(b'\n');
        }
    } else {
        let start = raw_line.len().saturating_sub(keep);
        v.extend_from_slice(&raw_line[start..]);
    }
    Arc::from(v)
}

fn read_exact_range_raw(
    file: &mut File,
    path: &Path,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, TranscriptError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|source| TranscriptError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut buf = vec![0_u8; len];
    let mut filled = 0_usize;
    while filled < len {
        let n = file
            .read(&mut buf[filled..])
            .map_err(|source| TranscriptError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            return Err(TranscriptError::SourceChangedDuringRead {
                path: path.to_path_buf(),
            });
        }
        filled += n;
    }
    Ok(buf)
}

/// Read `[offset .. offset + len)` reusing any overlapping prefix already in
/// `prefetched_head` (`[0 .. prefetched_head.len())`) without re-reading or
/// double-charging, and charging any uncached disk bytes against `remaining_scan`.
/// Returns `Ok(None)` when `remaining_scan` cannot cover the uncached bytes.
fn read_exact_range_budgeted(
    file: &mut File,
    path: &Path,
    prefetched_head: &[u8],
    offset: u64,
    len: usize,
    remaining_scan: &mut usize,
) -> Result<Option<Vec<u8>>, TranscriptError> {
    if len == 0 {
        return Ok(Some(Vec::new()));
    }
    let head_len_u64 = u64::try_from(prefetched_head.len()).unwrap_or(0);
    let end = offset.saturating_add(u64::try_from(len).unwrap_or(0));

    if end <= head_len_u64 {
        let s = usize::try_from(offset).unwrap_or(0);
        let e = s + len;
        return Ok(Some(prefetched_head[s..e].to_vec()));
    }

    if offset < head_len_u64 {
        let s = usize::try_from(offset).unwrap_or(0);
        let cached_part = &prefetched_head[s..];
        let uncached_len = len - cached_part.len();
        if uncached_len > *remaining_scan {
            return Ok(None);
        }
        *remaining_scan -= uncached_len;
        let tail = read_exact_range_raw(file, path, head_len_u64, uncached_len)?;
        let mut combined = Vec::with_capacity(len);
        combined.extend_from_slice(cached_part);
        combined.extend_from_slice(&tail);
        return Ok(Some(combined));
    }

    if len > *remaining_scan {
        return Ok(None);
    }
    *remaining_scan -= len;
    let bytes = read_exact_range_raw(file, path, offset, len)?;
    Ok(Some(bytes))
}

fn empty_budget_exceeded_page(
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

fn mint_jsonl_cursor(
    driver: &'static str,
    session_id: &str,
    header: &FileHeaderDigest,
    last: &EmittedJsonlItem,
) -> Result<String, TranscriptError> {
    let resume_same_line = last.has_more_on_same_line || !last.terminated_by_newline;
    let win_bytes: &[u8] = &last.line_window_tail;
    let payload = CursorPayload {
        v: 0,
        driver: driver.to_owned(),
        session_id_sha256: sha256_hex(session_id.as_bytes()),
        seq: last.item.seq(),
        sub_item_ordinal: last.sub_ordinal,
        anchor: CursorAnchor::Jsonl {
            line_offset: last.line_offset,
            next_line_offset: last.next_line_offset,
            resume_same_line,
            header_len: header.len,
            header_sha256: header.sha256.clone(),
            window_len: u16::try_from(win_bytes.len()).unwrap_or(256),
            window_sha256: sha256_hex(win_bytes),
        },
    };
    encode_cursor(&payload)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn paginate_jsonl_file<F>(
    mut file: File,
    path: &Path,
    prefetched_head: &[u8],
    remaining_scan: &mut usize,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
    session: SessionRecord,
    initial_title: Option<String>,
    mode: &PageMode,
    validated_cursor: Option<&CursorPayload>,
    limits: TranscriptLimits,
    mut parse_line: F,
) -> Result<TranscriptPage, TranscriptError>
where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    let eof = file
        .metadata()
        .map_err(|source| TranscriptError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    let driver = session.driver;
    let mut warnings = Vec::new();
    let mut warnings_truncated = false;
    let mut title = initial_title;

    if stop.is_some_and(PageStop::should_stop) {
        stats.stopped_by_caller = true;
        return Ok(empty_budget_exceeded_page(
            session,
            title,
            mode,
            warnings,
            warnings_truncated,
        ));
    }

    // Compute `[0..min(256, eof))` header digest once, reusing `prefetched_head`
    // when available and retaining `head_cache` so cursor `header_sha256` checks
    // perform zero additional reads.
    let head_len = usize::try_from(eof.min(256)).unwrap_or(256);
    let Some(head_256) = read_exact_range_budgeted(
        &mut file,
        path,
        prefetched_head,
        0,
        head_len,
        remaining_scan,
    )?
    else {
        *remaining_scan = 0;
        stats.budget_exhausted = true;
        return Ok(empty_budget_exceeded_page(
            session,
            title,
            mode,
            warnings,
            warnings_truncated,
        ));
    };
    let header = FileHeaderDigest {
        len: u16::try_from(head_256.len()).unwrap_or(256),
        sha256: sha256_hex(&head_256),
    };
    let effective_head: &[u8] = if prefetched_head.len() >= head_256.len() {
        prefetched_head
    } else {
        &head_256
    };

    // Validate cursor anchor against file state when resuming via Forward/After.
    let mut start_offset: u64 = 0;
    let mut skip_through_seq: Option<u64> = None;
    if let Some(cursor) = validated_cursor {
        if cursor.driver != driver {
            return Err(TranscriptError::InvalidCursor(
                "cursor driver does not match resolved session driver",
            ));
        }
        let CursorAnchor::Jsonl {
            line_offset,
            next_line_offset,
            resume_same_line,
            header_len,
            header_sha256,
            window_len,
            window_sha256,
        } = &cursor.anchor
        else {
            return Err(TranscriptError::InvalidCursor(
                "cursor anchor kind does not match JSONL session",
            ));
        };
        if eof < *next_line_offset || eof < u64::from(*header_len) {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        let hlen = usize::from(*header_len);
        if hlen > head_256.len() || sha256_hex(&head_256[..hlen]) != *header_sha256 {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        let win_len_u64 = u64::from(*window_len);
        if *next_line_offset < win_len_u64 {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        let win_start = next_line_offset - win_len_u64;
        let Some(win_bytes) = read_exact_range_budgeted(
            &mut file,
            path,
            effective_head,
            win_start,
            usize::from(*window_len),
            remaining_scan,
        )?
        else {
            *remaining_scan = 0;
            stats.budget_exhausted = true;
            return Ok(empty_budget_exceeded_page(
                session,
                title,
                mode,
                warnings,
                warnings_truncated,
            ));
        };
        if sha256_hex(&win_bytes) != *window_sha256 {
            return Ok(TranscriptPage::stale_cursor(
                session,
                title,
                warnings,
                warnings_truncated,
            ));
        }
        let target_offset = if *resume_same_line {
            *line_offset
        } else {
            *next_line_offset
        };
        if target_offset > 0 {
            let prev_byte = if !*resume_same_line
                && !win_bytes.is_empty()
                && target_offset == *next_line_offset
            {
                win_bytes[win_bytes.len() - 1]
            } else {
                let Some(prev) = read_exact_range_budgeted(
                    &mut file,
                    path,
                    effective_head,
                    target_offset - 1,
                    1,
                    remaining_scan,
                )?
                else {
                    *remaining_scan = 0;
                    stats.budget_exhausted = true;
                    return Ok(empty_budget_exceeded_page(
                        session,
                        title,
                        mode,
                        warnings,
                        warnings_truncated,
                    ));
                };
                prev[0]
            };
            if prev_byte != b'\n' {
                return Ok(TranscriptPage::stale_cursor(
                    session,
                    title,
                    warnings,
                    warnings_truncated,
                ));
            }
        }
        start_offset = target_offset;
        skip_through_seq = Some(cursor.seq);
    }

    match mode {
        PageMode::Forward { .. } | PageMode::After { .. } => paginate_forward(
            &mut file,
            path,
            effective_head,
            remaining_scan,
            stop,
            stats,
            eof,
            start_offset,
            skip_through_seq,
            session,
            title,
            &header,
            limits,
            &mut warnings,
            &mut warnings_truncated,
            &mut parse_line,
        ),
        PageMode::Tail { last_n } => paginate_tail(
            &mut file,
            path,
            effective_head,
            remaining_scan,
            stats,
            eof,
            *last_n,
            session,
            &mut title,
            &header,
            limits,
            &mut warnings,
            &mut warnings_truncated,
            &mut parse_line,
        ),
        PageMode::Around { target_seq } => paginate_around(
            &mut file,
            path,
            effective_head,
            remaining_scan,
            stats,
            eof,
            *target_seq,
            session,
            &mut title,
            &header,
            limits,
            &mut warnings,
            &mut warnings_truncated,
            &mut parse_line,
        ),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_forward<F>(
    file: &mut File,
    path: &Path,
    effective_head: &[u8],
    remaining_scan: &mut usize,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
    eof: u64,
    start_offset: u64,
    skip_through_seq: Option<u64>,
    session: SessionRecord,
    mut title: Option<String>,
    header: &FileHeaderDigest,
    limits: TranscriptLimits,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    parse_line: &mut F,
) -> Result<TranscriptPage, TranscriptError>
where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    let driver = session.driver;
    let mut emitted: Vec<EmittedJsonlItem> = Vec::new();
    let mut page_bytes: usize = 256;
    let mut page_truncated = false;
    let mut has_more = false;

    let mut chunk = vec![0_u8; CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::new();
    let mut line_overflowed = false;
    let mut line_start_offset = start_offset;
    let mut cursor_pos = start_offset;
    let head_end = (u64::try_from(effective_head.len()).unwrap_or(0)).min(eof);
    let mut disk_seeked = false;
    let mut lines_seen: usize = 0;
    let mut pending_tools: VecDeque<String> = VecDeque::new();
    let mut need_resume_pairing_check = start_offset > 0;

    'scan: while cursor_pos < eof {
        if stop.is_some_and(PageStop::should_stop) {
            line_buf.clear();
            line_overflowed = false;
            stats.stopped_by_caller = true;
            page_truncated = true;
            has_more = true;
            break;
        }
        let n: usize;
        let data_slice: &[u8];
        if cursor_pos < head_end {
            // Serve directly from already-charged `effective_head` with zero re-read!
            let s = usize::try_from(cursor_pos).unwrap_or(0);
            let e = usize::try_from(head_end).unwrap_or(effective_head.len());
            data_slice = &effective_head[s..e];
            n = data_slice.len();
        } else {
            if *remaining_scan == 0 {
                line_buf.clear();
                line_overflowed = false;
                stats.budget_exhausted = true;
                page_truncated = true;
                has_more = true;
                break;
            }
            if !disk_seeked {
                file.seek(SeekFrom::Start(cursor_pos))
                    .map_err(|source| TranscriptError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                disk_seeked = true;
            }
            let remaining_file = usize::try_from(eof - cursor_pos).unwrap_or(CHUNK_BYTES);
            let to_read = CHUNK_BYTES.min(remaining_file).min(*remaining_scan);
            let read_n =
                file.read(&mut chunk[..to_read])
                    .map_err(|source| TranscriptError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
            if read_n == 0 {
                break;
            }
            *remaining_scan -= read_n;
            n = read_n;
            data_slice = &chunk[..n];
        }

        let mut slice_start = 0_usize;
        for idx in 0..n {
            if data_slice[idx] == b'\n' {
                let piece = &data_slice[slice_start..idx];
                if !line_overflowed {
                    if line_buf.len() + piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                        line_buf.extend_from_slice(piece);
                    } else {
                        line_buf.clear();
                        line_overflowed = true;
                    }
                }
                let next_line_offset = cursor_pos + u64::try_from(idx + 1).unwrap_or(0);
                let keep_going = process_completed_forward_line(
                    file,
                    path,
                    effective_head,
                    remaining_scan,
                    stop,
                    stats,
                    &mut disk_seeked,
                    &mut need_resume_pairing_check,
                    driver,
                    &line_buf,
                    line_overflowed,
                    line_start_offset,
                    next_line_offset,
                    true,
                    skip_through_seq,
                    limits,
                    &mut title,
                    &mut emitted,
                    &mut pending_tools,
                    &mut page_bytes,
                    &mut page_truncated,
                    &mut has_more,
                    warnings,
                    warnings_truncated,
                    parse_line,
                )?;
                line_buf.clear();
                line_overflowed = false;
                line_start_offset = next_line_offset;
                slice_start = idx + 1;
                lines_seen = lines_seen.wrapping_add(1);
                if !keep_going {
                    break 'scan;
                }
                if lines_seen.trailing_zeros() >= 6
                    && next_line_offset < eof
                    && stop.is_some_and(PageStop::should_stop)
                {
                    stats.stopped_by_caller = true;
                    page_truncated = true;
                    has_more = true;
                    break 'scan;
                }
            }
        }
        if slice_start < n {
            let tail_piece = &data_slice[slice_start..n];
            if !line_overflowed {
                if line_buf.len() + tail_piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                    line_buf.extend_from_slice(tail_piece);
                } else {
                    line_buf.clear();
                    line_overflowed = true;
                }
            }
        }
        cursor_pos += u64::try_from(n).unwrap_or(0);
        if cursor_pos >= head_end && cursor_pos < eof && *remaining_scan == 0 {
            // Stopped mid-line due to source scan cap: drop partial line cleanly.
            line_buf.clear();
            line_overflowed = false;
            stats.budget_exhausted = true;
            page_truncated = true;
            has_more = true;
            break;
        }
    }

    if (!line_buf.is_empty() || line_overflowed) && cursor_pos == eof {
        let _ = process_completed_forward_line(
            file,
            path,
            effective_head,
            remaining_scan,
            stop,
            stats,
            &mut disk_seeked,
            &mut need_resume_pairing_check,
            driver,
            &line_buf,
            line_overflowed,
            line_start_offset,
            eof,
            false,
            skip_through_seq,
            limits,
            &mut title,
            &mut emitted,
            &mut pending_tools,
            &mut page_bytes,
            &mut page_truncated,
            &mut has_more,
            warnings,
            warnings_truncated,
            parse_line,
        )?;
    }

    let next_cursor = if let Some(last) = emitted.last() {
        Some(mint_jsonl_cursor(
            driver,
            &session.session_id,
            header,
            last,
        )?)
    } else {
        None
    };
    let items = emitted.into_iter().map(|e| e.item).collect();
    Ok(TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title,
        transcript_status: TranscriptStatus::Available,
        items,
        page_truncated,
        has_more,
        next_cursor,
        target_seq_matched: None,
        warnings: std::mem::take(warnings),
        warnings_truncated: *warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_completed_forward_line<F>(
    file: &mut File,
    path: &Path,
    effective_head: &[u8],
    remaining_scan: &mut usize,
    stop: Option<&PageStop<'_>>,
    stats: &mut PageReadStats,
    disk_seeked: &mut bool,
    need_resume_pairing_check: &mut bool,
    driver: &'static str,
    raw_line: &[u8],
    line_overflowed: bool,
    line_start_offset: u64,
    next_line_offset: u64,
    terminated_by_newline: bool,
    skip_through_seq: Option<u64>,
    limits: TranscriptLimits,
    title: &mut Option<String>,
    emitted: &mut Vec<EmittedJsonlItem>,
    pending_tools: &mut VecDeque<String>,
    page_bytes: &mut usize,
    page_truncated: &mut bool,
    has_more: &mut bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    parse_line: &mut F,
) -> Result<bool, TranscriptError>
where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    if line_start_offset > MAX_PRIMARY_POS {
        *page_truncated = true;
        *has_more = true;
        return Ok(false);
    }
    if line_overflowed {
        *need_resume_pairing_check = false;
        pending_tools.clear();
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped JSONL line exceeding 8 MiB single-line parse bound",
        );
        return Ok(true);
    }
    let trimmed = trim_cr(raw_line);
    if trimmed.iter().all(u8::is_ascii_whitespace) {
        return Ok(true);
    }
    let check_resume_seed = std::mem::replace(need_resume_pairing_check, false);
    let mut parsed = parse_line(trimmed, line_start_offset);
    if title.is_none() {
        if let Some(t) = parsed.discovered_title {
            *title = Some(t);
        }
    }
    if parsed.malformed {
        pending_tools.clear();
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped malformed JSONL transcript record",
        );
        return Ok(true);
    }
    if check_resume_seed
        && line_start_offset > 0
        && matches!(parsed.tool_pairing, JsonlToolPairing::ConsumeNextToolCall)
    {
        let seed_outcome = seed_resumed_tool_pairing_backward(
            file,
            path,
            effective_head,
            remaining_scan,
            stop,
            line_start_offset,
            pending_tools,
            parse_line,
        )?;
        *disk_seeked = false;
        match seed_outcome {
            BackwardSeedOutcome::Complete => {}
            BackwardSeedOutcome::StoppedByCaller => {
                stats.stopped_by_caller = true;
                *page_truncated = true;
                *has_more = true;
                return Ok(false);
            }
            BackwardSeedOutcome::BudgetClipped => {
                *page_truncated = true;
            }
        }
    }
    apply_forward_tool_pairing(pending_tools, parsed.tool_pairing, &mut parsed.blocks);
    let total_blocks = parsed.blocks.len();
    let capped_len = total_blocks.min(usize::try_from(MAX_SUB_ITEMS_PER_RECORD).unwrap_or(4096));
    if total_blocks > capped_len {
        *page_truncated = true;
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::LineItemsTruncated,
            "truncated JSONL record exceeding 4096 sub-items",
        );
    }
    let mut shared_tail: Option<Arc<[u8]>> = None;
    for (ord_idx, block) in parsed.blocks.into_iter().take(capped_len).enumerate() {
        let Ok(sub_ord) = u16::try_from(ord_idx) else {
            break;
        };
        let Some(seq) = encode_seq(line_start_offset, u64::from(sub_ord)) else {
            *page_truncated = true;
            *has_more = true;
            return Ok(false);
        };
        if skip_through_seq.is_some_and(|floor| seq <= floor) {
            continue;
        }
        let item = materialize_raw_block(block, seq, limits.max_item_text_bytes);
        let item_bytes = estimate_item_json_bytes(&item);
        if emitted.len() >= limits.max_items
            || (!emitted.is_empty()
                && page_bytes.saturating_add(item_bytes) > limits.max_page_bytes)
        {
            *page_truncated = true;
            *has_more = true;
            return Ok(false);
        }
        if emitted.is_empty() && page_bytes.saturating_add(item_bytes) > limits.max_page_bytes {
            *page_truncated = true;
            *has_more = true;
            return Ok(false);
        }
        *page_bytes += item_bytes;
        let has_more_on_same_line = (ord_idx + 1) < capped_len;
        let tail = shared_tail
            .get_or_insert_with(|| build_line_window_tail(raw_line, terminated_by_newline))
            .clone();
        emitted.push(EmittedJsonlItem {
            item,
            line_offset: line_start_offset,
            next_line_offset,
            sub_ordinal: sub_ord,
            has_more_on_same_line,
            terminated_by_newline,
            line_window_tail: tail,
        });
        if emitted.len() == limits.max_items && has_more_on_same_line {
            *page_truncated = true;
            *has_more = true;
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_tail<F>(
    file: &mut File,
    path: &Path,
    effective_head: &[u8],
    remaining_scan: &mut usize,
    stats: &mut PageReadStats,
    eof: u64,
    last_n: usize,
    session: SessionRecord,
    title: &mut Option<String>,
    header: &FileHeaderDigest,
    limits: TranscriptLimits,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    parse_line: &mut F,
) -> Result<TranscriptPage, TranscriptError>
where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    let driver = session.driver;
    let effective_n = last_n.min(limits.max_items);
    let mut page_truncated = last_n > limits.max_items;

    let head_end = (u64::try_from(effective_head.len()).unwrap_or(0)).min(eof);
    let uncached_after_head = eof.saturating_sub(head_end);
    let rem_u64 = u64::try_from(*remaining_scan).unwrap_or(u64::MAX);

    // Reserve 1 byte of `remaining_scan` for the `scan_floor - 1` line-start check
    // whenever `scan_floor > head_end` so total physical reads never exceed budget.
    let scan_floor = if uncached_after_head <= rem_u64 {
        0_u64
    } else if *remaining_scan <= 1 {
        eof
    } else {
        eof.saturating_sub(rem_u64 - 1)
    };

    let mut carry_newer: Vec<u8> = Vec::new();
    let mut carry_overflowed = false;
    let mut carry_end_offset = eof;
    let mut carry_terminated = false;
    let mut pos = eof;
    let mut rev_items: Vec<EmittedJsonlItem> = Vec::new();
    let mut pairing_events: Vec<LinePairingEvent> = Vec::new();
    let mut earlier_exists = scan_floor > 0;

    while pos > scan_floor {
        let step = u64::try_from(CHUNK_BYTES)
            .unwrap_or(65_536)
            .min(pos - scan_floor);
        let chunk_start = pos - step;
        let step_usize = usize::try_from(step).unwrap_or(0);
        let Some(buf) = read_exact_range_budgeted(
            file,
            path,
            effective_head,
            chunk_start,
            step_usize,
            remaining_scan,
        )?
        else {
            *remaining_scan = 0;
            stats.budget_exhausted = true;
            earlier_exists = true;
            page_truncated = true;
            break;
        };

        let mut seg_end = step_usize;
        for idx in (0..step_usize).rev() {
            if buf[idx] == b'\n' {
                if seg_end == step_usize {
                    let head_piece = &buf[idx + 1..step_usize];
                    let line_start = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                    if line_start < carry_end_offset {
                        let complete =
                            combine_tail_pieces(head_piece, &carry_newer, carry_overflowed);
                        collect_tail_line(
                            driver,
                            complete.as_deref(),
                            line_start,
                            carry_end_offset,
                            carry_terminated,
                            limits,
                            title,
                            &mut rev_items,
                            &mut pairing_events,
                            &mut page_truncated,
                            warnings,
                            warnings_truncated,
                            parse_line,
                        );
                    }
                    carry_newer.clear();
                    carry_overflowed = false;
                } else {
                    let line_start = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                    let line_end = chunk_start + u64::try_from(seg_end + 1).unwrap_or(0);
                    let slice = &buf[idx + 1..seg_end];
                    let line_opt = (slice.len() <= MAX_JSONL_LINE_BUFFER_BYTES).then_some(slice);
                    collect_tail_line(
                        driver,
                        line_opt,
                        line_start,
                        line_end,
                        true,
                        limits,
                        title,
                        &mut rev_items,
                        &mut pairing_events,
                        &mut page_truncated,
                        warnings,
                        warnings_truncated,
                        parse_line,
                    );
                }
                seg_end = idx;
                carry_end_offset = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                carry_terminated = true;

                if rev_items.len() > effective_n {
                    earlier_exists = true;
                    break;
                }
            }
        }

        if rev_items.len() > effective_n {
            break;
        }

        let prefix = &buf[..seg_end];
        if seg_end == step_usize {
            if !carry_overflowed {
                if prefix.len() + carry_newer.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                    let mut merged = Vec::with_capacity(prefix.len() + carry_newer.len());
                    merged.extend_from_slice(prefix);
                    merged.extend_from_slice(&carry_newer);
                    carry_newer = merged;
                } else {
                    carry_newer.clear();
                    carry_overflowed = true;
                }
            }
        } else {
            carry_end_offset = chunk_start + u64::try_from(seg_end + 1).unwrap_or(0);
            carry_terminated = true;
            carry_newer.clear();
            if prefix.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                carry_newer.extend_from_slice(prefix);
                carry_overflowed = false;
            } else {
                carry_overflowed = true;
            }
        }
        pos = chunk_start;
    }

    if rev_items.len() <= effective_n && pos == scan_floor && scan_floor < eof {
        let floor_is_line_start = if scan_floor == 0 {
            true
        } else if let Some(prev) = read_exact_range_budgeted(
            file,
            path,
            effective_head,
            scan_floor - 1,
            1,
            remaining_scan,
        )? {
            prev[0] == b'\n'
        } else {
            *remaining_scan = 0;
            stats.budget_exhausted = true;
            page_truncated = true;
            false
        };
        if floor_is_line_start && scan_floor < carry_end_offset {
            let line_opt = (!carry_overflowed).then_some(carry_newer.as_slice());
            collect_tail_line(
                driver,
                line_opt,
                scan_floor,
                carry_end_offset,
                carry_terminated,
                limits,
                title,
                &mut rev_items,
                &mut pairing_events,
                &mut page_truncated,
                warnings,
                warnings_truncated,
                parse_line,
            );
        } else if !floor_is_line_start {
            earlier_exists = true;
        }
        if scan_floor > 0 {
            earlier_exists = true;
        }
    }

    apply_chronological_pairing_to_items(pairing_events, &mut rev_items);

    if rev_items.len() > effective_n {
        earlier_exists = true;
        if last_n > limits.max_items {
            page_truncated = true;
        }
        rev_items.truncate(effective_n);
    } else if rev_items.len() < last_n && scan_floor > 0 {
        page_truncated = true;
    }

    let mut kept_rev: Vec<EmittedJsonlItem> = Vec::with_capacity(rev_items.len());
    let mut page_bytes: usize = 256;
    for candidate in rev_items {
        let b = estimate_item_json_bytes(&candidate.item);
        if page_bytes.saturating_add(b) > limits.max_page_bytes {
            page_truncated = true;
            earlier_exists = true;
            break;
        }
        page_bytes += b;
        kept_rev.push(candidate);
    }
    kept_rev.reverse();

    let next_cursor = if let Some(last) = kept_rev.last() {
        Some(mint_jsonl_cursor(
            driver,
            &session.session_id,
            header,
            last,
        )?)
    } else {
        None
    };
    let items = kept_rev.into_iter().map(|e| e.item).collect();
    Ok(TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title: title.clone(),
        transcript_status: TranscriptStatus::Available,
        items,
        page_truncated,
        has_more: earlier_exists,
        next_cursor,
        target_seq_matched: None,
        warnings: std::mem::take(warnings),
        warnings_truncated: *warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

fn combine_tail_pieces<'a>(
    head: &'a [u8],
    tail: &'a [u8],
    overflowed: bool,
) -> Option<std::borrow::Cow<'a, [u8]>> {
    if overflowed || head.len() + tail.len() > MAX_JSONL_LINE_BUFFER_BYTES {
        return None;
    }
    if tail.is_empty() {
        return Some(std::borrow::Cow::Borrowed(head));
    }
    if head.is_empty() {
        return Some(std::borrow::Cow::Borrowed(tail));
    }
    let mut v = Vec::with_capacity(head.len() + tail.len());
    v.extend_from_slice(head);
    v.extend_from_slice(tail);
    Some(std::borrow::Cow::Owned(v))
}

#[allow(clippy::too_many_arguments)]
fn collect_tail_line<F>(
    driver: &'static str,
    raw_line_opt: Option<&[u8]>,
    line_start_offset: u64,
    next_line_offset: u64,
    terminated_by_newline: bool,
    limits: TranscriptLimits,
    title: &mut Option<String>,
    rev_items: &mut Vec<EmittedJsonlItem>,
    pairing_events: &mut Vec<LinePairingEvent>,
    page_truncated: &mut bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    parse_line: &mut F,
) where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    if line_start_offset > MAX_PRIMARY_POS {
        *page_truncated = true;
        return;
    }
    let Some(raw_line) = raw_line_opt else {
        pairing_events.push(LinePairingEvent {
            line_offset: line_start_offset,
            pairing: JsonlToolPairing::Reset,
        });
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped JSONL line exceeding 8 MiB single-line parse bound",
        );
        return;
    };
    let trimmed = trim_cr(raw_line);
    if trimmed.iter().all(u8::is_ascii_whitespace) {
        return;
    }
    let parsed = parse_line(trimmed, line_start_offset);
    if title.is_none() {
        if let Some(t) = parsed.discovered_title {
            *title = Some(t);
        }
    }
    if parsed.malformed {
        pairing_events.push(LinePairingEvent {
            line_offset: line_start_offset,
            pairing: JsonlToolPairing::Reset,
        });
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped malformed JSONL transcript record",
        );
        return;
    }
    if !matches!(parsed.tool_pairing, JsonlToolPairing::None) {
        pairing_events.push(LinePairingEvent {
            line_offset: line_start_offset,
            pairing: parsed.tool_pairing,
        });
    }
    let total_blocks = parsed.blocks.len();
    let capped_len = total_blocks.min(usize::try_from(MAX_SUB_ITEMS_PER_RECORD).unwrap_or(4096));
    if total_blocks > capped_len {
        *page_truncated = true;
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::LineItemsTruncated,
            "truncated JSONL record exceeding 4096 sub-items",
        );
    }
    let mut line_emitted = Vec::with_capacity(capped_len);
    let mut shared_tail: Option<Arc<[u8]>> = None;
    for (ord_idx, block) in parsed.blocks.into_iter().take(capped_len).enumerate() {
        let Ok(sub_ord) = u16::try_from(ord_idx) else {
            break;
        };
        let Some(seq) = encode_seq(line_start_offset, u64::from(sub_ord)) else {
            *page_truncated = true;
            break;
        };
        let item = materialize_raw_block(block, seq, limits.max_item_text_bytes);
        let tail = shared_tail
            .get_or_insert_with(|| build_line_window_tail(raw_line, terminated_by_newline))
            .clone();
        line_emitted.push(EmittedJsonlItem {
            item,
            line_offset: line_start_offset,
            next_line_offset,
            sub_ordinal: sub_ord,
            has_more_on_same_line: (ord_idx + 1) < capped_len,
            terminated_by_newline,
            line_window_tail: tail,
        });
    }
    for entry in line_emitted.into_iter().rev() {
        rev_items.push(entry);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paginate_around<F>(
    file: &mut File,
    path: &Path,
    effective_head: &[u8],
    remaining_scan: &mut usize,
    stats: &mut PageReadStats,
    eof: u64,
    target_seq: u64,
    session: SessionRecord,
    title: &mut Option<String>,
    header: &FileHeaderDigest,
    limits: TranscriptLimits,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    parse_line: &mut F,
) -> Result<TranscriptPage, TranscriptError>
where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    const TARGET_PROBE_SLICE_BYTES: usize = 256;

    let driver = session.driver;
    let head_end = (u64::try_from(effective_head.len()).unwrap_or(0)).min(eof);
    let uncached_total = eof.saturating_sub(head_end);
    let budget_u64 = u64::try_from(*remaining_scan).unwrap_or(u64::MAX);

    if eof > 0 && budget_u64 == 0 && head_end == 0 {
        stats.budget_exhausted = true;
        return Ok(TranscriptPage {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session,
            title: title.clone(),
            transcript_status: TranscriptStatus::Available,
            items: Vec::new(),
            page_truncated: true,
            has_more: true,
            next_cursor: None,
            target_seq_matched: Some(false),
            warnings: std::mem::take(warnings),
            warnings_truncated: *warnings_truncated,
            observed_at: now_rfc3339(),
        });
    }

    // Fast path when the entire file fits within `effective_head` + `remaining_scan`.
    if uncached_total <= budget_u64 {
        let mut all: Vec<EmittedJsonlItem> = Vec::new();
        let mut pairing_events: Vec<LinePairingEvent> = Vec::new();
        let mut page_truncated = false;
        let mut chunk = vec![0_u8; CHUNK_BYTES];
        let mut line_buf: Vec<u8> = Vec::new();
        let mut line_overflowed = false;
        let mut pos = 0_u64;
        let mut line_start = 0_u64;
        let mut disk_seeked = false;

        while pos < eof {
            let n: usize;
            let data_slice: &[u8];
            if pos < head_end {
                let s = usize::try_from(pos).unwrap_or(0);
                let e = usize::try_from(head_end).unwrap_or(effective_head.len());
                data_slice = &effective_head[s..e];
                n = data_slice.len();
            } else {
                if *remaining_scan == 0 {
                    stats.budget_exhausted = true;
                    page_truncated = true;
                    break;
                }
                if !disk_seeked {
                    file.seek(SeekFrom::Start(pos))
                        .map_err(|source| TranscriptError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    disk_seeked = true;
                }
                let to_read = CHUNK_BYTES
                    .min(usize::try_from(eof - pos).unwrap_or(CHUNK_BYTES))
                    .min(*remaining_scan);
                let read_n =
                    file.read(&mut chunk[..to_read])
                        .map_err(|source| TranscriptError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                if read_n == 0 {
                    break;
                }
                *remaining_scan -= read_n;
                n = read_n;
                data_slice = &chunk[..n];
            }

            let mut slice_start = 0_usize;
            for idx in 0..n {
                if data_slice[idx] == b'\n' {
                    let piece = &data_slice[slice_start..idx];
                    if !line_overflowed {
                        if line_buf.len() + piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                            line_buf.extend_from_slice(piece);
                        } else {
                            line_buf.clear();
                            line_overflowed = true;
                        }
                    }
                    let next_offset = pos + u64::try_from(idx + 1).unwrap_or(0);
                    append_around_line(
                        driver,
                        &line_buf,
                        line_overflowed,
                        line_start,
                        next_offset,
                        true,
                        limits,
                        title,
                        &mut all,
                        &mut pairing_events,
                        &mut page_truncated,
                        warnings,
                        warnings_truncated,
                        parse_line,
                    );
                    line_buf.clear();
                    line_overflowed = false;
                    line_start = next_offset;
                    slice_start = idx + 1;
                }
            }
            if slice_start < n {
                let piece = &data_slice[slice_start..n];
                if !line_overflowed {
                    if line_buf.len() + piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                        line_buf.extend_from_slice(piece);
                    } else {
                        line_buf.clear();
                        line_overflowed = true;
                    }
                }
            }
            pos += u64::try_from(n).unwrap_or(0);
        }

        if (!line_buf.is_empty() || line_overflowed) && pos == eof {
            append_around_line(
                driver,
                &line_buf,
                line_overflowed,
                line_start,
                eof,
                false,
                limits,
                title,
                &mut all,
                &mut pairing_events,
                &mut page_truncated,
                warnings,
                warnings_truncated,
                parse_line,
            );
        }

        apply_chronological_pairing_to_items(pairing_events, &mut all);

        let (selected, exact_match, window_clipped, has_more_after) =
            crate::select_around_window(&all, target_seq, limits, |e| &e.item);
        if window_clipped {
            page_truncated = true;
        }
        let has_more = has_more_after || pos < eof;
        let next_cursor = if let Some(last) = selected.last() {
            Some(mint_jsonl_cursor(
                driver,
                &session.session_id,
                header,
                last,
            )?)
        } else {
            None
        };
        let target_seq_matched = Some(!selected.is_empty() && exact_match);
        let items = selected.into_iter().map(|e| e.item).collect();
        return Ok(TranscriptPage {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session,
            title: title.clone(),
            transcript_status: TranscriptStatus::Available,
            items,
            page_truncated,
            has_more,
            next_cursor,
            target_seq_matched,
            warnings: std::mem::take(warnings),
            warnings_truncated: *warnings_truncated,
            observed_at: now_rfc3339(),
        });
    }

    // Bounded target-first outward expansion:
    // 1) Start at `target_offset` (checking `target_offset - 1 == b'\n'` when
    //    `target_offset > 0`) and allow Phase 1 to spend up to ALL of
    //    `remaining_scan` in small `256`-byte slices until at least one complete
    //    target/anchor item is emitted so a target record that fits in
    //    `remaining_scan` is NEVER discarded as an incomplete trailing fragment.
    // 2) Once the target/anchor item is emitted, split any leftover `remaining_scan`
    //    between newer forward neighbors and older backward neighbors (`< target_offset`),
    //    reusing any mid-line suffix without ever re-reading a byte.
    if budget_u64 <= 1 && (target_seq >> 12).min(eof) >= head_end {
        *remaining_scan = 0;
        stats.budget_exhausted = true;
        return Ok(TranscriptPage {
            contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
            session,
            title: title.clone(),
            transcript_status: TranscriptStatus::Available,
            items: Vec::new(),
            page_truncated: true,
            has_more: true,
            next_cursor: None,
            target_seq_matched: Some(false),
            warnings: std::mem::take(warnings),
            warnings_truncated: *warnings_truncated,
            observed_at: now_rfc3339(),
        });
    }

    let target_offset = (target_seq >> 12).min(eof);
    let forward_goal = limits.max_items.saturating_add(1);
    let older_goal = limits.max_items.max(1);
    let has_enough_forward = |items: &[EmittedJsonlItem]| -> bool {
        items.len() >= forward_goal
            && items.iter().filter(|e| e.item.seq() > target_seq).count() >= limits.max_items
    };
    let max_older_uncached =
        usize::try_from(target_offset.saturating_sub(head_end)).unwrap_or(usize::MAX);

    let mut forward_items: Vec<EmittedJsonlItem> = Vec::new();
    let mut around_pairing_events: Vec<LinePairingEvent> = Vec::new();
    let mut page_truncated = false;
    let mut newer_truncated = false;
    let mut chunk = vec![0_u8; CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::new();
    let mut line_overflowed = false;

    // If `target_offset` lands mid-line (`byte[target_offset - 1] != b'\n'`),
    // capture `[target_offset .. first_nl]` into `mid_line_carry` so Phase 2
    // backward scanning from `target_offset` can stitch the enclosing line with
    // zero re-read bytes!
    let mut mid_line_carry: Vec<u8> = Vec::new();
    let mut mid_line_overflowed = false;
    let mut mid_line_end = target_offset;
    let mut mid_line_terminated = false;

    let mut pos = if target_offset < eof {
        target_offset.saturating_sub(1)
    } else {
        eof
    };
    let mut check_preceding_newline = target_offset > 0 && target_offset < eof;
    let mut capturing_mid_line_suffix = false;
    let mut line_start = target_offset;
    let mut disk_seeked = false;
    let mut reserved_for_older: Option<usize> = None;

    'forward: while pos < eof {
        if reserved_for_older.is_some() && has_enough_forward(&forward_items) {
            newer_truncated = true;
            break;
        }

        let n: usize;
        let data_slice: &[u8];
        if pos < head_end {
            let s = usize::try_from(pos).unwrap_or(0);
            let e = usize::try_from(head_end).unwrap_or(effective_head.len());
            data_slice = &effective_head[s..e];
            n = data_slice.len();
        } else {
            let reserve = reserved_for_older.unwrap_or(0);
            let avail_forward = (*remaining_scan).saturating_sub(reserve);
            if avail_forward == 0 {
                line_buf.clear();
                line_overflowed = false;
                newer_truncated = true;
                break;
            }
            if !disk_seeked {
                file.seek(SeekFrom::Start(pos))
                    .map_err(|source| TranscriptError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                disk_seeked = true;
            }
            let max_step = if reserved_for_older.is_none() {
                // Before the anchor record completes, read in small slices so we
                // don't needlessly consume leftover budget past the target's `\n`
                // that could otherwise fund older backward context.
                TARGET_PROBE_SLICE_BYTES
            } else {
                CHUNK_BYTES
            };
            let to_read = max_step
                .min(usize::try_from(eof - pos).unwrap_or(CHUNK_BYTES))
                .min(avail_forward);
            let read_n =
                file.read(&mut chunk[..to_read])
                    .map_err(|source| TranscriptError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
            if read_n == 0 {
                break;
            }
            *remaining_scan -= read_n;
            n = read_n;
            data_slice = &chunk[..n];
        }

        let mut slice_start = 0_usize;
        if check_preceding_newline && n > 0 {
            check_preceding_newline = false;
            if data_slice[0] == b'\n' {
                line_start = pos + 1;
            } else {
                capturing_mid_line_suffix = true;
            }
            slice_start = 1;
        }

        if capturing_mid_line_suffix && slice_start < n {
            if let Some(rel) = data_slice[slice_start..n].iter().position(|b| *b == b'\n') {
                let nl_idx = slice_start + rel;
                let suffix_piece = &data_slice[slice_start..nl_idx];
                if !mid_line_overflowed {
                    if mid_line_carry.len() + suffix_piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                        mid_line_carry.extend_from_slice(suffix_piece);
                    } else {
                        mid_line_carry.clear();
                        mid_line_overflowed = true;
                    }
                }
                let next_off = pos + u64::try_from(nl_idx + 1).unwrap_or(0);
                mid_line_end = next_off;
                mid_line_terminated = true;
                line_start = next_off;
                slice_start = nl_idx + 1;
                capturing_mid_line_suffix = false;
            } else {
                let suffix_piece = &data_slice[slice_start..n];
                if !mid_line_overflowed {
                    if mid_line_carry.len() + suffix_piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                        mid_line_carry.extend_from_slice(suffix_piece);
                    } else {
                        mid_line_carry.clear();
                        mid_line_overflowed = true;
                    }
                }
                pos += u64::try_from(n).unwrap_or(0);
                mid_line_end = pos;
                continue;
            }
        }

        let scan_from = slice_start;
        for idx in scan_from..n {
            if data_slice[idx] == b'\n' {
                let piece = &data_slice[slice_start..idx];
                if !line_overflowed {
                    if line_buf.len() + piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                        line_buf.extend_from_slice(piece);
                    } else {
                        line_buf.clear();
                        line_overflowed = true;
                    }
                }
                let next_offset = pos + u64::try_from(idx + 1).unwrap_or(0);
                append_around_line(
                    driver,
                    &line_buf,
                    line_overflowed,
                    line_start,
                    next_offset,
                    true,
                    limits,
                    title,
                    &mut forward_items,
                    &mut around_pairing_events,
                    &mut page_truncated,
                    warnings,
                    warnings_truncated,
                    parse_line,
                );
                line_buf.clear();
                line_overflowed = false;
                line_start = next_offset;
                slice_start = idx + 1;

                if reserved_for_older.is_none() && !forward_items.is_empty() {
                    let forward_credit = n.saturating_sub(idx + 1);
                    let symmetric_older = (*remaining_scan).saturating_add(forward_credit) / 2;
                    reserved_for_older =
                        Some(symmetric_older.min(*remaining_scan).min(max_older_uncached));
                }
                if reserved_for_older.is_some() && has_enough_forward(&forward_items) {
                    if next_offset < eof {
                        newer_truncated = true;
                    }
                    pos = next_offset;
                    break 'forward;
                }
            }
        }
        if !capturing_mid_line_suffix && slice_start < n {
            let piece = &data_slice[slice_start..n];
            if !line_overflowed {
                if line_buf.len() + piece.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                    line_buf.extend_from_slice(piece);
                } else {
                    line_buf.clear();
                    line_overflowed = true;
                }
            }
        }
        pos += u64::try_from(n).unwrap_or(0);
    }

    if !capturing_mid_line_suffix && (!line_buf.is_empty() || line_overflowed) && pos == eof {
        append_around_line(
            driver,
            &line_buf,
            line_overflowed,
            line_start,
            eof,
            false,
            limits,
            title,
            &mut forward_items,
            &mut around_pairing_events,
            &mut page_truncated,
            warnings,
            warnings_truncated,
            parse_line,
        );
    } else if pos < eof {
        newer_truncated = true;
    }

    // Phase 2: Backward context scan strictly before `target_offset`, reusing
    // any `mid_line_carry` suffix captured at `target_offset` and spending up to
    // the remaining `remaining_scan` budget (reserving 1 byte for `scan_floor - 1`
    // line-start verification when `scan_floor > head_end`).
    let mut older_rev_items: Vec<EmittedJsonlItem> = Vec::new();
    let mut older_truncated = false;
    if target_offset > 0 {
        let uncached_before_target = target_offset.saturating_sub(head_end);
        let rem_u64 = u64::try_from(*remaining_scan).unwrap_or(u64::MAX);
        let scan_floor = if uncached_before_target <= rem_u64 {
            0_u64
        } else if *remaining_scan <= 1 {
            target_offset
        } else {
            target_offset.saturating_sub(rem_u64 - 1)
        };
        if scan_floor > 0 {
            older_truncated = true;
        }

        let mut carry_newer = mid_line_carry;
        let mut carry_overflowed = mid_line_overflowed;
        let mut carry_end_offset = if mid_line_terminated || mid_line_end > target_offset {
            mid_line_end
        } else {
            target_offset
        };
        let mut carry_terminated = mid_line_terminated;
        let mut bpos = target_offset;

        while bpos > scan_floor {
            let step = u64::try_from(CHUNK_BYTES)
                .unwrap_or(65_536)
                .min(bpos - scan_floor);
            let chunk_start = bpos - step;
            let step_usize = usize::try_from(step).unwrap_or(0);
            let Some(buf) = read_exact_range_budgeted(
                file,
                path,
                effective_head,
                chunk_start,
                step_usize,
                remaining_scan,
            )?
            else {
                *remaining_scan = 0;
                stats.budget_exhausted = true;
                older_truncated = true;
                break;
            };

            let mut seg_end = step_usize;
            for idx in (0..step_usize).rev() {
                if buf[idx] == b'\n' {
                    if seg_end == step_usize {
                        let head_piece = &buf[idx + 1..step_usize];
                        let lstart = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                        if lstart < carry_end_offset {
                            let complete =
                                combine_tail_pieces(head_piece, &carry_newer, carry_overflowed);
                            collect_tail_line(
                                driver,
                                complete.as_deref(),
                                lstart,
                                carry_end_offset,
                                carry_terminated,
                                limits,
                                title,
                                &mut older_rev_items,
                                &mut around_pairing_events,
                                &mut page_truncated,
                                warnings,
                                warnings_truncated,
                                parse_line,
                            );
                        }
                        carry_newer.clear();
                        carry_overflowed = false;
                    } else {
                        let lstart = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                        let lend = chunk_start + u64::try_from(seg_end + 1).unwrap_or(0);
                        let slice = &buf[idx + 1..seg_end];
                        let line_opt =
                            (slice.len() <= MAX_JSONL_LINE_BUFFER_BYTES).then_some(slice);
                        collect_tail_line(
                            driver,
                            line_opt,
                            lstart,
                            lend,
                            true,
                            limits,
                            title,
                            &mut older_rev_items,
                            &mut around_pairing_events,
                            &mut page_truncated,
                            warnings,
                            warnings_truncated,
                            parse_line,
                        );
                    }
                    seg_end = idx;
                    carry_end_offset = chunk_start + u64::try_from(idx + 1).unwrap_or(0);
                    carry_terminated = true;

                    if older_rev_items.len() >= older_goal {
                        if chunk_start + u64::try_from(idx).unwrap_or(0) > 0 {
                            older_truncated = true;
                        }
                        break;
                    }
                }
            }

            if older_rev_items.len() >= older_goal {
                break;
            }

            let prefix = &buf[..seg_end];
            if seg_end == step_usize {
                if !carry_overflowed {
                    if prefix.len() + carry_newer.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                        let mut merged = Vec::with_capacity(prefix.len() + carry_newer.len());
                        merged.extend_from_slice(prefix);
                        merged.extend_from_slice(&carry_newer);
                        carry_newer = merged;
                    } else {
                        carry_newer.clear();
                        carry_overflowed = true;
                    }
                }
            } else {
                carry_end_offset = chunk_start + u64::try_from(seg_end + 1).unwrap_or(0);
                carry_terminated = true;
                carry_newer.clear();
                if prefix.len() <= MAX_JSONL_LINE_BUFFER_BYTES {
                    carry_newer.extend_from_slice(prefix);
                    carry_overflowed = false;
                } else {
                    carry_overflowed = true;
                }
            }
            bpos = chunk_start;
        }

        if older_rev_items.len() < older_goal && bpos == scan_floor && scan_floor < target_offset {
            let floor_is_line_start = if scan_floor == 0 {
                true
            } else if let Some(prev) = read_exact_range_budgeted(
                file,
                path,
                effective_head,
                scan_floor - 1,
                1,
                remaining_scan,
            )? {
                prev[0] == b'\n'
            } else {
                *remaining_scan = 0;
                stats.budget_exhausted = true;
                older_truncated = true;
                false
            };
            if floor_is_line_start && scan_floor < carry_end_offset {
                let line_opt = (!carry_overflowed).then_some(carry_newer.as_slice());
                collect_tail_line(
                    driver,
                    line_opt,
                    scan_floor,
                    carry_end_offset,
                    carry_terminated,
                    limits,
                    title,
                    &mut older_rev_items,
                    &mut around_pairing_events,
                    &mut page_truncated,
                    warnings,
                    warnings_truncated,
                    parse_line,
                );
            } else if !floor_is_line_start {
                older_truncated = true;
            }
        }
    }

    older_rev_items.reverse();
    let mut all = older_rev_items;
    all.extend(forward_items);
    apply_chronological_pairing_to_items(around_pairing_events, &mut all);

    let (selected, exact_match, window_clipped, has_more_after) =
        crate::select_around_window(&all, target_seq, limits, |e| &e.item);
    if window_clipped || older_truncated || newer_truncated {
        page_truncated = true;
    }
    let has_more = has_more_after || newer_truncated;
    let next_cursor = if let Some(last) = selected.last() {
        Some(mint_jsonl_cursor(
            driver,
            &session.session_id,
            header,
            last,
        )?)
    } else {
        None
    };
    let target_seq_matched = Some(!selected.is_empty() && exact_match);
    let items = selected.into_iter().map(|e| e.item).collect();
    Ok(TranscriptPage {
        contract: SESSION_TRANSCRIPT_PAGE_CONTRACT,
        session,
        title: title.clone(),
        transcript_status: TranscriptStatus::Available,
        items,
        page_truncated,
        has_more,
        next_cursor,
        target_seq_matched,
        warnings: std::mem::take(warnings),
        warnings_truncated: *warnings_truncated,
        observed_at: now_rfc3339(),
    })
}

#[allow(clippy::too_many_arguments)]
fn append_around_line<F>(
    driver: &'static str,
    raw_line: &[u8],
    line_overflowed: bool,
    line_start: u64,
    next_offset: u64,
    terminated_by_newline: bool,
    limits: TranscriptLimits,
    title: &mut Option<String>,
    all: &mut Vec<EmittedJsonlItem>,
    pairing_events: &mut Vec<LinePairingEvent>,
    page_truncated: &mut bool,
    warnings: &mut Vec<TranscriptWarning>,
    warnings_truncated: &mut bool,
    parse_line: &mut F,
) where
    F: FnMut(&[u8], u64) -> ParsedJsonlLine,
{
    if line_start > MAX_PRIMARY_POS {
        *page_truncated = true;
        return;
    }
    if line_overflowed {
        pairing_events.push(LinePairingEvent {
            line_offset: line_start,
            pairing: JsonlToolPairing::Reset,
        });
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped JSONL line exceeding 8 MiB single-line parse bound",
        );
        return;
    }
    let trimmed = trim_cr(raw_line);
    if trimmed.iter().all(u8::is_ascii_whitespace) {
        return;
    }
    let parsed = parse_line(trimmed, line_start);
    if title.is_none() {
        if let Some(t) = parsed.discovered_title {
            *title = Some(t);
        }
    }
    if parsed.malformed {
        pairing_events.push(LinePairingEvent {
            line_offset: line_start,
            pairing: JsonlToolPairing::Reset,
        });
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::MalformedItemSkipped,
            "skipped malformed JSONL transcript record",
        );
        return;
    }
    if !matches!(parsed.tool_pairing, JsonlToolPairing::None) {
        pairing_events.push(LinePairingEvent {
            line_offset: line_start,
            pairing: parsed.tool_pairing,
        });
    }
    let total_blocks = parsed.blocks.len();
    let capped_len = total_blocks.min(usize::try_from(MAX_SUB_ITEMS_PER_RECORD).unwrap_or(4096));
    if total_blocks > capped_len {
        *page_truncated = true;
        push_warning(
            warnings,
            warnings_truncated,
            driver,
            TranscriptWarningCode::LineItemsTruncated,
            "truncated JSONL record exceeding 4096 sub-items",
        );
    }
    let mut shared_tail: Option<Arc<[u8]>> = None;
    for (ord_idx, block) in parsed.blocks.into_iter().take(capped_len).enumerate() {
        let Ok(sub_ord) = u16::try_from(ord_idx) else {
            break;
        };
        let Some(seq) = encode_seq(line_start, u64::from(sub_ord)) else {
            *page_truncated = true;
            break;
        };
        let item = materialize_raw_block(block, seq, limits.max_item_text_bytes);
        let tail = shared_tail
            .get_or_insert_with(|| build_line_window_tail(raw_line, terminated_by_newline))
            .clone();
        all.push(EmittedJsonlItem {
            item,
            line_offset: line_start,
            next_line_offset: next_offset,
            sub_ordinal: sub_ord,
            has_more_on_same_line: (ord_idx + 1) < capped_len,
            terminated_by_newline,
            line_window_tail: tail,
        });
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}
