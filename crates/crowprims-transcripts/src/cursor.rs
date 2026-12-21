//! Path-free opaque pagination cursors bound to `(driver, session_id)`.

use crate::{
    encode_seq, TranscriptError, MAX_CURSOR_CHARS, MAX_PRIMARY_POS, MAX_SAFE_SEQ,
    MAX_SUB_ITEMS_PER_RECORD,
};
use crowprims_sessions::Harness;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CURSOR_PREFIX: &str = "v0.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OpenCodeGeneration {
    V1,
    V2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum CursorAnchor {
    Jsonl {
        line_offset: u64,
        next_line_offset: u64,
        resume_same_line: bool,
        header_len: u16,
        header_sha256: String,
        window_len: u16,
        window_sha256: String,
    },
    GrokSqlite {
        turn_index: u64,
        resume_same_record: bool,
        anchored_turn_blob_sha256: String,
        prefix_chain_sha256: String,
    },
    OpenCode {
        generation: OpenCodeGeneration,
        primary_pos: u64,
        resume_same_record: bool,
        anchored_msg_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CursorPayload {
    pub(crate) v: u8,
    pub(crate) driver: String,
    /// Lowercase 64-character hex SHA-256 of `session_id`, binding the cursor
    /// cryptographically to `session_id` without embedding up to 1,024 UTF-8 /
    /// JSON-escaped identifier bytes inside the 2,048-character cursor budget.
    pub(crate) session_id_sha256: String,
    pub(crate) seq: u64,
    pub(crate) sub_item_ordinal: u16,
    pub(crate) anchor: CursorAnchor,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn compute_grok_prefix_sha256(turn_hashes: &[String]) -> String {
    let mut sha = Sha256::new();
    for h in turn_hashes {
        sha.update(h.as_bytes());
        sha.update(b"\n");
    }
    let digest = sha.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn is_lowercase_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn driver_matches_harness(driver: &str, harness: Harness) -> bool {
    matches!(
        (harness, driver),
        (Harness::Agy, "agy-sqlite-v1")
            | (Harness::OpenCode, "opencode-sqlite-v2")
            | (
                Harness::Grok,
                "grok-sqlite-v1" | "grok-session-directory-v1"
            )
            | (Harness::ClaudeCode, "claude-code-jsonl-v1")
            | (Harness::Codex, "codex-session-meta-v1")
    )
}

pub(crate) fn encode_cursor(payload: &CursorPayload) -> Result<String, TranscriptError> {
    let json = serde_json::to_vec(payload)
        .map_err(|_| TranscriptError::InvalidCursor("unable to serialize cursor"))?;
    let mut out = String::with_capacity(CURSOR_PREFIX.len() + (json.len() * 4).div_ceil(3));
    out.push_str(CURSOR_PREFIX);
    base64url_encode(&json, &mut out);
    if out.len() > MAX_CURSOR_CHARS {
        return Err(TranscriptError::InvalidCursor(
            "encoded cursor exceeds maximum length",
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn decode_and_validate_cursor(
    raw: &str,
    expected_harness: Harness,
    expected_session_id: &str,
) -> Result<CursorPayload, TranscriptError> {
    if raw.is_empty() || raw.len() > MAX_CURSOR_CHARS {
        return Err(TranscriptError::InvalidCursor(
            "cursor length is out of bounds",
        ));
    }
    let Some(body) = raw.strip_prefix(CURSOR_PREFIX) else {
        return Err(TranscriptError::InvalidCursor(
            "cursor version prefix is invalid",
        ));
    };
    let bytes = base64url_decode(body).ok_or(TranscriptError::InvalidCursor(
        "cursor base64url is invalid",
    ))?;
    let payload: CursorPayload = serde_json::from_slice(&bytes)
        .map_err(|_| TranscriptError::InvalidCursor("cursor payload JSON is invalid"))?;
    if payload.v != 0 {
        return Err(TranscriptError::InvalidCursor("unsupported cursor version"));
    }
    if !driver_matches_harness(&payload.driver, expected_harness) {
        return Err(TranscriptError::InvalidCursor(
            "cursor driver does not match requested harness",
        ));
    }
    if !is_lowercase_hex_64(&payload.session_id_sha256)
        || payload.session_id_sha256 != sha256_hex(expected_session_id.as_bytes())
    {
        return Err(TranscriptError::InvalidCursor(
            "cursor session_id does not match requested session_id",
        ));
    }
    if payload.seq > MAX_SAFE_SEQ {
        return Err(TranscriptError::InvalidCursor(
            "cursor seq exceeds IEEE-754 safe integer maximum",
        ));
    }
    if u64::from(payload.sub_item_ordinal) >= MAX_SUB_ITEMS_PER_RECORD {
        return Err(TranscriptError::InvalidCursor(
            "cursor sub_item_ordinal exceeds 4095",
        ));
    }
    match &payload.anchor {
        CursorAnchor::Jsonl {
            line_offset,
            next_line_offset,
            header_len,
            header_sha256,
            window_len,
            window_sha256,
            ..
        } => {
            if !matches!(
                payload.driver.as_str(),
                "agy-sqlite-v1"
                    | "grok-session-directory-v1"
                    | "claude-code-jsonl-v1"
                    | "codex-session-meta-v1"
            ) {
                return Err(TranscriptError::InvalidCursor(
                    "cursor anchor kind does not match driver",
                ));
            }
            if *line_offset > MAX_PRIMARY_POS || *next_line_offset < *line_offset {
                return Err(TranscriptError::InvalidCursor(
                    "cursor JSONL offsets are out of range",
                ));
            }
            if encode_seq(*line_offset, u64::from(payload.sub_item_ordinal)) != Some(payload.seq) {
                return Err(TranscriptError::InvalidCursor(
                    "cursor seq does not match JSONL line_offset and sub_item_ordinal",
                ));
            }
            if *header_len > 256
                || *window_len > 256
                || !is_lowercase_hex_64(header_sha256)
                || !is_lowercase_hex_64(window_sha256)
            {
                return Err(TranscriptError::InvalidCursor(
                    "cursor JSONL digest metadata is invalid",
                ));
            }
        }
        CursorAnchor::GrokSqlite {
            turn_index,
            anchored_turn_blob_sha256,
            prefix_chain_sha256,
            ..
        } => {
            if payload.driver != "grok-sqlite-v1" {
                return Err(TranscriptError::InvalidCursor(
                    "cursor anchor kind does not match driver",
                ));
            }
            if *turn_index > MAX_PRIMARY_POS {
                return Err(TranscriptError::InvalidCursor(
                    "cursor turn_index exceeds primary range",
                ));
            }
            if encode_seq(*turn_index, u64::from(payload.sub_item_ordinal)) != Some(payload.seq) {
                return Err(TranscriptError::InvalidCursor(
                    "cursor seq does not match turn_index and sub_item_ordinal",
                ));
            }
            if !is_lowercase_hex_64(anchored_turn_blob_sha256)
                || !is_lowercase_hex_64(prefix_chain_sha256)
            {
                return Err(TranscriptError::InvalidCursor(
                    "cursor Grok hash metadata is invalid",
                ));
            }
        }
        CursorAnchor::OpenCode {
            primary_pos,
            anchored_msg_id,
            ..
        } => {
            if payload.driver != "opencode-sqlite-v2" {
                return Err(TranscriptError::InvalidCursor(
                    "cursor anchor kind does not match driver",
                ));
            }
            if *primary_pos > MAX_PRIMARY_POS {
                return Err(TranscriptError::InvalidCursor(
                    "cursor primary_pos exceeds primary range",
                ));
            }
            if encode_seq(*primary_pos, u64::from(payload.sub_item_ordinal)) != Some(payload.seq) {
                return Err(TranscriptError::InvalidCursor(
                    "cursor seq does not match primary_pos and sub_item_ordinal",
                ));
            }
            if !is_valid_opencode_msg_id(anchored_msg_id) {
                return Err(TranscriptError::InvalidCursor(
                    "cursor anchored_msg_id is invalid",
                ));
            }
        }
    }
    Ok(payload)
}

/// Maximum UTF-8 byte length of an `OpenCode` message identifier admitted for
/// part lookup and cursor anchoring.
pub(crate) const MAX_OPENCODE_MSG_ID_BYTES: usize = 256;

/// Shared validation predicate for `OpenCode` message identifiers across both
/// message/part readers (`opencode.rs`) and cursor decoding.
pub(crate) fn is_valid_opencode_msg_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_OPENCODE_MSG_ID_BYTES && !id.chars().any(char::is_control)
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8], out: &mut String) {
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(B64_ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[(n & 0x3F) as usize]));
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(char::from(B64_ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[((n >> 12) & 0x3F) as usize]));
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(char::from(B64_ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[((n >> 6) & 0x3F) as usize]));
    }
}

fn b64_val(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a' + 26)),
        b'0'..=b'9' => Some(u32::from(byte - b'0' + 52)),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() % 4 == 1 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        let b0 = b64_val(chunk[0])?;
        let b1 = b64_val(chunk[1])?;
        let b2 = b64_val(chunk[2])?;
        let b3 = b64_val(chunk[3])?;
        let triple = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
        out.push(((triple >> 16) & 0xFF) as u8);
        out.push(((triple >> 8) & 0xFF) as u8);
        out.push((triple & 0xFF) as u8);
    }
    let rem = chunks.remainder();
    if rem.len() == 2 {
        let a = b64_val(rem[0])?;
        let b = b64_val(rem[1])?;
        if (b & 0x0F) != 0 {
            return None;
        }
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem.len() == 3 {
        let a = b64_val(rem[0])?;
        let b = b64_val(rem[1])?;
        let c = b64_val(rem[2])?;
        if (c & 0x03) != 0 {
            return None;
        }
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worst_case_encoded_cursors_stay_well_below_2048_chars() {
        let emoji_session_id = "\u{1F980}".repeat(256); // 256 scalars, 1,024 UTF-8 bytes
        let quoted_msg_id = "\"".repeat(MAX_OPENCODE_MSG_ID_BYTES); // 256 quotes -> 512 JSON bytes
        assert!(is_valid_opencode_msg_id(&quoted_msg_id));

        let sid_hash = sha256_hex(emoji_session_id.as_bytes());
        let max_hex = "f".repeat(64);

        let opencode_cursor = encode_cursor(&CursorPayload {
            v: 0,
            driver: "opencode-sqlite-v2".to_owned(),
            session_id_sha256: sid_hash.clone(),
            seq: MAX_SAFE_SEQ,
            sub_item_ordinal: 4095,
            anchor: CursorAnchor::OpenCode {
                generation: OpenCodeGeneration::V2,
                primary_pos: MAX_PRIMARY_POS,
                resume_same_record: false,
                anchored_msg_id: quoted_msg_id.clone(),
            },
        })
        .unwrap();
        assert!(
            opencode_cursor.len() <= 1100 && opencode_cursor.len() <= MAX_CURSOR_CHARS,
            "unexpected OpenCode worst-case cursor len: {}",
            opencode_cursor.len()
        );
        let decoded =
            decode_and_validate_cursor(&opencode_cursor, Harness::OpenCode, &emoji_session_id)
                .unwrap();
        assert!(matches!(
            decoded.anchor,
            CursorAnchor::OpenCode {
                ref anchored_msg_id,
                ..
            } if anchored_msg_id == &quoted_msg_id
        ));
        assert!(matches!(
            decode_and_validate_cursor(&opencode_cursor, Harness::OpenCode, "different-session"),
            Err(TranscriptError::InvalidCursor(_))
        ));

        let jsonl_cursor = encode_cursor(&CursorPayload {
            v: 0,
            driver: "grok-session-directory-v1".to_owned(),
            session_id_sha256: sid_hash.clone(),
            seq: MAX_SAFE_SEQ,
            sub_item_ordinal: 4095,
            anchor: CursorAnchor::Jsonl {
                line_offset: MAX_PRIMARY_POS,
                next_line_offset: u64::MAX,
                resume_same_line: false,
                header_len: 256,
                header_sha256: max_hex.clone(),
                window_len: 256,
                window_sha256: max_hex.clone(),
            },
        })
        .unwrap();
        assert!(jsonl_cursor.len() <= MAX_CURSOR_CHARS);
        decode_and_validate_cursor(&jsonl_cursor, Harness::Grok, &emoji_session_id).unwrap();

        let grok_cursor = encode_cursor(&CursorPayload {
            v: 0,
            driver: "grok-sqlite-v1".to_owned(),
            session_id_sha256: sid_hash,
            seq: MAX_SAFE_SEQ,
            sub_item_ordinal: 4095,
            anchor: CursorAnchor::GrokSqlite {
                turn_index: MAX_PRIMARY_POS,
                resume_same_record: false,
                anchored_turn_blob_sha256: max_hex.clone(),
                prefix_chain_sha256: max_hex,
            },
        })
        .unwrap();
        assert!(grok_cursor.len() <= MAX_CURSOR_CHARS);
        decode_and_validate_cursor(&grok_cursor, Harness::Grok, &emoji_session_id).unwrap();
    }
}
