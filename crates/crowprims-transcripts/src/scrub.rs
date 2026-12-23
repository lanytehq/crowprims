//! Display scrubbing and UTF-8 / Unicode-scalar truncation helpers.

/// Return `true` if `ch` is a Unicode bidirectional format, override, or isolate
/// control character.
#[must_use]
pub const fn is_bidi_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Strip ECMA-48 / ANSI escape sequences, C0/C1 control characters, and Unicode
/// `BiDi` format controls from `raw`, collapsing runs of horizontal/vertical
/// whitespace into single ASCII spaces, trimming leading/trailing spaces, and
/// capping to at most `max_scalars` Unicode scalar values.
#[must_use]
pub fn scrub_display_text(raw: &str, max_scalars: usize) -> String {
    if max_scalars == 0 || raw.is_empty() {
        return String::new();
    }
    let stripped = strip_ansi_and_controls(raw, true);
    let trimmed = stripped.trim_matches(' ');
    truncate_scalars_cow(trimmed, max_scalars)
}

/// Strip ECMA-48 / ANSI escape sequences, non-newline C0/C1 control characters,
/// and Unicode `BiDi` format controls while preserving `\n` line breaks (converting
/// `\r\n` and bare `\r` to `\n` and `\t` to `' '`).
#[must_use]
pub fn scrub_multiline_terminal_text(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    strip_ansi_and_controls(raw, false)
}

fn strip_ansi_and_controls(raw: &str, single_line: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut prev_space = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            skip_esc_sequence(&mut chars);
            continue;
        }
        if ch == '\u{009B}' {
            skip_csi_body(&mut chars);
            continue;
        }
        if is_bidi_format_char(ch) {
            continue;
        }
        if single_line {
            if matches!(ch, '\r' | '\n' | '\t' | ' ' | '\u{2028}' | '\u{2029}') {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
                continue;
            }
            if ch.is_control() {
                continue;
            }
            prev_space = false;
            out.push(ch);
        } else {
            if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push('\n');
                continue;
            }
            if ch == '\n' {
                out.push('\n');
                continue;
            }
            if ch == '\t' {
                out.push(' ');
                continue;
            }
            if ch.is_control() {
                continue;
            }
            out.push(ch);
        }
    }
    out
}

fn skip_esc_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let Some(&next) = chars.peek() else {
        return;
    };
    match next {
        '[' => {
            let _ = chars.next();
            skip_csi_body(chars);
        }
        ']' | 'P' | 'X' | '^' | '_' => {
            let _ = chars.next();
            while let Some(c) = chars.next() {
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
                if c == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
        }
        c if ('\x20'..='\x7E').contains(&c) => {
            let _ = chars.next();
        }
        _ => {}
    }
}

fn skip_csi_body(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if ('\x30'..='\x3F').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if ('\x20'..='\x2F').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    if let Some(&c) = chars.peek() {
        if ('\x40'..='\x7E').contains(&c) {
            let _ = chars.next();
        }
    }
}

/// Truncate `raw` to at most `max_bytes` UTF-8 bytes at a valid Unicode scalar
/// boundary, returning `(truncated_string, was_truncated)`.
#[must_use]
pub fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    (raw[..end].to_owned(), true)
}

/// Truncate `raw` to at most `max_scalars` Unicode scalar values.
#[must_use]
pub fn truncate_scalars_cow(raw: &str, max_scalars: usize) -> String {
    for (count, (byte_idx, _)) in raw.char_indices().enumerate() {
        if count == max_scalars {
            return raw[..byte_idx].to_owned();
        }
    }
    raw.to_owned()
}

/// Ensure a required identifier (`tool_name`, `event_kind`) is non-empty and
/// contains at most `max_scalars` Unicode scalar values.
#[must_use]
pub fn clamp_non_empty_identifier(raw: &str, max_scalars: usize, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return truncate_scalars_cow(fallback, max_scalars);
    }
    truncate_scalars_cow(trimmed, max_scalars)
}

/// Clamp an optional identifier (`model`, `call_id`, optional `tool_name`) to
/// at most `max_scalars` Unicode scalar values, converting empty strings to `None`.
#[must_use]
pub fn clamp_optional_identifier(raw: Option<&str>, max_scalars: usize) -> Option<String> {
    let val = raw?;
    if val.is_empty() {
        return None;
    }
    Some(truncate_scalars_cow(val, max_scalars))
}

/// Decode `bytes` when valid UTF-8, or decode its longest valid UTF-8 prefix
/// when a byte-bounded slice (`substr(CAST(col AS BLOB), 1, cap)`) cut across a
/// trailing multi-byte UTF-8 sequence. Returns `None` if invalid UTF-8 bytes
/// occur earlier in the slice.
pub(crate) fn decode_utf8_byte_prefix(bytes: &[u8]) -> Option<&str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s),
        Err(err) => {
            if err.error_len().is_none() {
                std::str::from_utf8(&bytes[..err.valid_up_to()]).ok()
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_display_text_strips_ansi_controls_and_bidi_and_collapses_lines() {
        let dirty = " \x1b[31mHello\x1b[0m\u{202E}\n\tworld\x1b]0;title\x07!\u{2066} ";
        assert_eq!(scrub_display_text(dirty, 256), "Hello world!");
    }

    #[test]
    fn truncate_utf8_bytes_preserves_multibyte_scalar_boundaries() {
        let text = "a\u{00e9}\u{1F600}z"; // 1 + 2 + 4 + 1 = 8 bytes
        let (s, trunc) = truncate_utf8_bytes(text, 5);
        assert!(trunc);
        assert_eq!(s, "a\u{00e9}");
        let (full, trunc2) = truncate_utf8_bytes(text, 8);
        assert!(!trunc2);
        assert_eq!(full, text);
    }
}
