//! Unicode `18.0.0` NFC normalization, Simple Case Folding (`CaseFolding.txt`
//! statuses `C` and `S`), and centered single-line snippet extraction.

pub use crate::case_folding_table::CASE_FOLDING_18_0_0_SHA256;
use crate::case_folding_table::SIMPLE_CASE_FOLD_TABLE;
use crate::scrub::scrub_display_text;
use icu_normalizer::ComposingNormalizerBorrowed;

/// Exact Unicode standard version applied to both NFC normalization and Simple Case Folding.
pub const UNICODE_VERSION: &str = "18.0.0";

/// Exact case-folding mode identifier emitted in `crowprims/session-text-search-report/v0`.
pub const CASE_FOLD_MODE: &str = "unicode_simple";

/// Maximum Unicode scalar values in a scrubbed match snippet.
pub const MAX_SNIPPET_SCALARS: usize = 240;

/// Apply 1:1 locale-independent Unicode `18.0.0` Simple Case Folding (`C` + `S`)
/// to a single Unicode scalar value.
#[must_use]
pub fn simple_case_fold(ch: char) -> char {
    match SIMPLE_CASE_FOLD_TABLE.binary_search_by_key(&ch, |&(src, _)| src) {
        Ok(idx) => SIMPLE_CASE_FOLD_TABLE[idx].1,
        Err(_) => ch,
    }
}

/// Normalize `raw` for text matching:
/// 1. Unicode `18.0.0` Normalization Form C (NFC) via `icu_normalizer`.
/// 2. 1:1 locale-independent Unicode `18.0.0` Simple Case Folding (`C` + `S`).
#[must_use]
pub fn normalize_for_match(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let nfc = ComposingNormalizerBorrowed::new_nfc().normalize(raw);
    let mut out = String::with_capacity(nfc.len());
    for ch in nfc.chars() {
        out.push(simple_case_fold(ch));
    }
    out
}

/// Normalize `raw` into `(nfc_string, folded_string)` where both strings have
/// identical Unicode scalar counts (1:1 scalar correspondence).
pub(crate) fn normalize_with_nfc_pair(raw: &str) -> (String, String) {
    if raw.is_empty() {
        return (String::new(), String::new());
    }
    let nfc = ComposingNormalizerBorrowed::new_nfc()
        .normalize(raw)
        .into_owned();
    let mut folded = String::with_capacity(nfc.len());
    for ch in nfc.chars() {
        folded.push(simple_case_fold(ch));
    }
    (nfc, folded)
}

/// Build a single-line, ANSI/control/Unicode-`BiDi` scrubbed snippet (`<= 240`
/// Unicode scalar values) centered around the first occurrence of
/// `needle_folded` inside `folded` (using the 1:1 scalar correspondence with
/// `nfc`).
pub(crate) fn extract_centered_snippet(
    nfc: &str,
    folded: &str,
    match_byte_in_folded: usize,
    needle_folded: &str,
) -> Option<String> {
    let match_scalar_start = folded.get(..match_byte_in_folded)?.chars().count();
    let needle_scalars = needle_folded.chars().count();

    // Slice a generous window of `nfc` around `match_scalar_start` so that even
    // after ANSI/control stripping and whitespace collapsing in `scrub_display_text`,
    // the matched term remains visible near the center of the `<= 240`-scalar excerpt.
    let prefix_budget = 80_usize;
    let window_start_scalar = match_scalar_start.saturating_sub(prefix_budget);
    let window_end_scalar = match_scalar_start
        .saturating_add(needle_scalars)
        .saturating_add(220);

    let mut start_byte = nfc.len();
    let mut end_byte = nfc.len();
    for (idx, (b_idx, _)) in nfc.char_indices().enumerate() {
        if idx == window_start_scalar {
            start_byte = b_idx;
        }
        if idx == window_end_scalar {
            end_byte = b_idx;
            break;
        }
    }
    if start_byte > end_byte {
        start_byte = 0;
    }

    let window = &nfc[start_byte..end_byte];
    let scrubbed = scrub_display_text(window, MAX_SNIPPET_SCALARS);
    if scrubbed.is_empty() {
        None
    } else {
        Some(scrubbed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_folding_table::{CASE_FOLDING_18_0_0_SHA256, SIMPLE_CASE_FOLD_TABLE};
    use crate::cursor::sha256_hex;

    const VENDORED_CASE_FOLDING_TXT: &[u8] = include_bytes!("../data/CaseFolding-18.0.0.txt");

    #[test]
    fn vendored_case_folding_18_0_0_sha256_and_1_to_1_table_regeneration_match() {
        let actual_sha = sha256_hex(VENDORED_CASE_FOLDING_TXT);
        assert_eq!(
            actual_sha, CASE_FOLDING_18_0_0_SHA256,
            "CaseFolding-18.0.0.txt SHA-256 mismatch"
        );
        assert_eq!(
            actual_sha,
            "a004797658a457bec4dc11683e39f69249ea3b595b752dbea6721c4c9f587b0d"
        );

        let text = std::str::from_utf8(VENDORED_CASE_FOLDING_TXT).expect("valid UTF-8");
        assert_eq!(
            text.lines().next().map(str::trim),
            Some("# CaseFolding-18.0.0.txt")
        );

        let mut expected_pairs = Vec::new();
        let mut saw_turkish_t = 0_usize;
        let mut saw_full_f = 0_usize;
        for line in text.lines() {
            let body = line.split('#').next().unwrap_or("").trim();
            if body.is_empty() {
                continue;
            }
            let fields: Vec<&str> = body.split(';').map(str::trim).collect();
            assert!(fields.len() >= 3, "malformed CaseFolding line: {line}");
            match fields[1] {
                "C" | "S" => {
                    let src_u32 = u32::from_str_radix(fields[0], 16).expect("src hex");
                    let dst_u32 = u32::from_str_radix(fields[2], 16).expect("dst hex");
                    let src = char::from_u32(src_u32).expect("src scalar");
                    let dst = char::from_u32(dst_u32).expect("dst scalar");
                    expected_pairs.push((src, dst));
                }
                "T" => saw_turkish_t += 1,
                "F" => saw_full_f += 1,
                other => panic!("unexpected CaseFolding status {other}"),
            }
        }

        assert!(saw_turkish_t > 0, "expected T mappings in CaseFolding.txt");
        assert!(saw_full_f > 0, "expected F mappings in CaseFolding.txt");
        assert_eq!(
            expected_pairs.as_slice(),
            SIMPLE_CASE_FOLD_TABLE.as_slice(),
            "compiled SIMPLE_CASE_FOLD_TABLE drifted from CaseFolding-18.0.0.txt C+S entries"
        );
    }

    #[test]
    fn unicode_18_0_0_nfc_and_simple_case_fold_conformance_pairs() {
        // 1) Latin diaeresis & NFC vs NFD accented Latin:
        assert_eq!(normalize_for_match("ÜBER"), normalize_for_match("über"));
        assert_eq!(
            normalize_for_match("caf\u{00E9}"),
            normalize_for_match("CAFE\u{0301}")
        );

        // 2) Greek medial/final sigma equivalence (`Σ`, `σ`, `ς` all fold to `σ` under C+S):
        assert_eq!(
            normalize_for_match("ΟΔΥΣΣΕΥΣ"),
            normalize_for_match("ὀδυσσεύς")
                .replace('ὀ', "ο")
                .replace('ύ', "υ")
        );
        assert_eq!(simple_case_fold('Σ'), 'σ');
        assert_eq!(simple_case_fold('ς'), 'σ');

        // 3) Cyrillic case pairs (`Ж` / `ж`):
        assert_eq!(normalize_for_match("Журнал"), normalize_for_match("журнал"));

        // 4) German sharp s (`ß` stays `ß` under 1:1 Simple Case Folding; `ẞ` U+1E9E folds to `ß` under `S`!):
        assert_eq!(normalize_for_match("Fuß"), "fuß");
        assert_ne!(normalize_for_match("Fuß"), normalize_for_match("FUSS"));
        assert_eq!(normalize_for_match("FUẞ"), "fuß");

        // 5) Locale-independent Turkish I (`T` mappings excluded):
        //    `I` (U+0049) -> `i` (U+0069); `İ` (U+0130) stays `İ` (does not expand or map to dotless `ı`);
        //    `ı` (U+0131) stays `ı` (does not conflate with `i`).
        assert_eq!(simple_case_fold('I'), 'i');
        assert_eq!(simple_case_fold('\u{0130}'), '\u{0130}');
        assert_eq!(simple_case_fold('\u{0131}'), '\u{0131}');
        assert_ne!(
            normalize_for_match("\u{0131}stanbul"),
            normalize_for_match("istanbul")
        );

        // 6) Kelvin sign `K` (U+212A) folds to `k` under NFC (`K`) -> `k`:
        assert_eq!(normalize_for_match("\u{212A}elvin"), "kelvin");

        // 7) CJK preserved without NFKC symbol conflation:
        assert_eq!(
            normalize_for_match("日本語セッション検索"),
            "日本語セッション検索"
        );
    }
}
