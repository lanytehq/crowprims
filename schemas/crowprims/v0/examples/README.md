# Recovery census contract examples

The `recovery-observation-*` documents are a separate proposed
single-identity metadata observation. Its request names an explicit root and
native identity tuple; its report contains one freshly observed session
record and bounded work. The failure includes spent work without a locator.
The matching structural rejects are under `../rejects/`. These examples do
not imply implementation or content-open authority.

These documents are synthetic and describe a proposed operation. Requests,
reports, and failures must validate against their matching schemas. No
implementation or live census is implied.

`../rejects/` has four schema-level rejects: unknown field, unsupported
contract version, invalid limit, and conflicting completeness reasons. Sixteen
semantic rejects cover malformed request/output time, inverted time,
missing/extra roots, relative/traversal roots or cwd paths, wrong root type,
inconsistent report counters, coverage, totals and selection provenance, and a
report byte budget too small for the mandatory envelope. JSON Schema `format`
is annotation-only under the repo's default validator; a validator that
asserts formats may reject the two malformed-time fixtures earlier. The
proposed Rust request validator or report constructor must reject every
semantic case for both Rust-built and decoded JSON. These paths do not exist
yet, so these are review fixtures rather than passing executable tests. The
wrong-root-type fixture
assumes `/synthetic/opencode-directory` is a directory, not a SQLite file.

The complete report shows a session created in an old date folder but selected
by its recent `updated_at`. The complete truncated and byte-limited reports
have two known matches but return one row; examination remains complete and
`output_limits` identifies the output cause. The partial report has zero
returned rows and `matched_total: null`; it is not a complete negative.

The unknown-time report has no source times, valid null provenance, an
`unknown` selection, and an uncapped included-unknown count. The invalid-updated
report normalizes malformed updated time to null, falls back to valid created
time, and counts the sanitization while the completed walk remains complete.
The equivalent-instants report uses two RFC 3339 offsets for one instant;
ordering must tie on parsed time and then use the stable identity keys.
The Windows request uses drive-rooted Codex and OpenCode source roots. These
paths and all identifiers are synthetic.

The tiny-report-budget request is structurally valid but must fail admission
with the example `invalid_request` failure because the mandatory envelope
cannot fit. A request whose mandatory envelope fits but whose first ranked
row cannot fit must yield the example `report_limit` render failure.
Implementation proof must measure the conservative mandatory-envelope bound
at exactly its byte length and one byte below, then repeat
with a multibyte character and a string requiring JSON escaping. The exact
boundary must admit the envelope; one-under must fail admission.
Output-only byte pressure must leave `examination_complete` true while naming
`report_bytes_limit`; a source record over `max_record_bytes` must make
coverage partial. These are future executable checks, not claims about code
already present.
