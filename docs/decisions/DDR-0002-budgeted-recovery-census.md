# DDR-0002: Budgeted Recovery Census

Status: Proposed

## Context

The existing `list`, `get`, and `search` operations stop discovery at a caller
session count. Drivers may sort only the encountered subset, and a busy first
driver can consume the shared budget before another harness is examined. A
recent-results request therefore cannot claim to return the newest matching
sessions on the host. The existing `v0` contracts and Rust operations retain
their current meaning.

## Proposed decision

Add a separately named `recovery_census` library operation with repository-local
`crowprims/recovery-census-{request,report,failure}/v0` contracts. Its CLI face
accepts one structured request document and renders the same report in text or
JSON. The library admits both Rust-built and decoded requests through one
validation path. Deserialization alone is not admission. This proposal does not
change `DiscoveryRequest::max_sessions`, `DiscoveryReport`, or the existing
strict schemas.

The request selects one or more distinct harnesses and supplies an explicit
root for each selected harness. Extra or missing roots, relative roots,
unsupported versions, unknown fields, invalid enum values, inverted time
ranges, malformed RFC 3339 request times, and zero or out-of-range limits are
refused by the shared Rust validator, even when a JSON Schema validator treats
`format` as annotation. Roots are source configuration, not proof of session
ownership. A caller may set an exact or
component-aware subtree working-directory filter; a sibling path prefix is
never a subtree match. `cwd.path` follows the same native-absolute and
no-dot-component admission rules as `source_roots`.

`source_roots` names the harness-owned data root directly, not the user's home.
The operation does not append a second guessed home layout:

| Harness | Root kind | Current home-relative store | Members below the root |
| --- | --- | --- | --- |
| Agy | directory or regular SQLite file | `.gemini/antigravity-cli` / `conversation_summaries.db` | Directory root: `conversation_summaries` top-level rows (`nesting_depth == 0`) + `conversations/<conversation-id>.db`; regular SQLite file root: `conversation_summaries` top-level rows in that single file only (no sibling `conversations/` traversal) |
| Claude Code | directory | `.claude/projects` | `<encoded-cwd>/<session-id>.jsonl`; skip `subagents/` |
| Codex | directory | `.codex/sessions` | `YYYY/MM/DD/rollout-*.jsonl` |
| Grok | directory or regular SQLite file | `.grok` / `.grok/agent-host` / `.grok/sessions` / `data.sqlite` | Directory root: 2.x `data.sqlite` `ItemTable` + `sessions/<session-id>/session.sqlite` (and/or 1.x `<percent-encoded-cwd>/<session-id>/summary.json` under `.grok`); regular SQLite file root: `ItemTable` rows in that single file only (no sibling `sessions/` traversal) |
| OpenCode | regular SQLite file | `.local/share/opencode/opencode.db` | `session_v2` or `session` rows in that file |

Supplying a regular SQLite file path always bounds examination strictly to that
file and its `-wal`/`-shm` sidecars; compound index-plus-directory traversal
occurs only when the caller supplies the enclosing store directory.

Native absolute paths are required (`/` on Unix; a drive-rooted or UNC path
on Windows). Reject `.` and `..` components and Windows drive-relative paths;
compare working-directory paths by native components without trusting a string
prefix. The named root and traversed children must not follow untrusted
symlinks or Windows reparse points. Known ambient OS aliases need an explicit
trusted mapping at admission; do not silently canonicalize a caller-supplied
link. The opened root's type must match the table. A missing, wrong-type,
unreadable, or unsupported root is a named partial outcome or typed failure,
never a complete empty result.

`updated_at` is the preferred selection and ordering time; a valid
`created_at` is the fallback when updated time is missing or invalid. Parse and
compare instants, so equivalent RFC 3339 offset spellings tie. The new
operation normalizes an invalid source timestamp to `null` with matching
provenance `null` in its composed `SessionRecord`; it never emits an invalid
date-time that violates the existing session-record schema. A bounded
`invalid_timestamp` failure sample and uncapped per-driver normalization
counters preserve the fact that source metadata was malformed without returning
its bytes. The existing v0 operation is unchanged. Each result records the
selected time and whether it came from
updated, created, or neither. A source path date is never used to prune by last
activity. A timestamp is an observed metadata claim, not proof of a
conversation event. `from_inclusive` and `before_exclusive` use parsed RFC 3339
instants. With both times missing/invalid, `unknown: include` retains the
record after known-time rows; `exclude` drops it. Timestamp sanitization is a
record-level fact, not a walk-level coverage gap. Completion does not prove a
corrupted timestamp was historically outside the requested interval.

Each selected harness receives an equal share of exactly four examination
limits: `max_entries`, `max_metadata_reads`, `max_candidates`, and
`max_metadata_bytes`. Use integer division, with the remainder assigned in
canonical harness order
(`agy`, `claude-code`, `codex`, `grok`, `opencode`). Within one harness, registered
drivers applicable to the supplied root split its share equally, with the
remainder assigned by descending priority then ascending driver ID (when all
drivers of a harness decline applicability, all remain selected so missing or
invalid roots still report explicit driver failures). `max_results`, `max_warnings`,
`max_report_bytes`, and `max_elapsed_ms` remain global; `max_record_bytes`
applies to each source metadata record before parsing. No redistribution
occurs in this version. A zero share means `executed: false` and
`budget_unallocated`, never an empty complete scan. Elapsed time and
cancellation are global; stop checks
occur between bounded units. Blocking filesystem or SQLite calls may exceed
the requested elapsed time, so it is a cooperative work limit, not a hard
deadline. Per-driver counters and stop reasons expose the actual coverage.
At most 64 driver coverage entries fit this contract; exceeding that bound is
an explicit failure, never a silently omitted driver.

The driver must examine the selected metadata universe within these limits and
retain the best `max_results` matching records in bounded memory, with a
deterministic `(selection_time descending, harness, session_id, driver,
source.locator, canonical record bytes)` tie break. Distinct observations are
not silently deduplicated; exact duplicates may appear and count separately.
The output byte limit bounds retained data as well as result count. When
`max_results` omits matches after a complete examination, set
`results_truncated: true`, include `results_limit` in `output_limits`, and keep
`examination_complete: true`. An incomplete
examination returns newest *among examined* and never claims global newest-N.

Byte counts use compact UTF-8 JSON with object keys in schema property order,
no insignificant whitespace, and JSON escaping for required characters.
Those canonical record bytes are the final ordering tie breaker; the same
encoding measures the serialized report, including escaped strings and
multibyte text. Admission computes a conservative upper bound for the mandatory
report envelope from the selected driver descriptors and bounded field sizes:
contract, times, every coverage entry with maximal counters/reasons, flags,
output limits, empty arrays, and nullable total. If this cannot fit
`max_report_bytes`, reject the request before examination with
`invalid_request`/`admit`. Otherwise reserve the actual envelope and consider
ranked rows in order, returning the longest prefix that fits;
`results_truncated` is true if any accepted row is omitted, with
`output_limits` naming `results_limit`, `report_bytes_limit`, or both. If an
accepted first ranked row cannot fit, return `report_limit`/`render` outside
the report budget; do not emit an empty complete report. Optional failures are
then included up to `max_warnings` and remaining bytes;
`warnings_truncated` records the cut. Byte pressure on output does not change
`examination_complete`; exhausting `max_record_bytes` or an examination
byte budget does. A report that cannot fit its mandatory coverage is never
silently truncated.

## Accounting and failure rules

Counters are per driver, nonnegative, and never warning-capped.
`entries_visited` counts each directory entry inspected, including directories,
excluded entries, and duplicates.
`metadata_reads` counts attempted filesystem metadata or SQLite candidate
metadata reads, including failures; in compound SQLite stores that pair an
index row with a per-session SQLite database for the same `session_id` (Grok
2.x `data.sqlite` + `sessions/<id>/session.sqlite`, Agy
`conversation_summaries.db` + inline `conversations/<id>.db` fallback), one
candidate read unit covers the index row plus at most one per-session SQLite
metadata read for that same candidate while every byte read from both sources
debits `metadata_bytes_read`. `candidates_examined` counts candidate session records
whose metadata inspection began, before filters. `accepted_candidates` counts
records passing filters, including duplicate observations. `returned_count`
counts final report rows attributed to that driver after the output cap.
`metadata_bytes_read` counts bytes actually read from metadata sources; it is
zero for operations that inspect metadata without
reading file bytes. None of these is a total-session count.
`invalid_timestamps` counts source time values present but unparseable and
sanitized to null (two malformed fields on one record count twice).
`unknown_time_excluded` counts candidate observations passing the cwd filter
whose selected time is absent/null and are dropped by `time.unknown=exclude`.
`unknown_time_included` counts candidate observations passing the cwd filter
with absent/null selected time retained by `time.unknown=include`. The latter
two are mutually exclusive per observation and do not count a record that fell
outside a known time bound.

`matched_total` is a known total of matching observations under the admitted
normalized-time and unknown-time policy, including duplicates, only when all
selected drivers finished the metadata walk without source/stop gaps; otherwise
it is `null`. It is not a count of distinct sessions or a known total for the
true historical interval, and may exceed `sessions.length`.
`results_truncated` means the output cap omitted matches.
`examination_complete` means the selected universe was
examined without gaps. The two flags are independent. Each driver reports
`requested`, `executed`, `complete`, counters, its allocated bounds, and a
closed list of stop reasons. `reasons` is exactly `["complete"]` if and only
if that coverage entry has `complete: true`; a partial entry has one or more
gap/stop reasons and never contains `complete`. A missing compatible driver
has `driver: null`, `executed: false`, `complete: false`, and
`unsupported_driver`; a selected driver has its stable ID even when its
allocated share is zero and it was not executed. `driver: null` is permitted
only when `executed: false`. A driver reason `invalid_timestamp` denotes a
stopped walk; per-record timestamp normalization alone never adds that reason.
No two coverage entries may have the same `(harness, driver)` pair. Overall
`examination_complete` is true only when every selected coverage entry is
complete and no walk-level source gap is recorded. A record-level malformed
timestamp increments normalization counters and may appear in a bounded
failure sample, but does not by itself change `complete`, `reasons`,
`examination_complete`, or `matched_total`. Inaccessible roots, unsupported
drivers, source mutation, cancellation, and work exhaustion are explicit
partial outcomes or a typed failure; they cannot become an empty complete
success. Source stores are mutable, so `observed_from`/`observed_through`
describe an observation interval, not an atomic host snapshot.

The report constructor checks cross-field facts that JSON Schema cannot:
observation interval order, coverage for every selected driver without duplicate
`(harness, driver)` pairs, counter limits including the uncapped normalization
counts, exact complete/reasons equivalence, sum of returned rows,
`matched_total` nullability, output-limit flags, selection-time provenance,
and complete/partial flag consistency. Live census production validates against
the actual driver applicability observed on `source_roots` at scan start.
Stateless report decoding (`RecoveryCensusReport::from_json` / `validate`) does
not re-stat `source_roots` on disk — so stored reports remain decodable after
roots move or vanish — and instead verifies exact budget-share arithmetic and
counter invariants across the report's declared `coverage` entries (requiring at
least one registered driver per requested harness). Consumers that need
assurance that a particular multi-driver set was examined on a mixed root must
compare `coverage` against their expected driver IDs. `failures` is capped by `max_warnings`;
`warnings_truncated` records omitted diagnostics without converting a partial
result to complete.

Failures use a stable code, operation, optional harness/driver, nullable
retryability, and a bounded content-free detail. No source body, marker value,
or transcript enters a failure. Admission refusal produces a failure directly;
partial source failures may be included in a report. The library and CLI
preserve the same semantics and diagnostics.

## API and compatibility sketch

The proposed Rust surface is `RecoveryCensusRequest` with `validate() ->
Result<AdmittedRecoveryCensus, RecoveryCensusFailure>`, plus
`DriverRegistry::recovery_census(&AdmittedRecoveryCensus, &Cancellation) ->
Result<RecoveryCensusReport, RecoveryCensusFailure>`. The JSON adapter decodes
the request and calls the same validator. The CLI supplies a structured
`--request` file; any additional query flags are rejected rather than silently
overriding file fields. Text and JSON renderers consume one report object.
Exact type names and cancellation plumbing may be refined in implementation
review without changing contract semantics.

The schemas live alongside existing `v0` files. The report composes the
existing session-record schema; it does not copy or bump it. References resolve
offline from this directory. No `crucible` contract promotion, crates.io
publication, release, or FFI is part of this proposal. A downstream consumer
adopts a separately reviewed revision and pin; temporary local Cargo overrides
are never committed.

## Proof required before implementation

Review the request/report/failure schemas, positive and rejection examples,
counter units, resource caps, tie breaking, and compatibility plan with code and
architecture reviewers. Implementation then needs a mixed-harness 2,500-session synthetic
case with the relevant target encountered last, an old Codex date folder with
recent metadata update, equal-timestamp and duplicate cases, exact budget
boundaries, unknown time, mutation and unreadable entries, and a first driver
that has many irrelevant candidates. OpenCode marker isolation must be
reproduced against session-scoped SQLite rows before changing its current
driver. Existing v0 fixtures and operations must remain unchanged.
