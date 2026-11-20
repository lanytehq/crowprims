# DDR-0003: Targeted Recovery Observation

Status: Proposed

## Context

`recovery_census` can discover a bounded set of session identities without
opening conversation content. A content reader must then observe an identical
identity again before opening a selected session. Repeating a full census for
each selected file can visit the same siblings quadratically. A selected
directory containing 2,500 session files can require roughly 6.25 million
entry visits to re-observe all of them, beyond a consumer's 1 million-entry
global budget. Changing the caller's result cap does not solve this work bound.

## Proposed decision

Add `recovery_observe_identity`, a separate content-free library operation for
Codex and Grok session files already selected by a caller's admitted census.
It accepts one explicit `source_root`, one native identity tuple
`(harness, driver, session_id, source.kind, source.locator)`, and bounded
metadata, record, report, and elapsed limits. The request, report, and failure
have repository-local `crowprims/recovery-observation-*/v0` schemas. The
operation reuses the respective recovery-census driver's metadata extraction
and record normalization; it does not reimplement that logic in a consumer.
Existing `list`, `get`, `search`, and `recovery_census` contracts are unchanged.

The target locator must be native absolute, have no dot components, lie
strictly beneath the admitted native-absolute root, and match the harness's
native source shape: Codex `rollout-*.jsonl` or Grok
`<percent-encoded-cwd>/<session-id>/summary.json`. The declared driver and
source kind must match the harness. The session ID in the observed metadata or
path must equal the requested ID. Reject a crafted under-root filename or a
driver/format mismatch with a typed content-free failure. The operation does
not accept a census report or claim that the caller's tuple was census
observed; the consumer must prove that separately. A metadata match is an
observation, never authorization to open conversation content.

Validate the root and every existing path component without following
symlinks or Windows reparse points. Open only the selected metadata leaf,
with no directory walk and no sibling metadata reads. Use the same guarded
open and before/after file-identity and mutation checks as the census driver.
If the leaf changes, disappears, becomes a link, exceeds a budget, or yields
a different identity, return the corresponding typed failure. Do not emit a
successful report from partial metadata. The Codex first `session_meta`
record is bounded by `max_record_bytes` and `max_metadata_bytes`; Grok's
identity and working directory come from the native path and file metadata
as in census. The operation does not parse or hash `summary.json` content.
Source timestamps are sanitized with the same rules as census.

The success report contains exactly one fully observed `SessionRecord`,
observation times, and work counters. `entries_visited` is always zero;
`metadata_reads` includes every attempted metadata operation along the path
and selected leaf, including failures, and `metadata_bytes_read` counts every
source byte read for metadata. A failure carries the same work counters so a
consumer can debit global limits after failed attempts. Budget exhaustion is
a failure, never a complete negative. `report_bytes` measures compact UTF-8
JSON of the report and must fit `max_report_bytes`. Cancellation and elapsed
checks occur between bounded units; blocking OS calls may exceed the
cooperative deadline. Both Rust-built and JSON requests pass the same semantic
validator; deserialization alone is not admission. Failures are constructed
from fixed code/detail/retryability triples. No caller input, locator, session
ID, metadata, or OS error string enters `detail`.

This operation does not create a live-content grant, read a transcript, or
provide a session chooser. A consumer that uses it before content open must
first select a tuple emitted by an admitted census partition, then compare
all five fields of the fresh observed tuple, debit both successful and failed
work, and repeat its own no-follow/source-change checks at content open. A
residual observation-to-content-open window remains: this report does not
bind a later content handle. The consumer's guarded open and post-read checks
remain authoritative. A portable file-identity token is deferred from v0;
any future optional host-local equality aid must be non-persistent,
non-authoritative, and allowed to be unknown on platforms without a stable
basis.

## Acceptance vectors

- A selected Codex or Grok leaf under a dense sibling directory yields the
  identical normalized record with zero directory entries visited.
- A forged under-root path, mismatched driver/kind/session ID, relative or
  dot-component path, symlink/reparse component, and changed leaf all fail
  without opening conversation content.
- A metadata read or deadline failure reports the exact work spent; no report
  claims success from an incomplete record.
- A consumer can reject a tuple absent from its admitted census before calling
  this operation, and rejects a changed tuple before content open.
- Native Linux, macOS, and Windows tests cover path shape, no-follow behavior,
  source change, counter conservation, and text/JSON diagnostic separation.

The Grok observation does not hash `summary.json`; adding that read would
change the current census identity basis and belongs in a separately reviewed
reader extension if needed.
