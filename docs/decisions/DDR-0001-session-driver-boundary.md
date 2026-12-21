# DDR-0001: Keep Harness Formats Behind Session Drivers

Status: Proposed

## Provisional notes (status unchanged)

- 2026-09-07: every `DiscoveryWarning`
  carries a closed `code` (`source_missing`, `source_unreadable`,
  `source_changed_during_read`, `source_partially_enumerated`,
  `record_excluded_invalid_timestamp`, `source_refused_unsafe`). Caller-bound
  truncation stays on `sessions_truncated` / `scan_truncated` /
  `inconclusive`, never in the code enum. Contract ids stay `…/v0` while this
  decision is Proposed; promotion to a portable contract needs the normal
  maintainer decision recorded here.

## Context

Coding harnesses persist session metadata in unrelated, version-dependent
formats. Session discovery must evolve without changing the normalized output
contract or coupling callers to vendor storage layouts.

## Decision

Each harness format is implemented by a `SessionDriver`. A driver declares its
identity, harness, source format, and tested harness versions. It emits only the
normalized `crowprims/session-record/v0` shape and content-free diagnostics.

The registry permits multiple drivers for one harness. This leaves room for a
new driver when a harness changes formats rather than filling one parser with
unbounded compatibility branches.

`compatibility` describes only whether the selected crowprims driver has been
tested against the observed harness storage version. It does not attest that a
session is valid, live, owned by the current user, or safe to resume.

Normalized fields retain their source semantics through the `provenance`
object:

- `session_id`, `harness_version`, working directory, and timestamps are
  harness-reported metadata when that source exposes them.
- `source` identifies the local metadata container inspected by the driver.
- `observed_live` and `pid` come only from process/lease/file-descriptor
  evidence observed at the report's `observed_at`. A false value means not
  observed, never proven stopped; a true value is liveness observation (subject
  to OS PID reuse when corroborated by process name/lease alone), never
  incarnation-bound session ownership, resume proof, or controller authority.
- `driver` and `compatibility` are crowprims interpretation metadata.

Paths, session identifiers, process identifiers, and timestamps can reveal
host activity. Callers must treat the complete report as locally sensitive
metadata even though it contains no transcript or message bodies.

The initial identity search accepts at most 16 uniquely labeled exact strings.
An exact match is a case-sensitive, contiguous UTF-8 byte sequence within one
driver-owned file or database value. Values contain 1-256 bytes; labels contain
1-64 ASCII letters, digits, dots, underscores, or hyphens. Search bounds source
bytes, candidate sessions, returned matches, and OpenCode rows. Drivers inspect
their source representation solely to establish those matches. They never
return configured values, excerpts, or nearby content.

Positive matches remain positive when a later bound is reached and carry
`scan_truncated: true`. A bounded scan with no match is emitted under
`inconclusive`; it is not represented as a negative result. Regex, glob,
environment-name discovery, marker configuration files, and deeper forensic
search require separate safeguards and are outside this decision.

Process evidence comes from `sysprims-proc` (`DriverRegistry::discover`) or
caller-supplied `ObservedProcess` observations (`DriverRegistry::discover_with_processes`,
which never calls `sysprims_proc::snapshot()`, though `AgyDriver` still inspects
open `presence/<conversation-id>.lock` file descriptors via `sysprims_proc::list_fds`
for identified Agy PIDs). When caller-supplied observations omit command-line
arguments and an emitted session remains unbound on an `argv`-dependent liveness
or fallback path, the driver emits a content-free `source_partially_enumerated`
warning. Drivers never implement platform process inspection FFI and never act
on a discovered process.

## Consequences

- Harness format changes stay isolated.
- Consumers get one stable, provenance-labeled record.
- A session identifier or process match is observation, not identity proof.
- Transcript and message bodies are outside discovery. Search may compare
  bounded source bytes but never returns source content. Opt-in, read-only
  transcript reading and human text search live in the separate
  `crowprims-transcripts` sibling crate governed by
  [DDR-0004](DDR-0004-transcript-crate-boundary.md), which depends one-way on
  `crowprims-sessions` without widening this content-free boundary.
