# crowprims documentation

Observation-only session discovery. These notes sit behind the root
[README](../README.md).

- [`decisions/ADR-0001-controller-crate-boundary.md`](decisions/ADR-0001-controller-crate-boundary.md)
  defines a separate controller crate for owned native session operations. The
  census crates and CLI stay observation-only; discovery never confers control.
- [`decisions/ADR-0002-release-identity-and-tags.md`](decisions/ADR-0002-release-identity-and-tags.md)
  defines the release identity (one signed tag, committed public pins) and the
  verified immutable publication; [`security/README.md`](security/README.md)
  states what a verifier checks.

- [`decisions/DDR-0001-session-driver-boundary.md`](decisions/DDR-0001-session-driver-boundary.md)
  defines the driver and normalization boundary.
- [`decisions/DDR-0002-budgeted-recovery-census.md`](decisions/DDR-0002-budgeted-recovery-census.md)
  proposes a separately named bounded recovery census; it is a contract draft,
  with no implementation in this cut.
- [`decisions/DDR-0003-targeted-recovery-observation.md`](decisions/DDR-0003-targeted-recovery-observation.md)
  proposes a bounded single-identity metadata observation without a sibling
  directory walk.
- [`decisions/DDR-0004-transcript-crate-boundary.md`](decisions/DDR-0004-transcript-crate-boundary.md)
  defines the one-way crate boundary, per-harness allowlists, and zero-disk-write
  controls for the opt-in `crowprims-transcripts` reader and text search.
- [`../schemas/crowprims/transcripts/v0/session-transcript-page.schema.json`](../schemas/crowprims/transcripts/v0/session-transcript-page.schema.json)
  and [`session-text-search-report.schema.json`](../schemas/crowprims/transcripts/v0/session-text-search-report.schema.json)
  define the opt-in normalized transcript page and text-search report contracts.
- [`../schemas/crowprims/v0/session-record.schema.json`](../schemas/crowprims/v0/session-record.schema.json)
  defines one normalized observation.
- [`../schemas/crowprims/v0/session-discovery-report.schema.json`](../schemas/crowprims/v0/session-discovery-report.schema.json)
  defines the complete list response.
- [`../schemas/crowprims/v0/identity-search-report.schema.json`](../schemas/crowprims/v0/identity-search-report.schema.json)
  defines content-free positive and inconclusive search outcomes.
- [`../schemas/crowprims/v0/recovery-census-request.schema.json`](../schemas/crowprims/v0/recovery-census-request.schema.json),
  [`report`](../schemas/crowprims/v0/recovery-census-report.schema.json), and
  [`failure`](../schemas/crowprims/v0/recovery-census-failure.schema.json)
  define the proposed recovery census packet. Valid and rejected examples are
  in `schemas/crowprims/v0/examples/` and `rejects/`.
- [`../schemas/crowprims/v0/recovery-observation-request.schema.json`](../schemas/crowprims/v0/recovery-observation-request.schema.json),
  [`report`](../schemas/crowprims/v0/recovery-observation-report.schema.json), and
  [`failure`](../schemas/crowprims/v0/recovery-observation-failure.schema.json)
  define the targeted observation proposal, with synthetic examples and
  structural rejects under the same schema directory.
- [`contracts/crucible-agent-interface-pin.md`](contracts/crucible-agent-interface-pin.md)
  pins the 3leaps/crucible v0.2.7 agent-interface vocabulary vendored under
  `vendor/`.
- [`evidence/codex-app-server-stdio/README.md`](evidence/codex-app-server-stdio/README.md)
  is a bounded exact-build capture of the Codex app-server stdio dialect
  (evidence only; not a compatibility claim).
- [`evidence/grok-build-acp-v1-stdio/README.md`](evidence/grok-build-acp-v1-stdio/README.md)
  is a bounded exact-build capture of the Grok Build ACP v1 stdio dialect
  (evidence only; not a compatibility claim).
- [`evidence/opencode-http-v2-serve/README.md`](evidence/opencode-http-v2-serve/README.md)
  is a bounded exact-build capture of the OpenCode v2 HTTP `/api/*` and
  `/api/event` SSE surface (evidence only; not a compatibility claim).
- [`evidence/claude-code-stream-json-stdio/README.md`](evidence/claude-code-stream-json-stdio/README.md)
  is a bounded exact-build capture of the Claude Code `stream-json` stdio
  surface (evidence only; not a compatibility claim).
- [`../demos/session-census/README.md`](../demos/session-census/README.md)
  is the bounded live-host operator check (raw JSON stays local).
- [`../crates/crowprims-sessions/examples/release_demo.rs`](../crates/crowprims-sessions/examples/release_demo.rs)
  (`make demo-release`) is the deterministic synthetic release walkthrough
  and the primary release evidence: fixed fixtures, stable assertions,
  stable output.

## Provisional contracts

These `v0` schemas are repository-local proposals governed by the crowprims
maintainer while DDR-0001 remains Proposed. Their `schemas.lanyte.dev` IDs are
stable identifiers for local reference resolution, not evidence of publication
or organization-wide acceptance. Before the first accepted release they may
change incompatibly with matching fixture, demo, and documentation updates.

Promotion requires review, maintainer acceptance of the DDR, and moving any
organization-wide contract to the Lanyte contracts repository before downstream
consumers are asked to rely on it. No compatibility promise extends beyond an
accepted, released contract.

## Toolchain

This workspace pins `rust-version = 1.89.0`, above the 1.85.0 minimum.
The pin stands until a maintainer decision changes it.

Session discovery through `list`, `get`, and `search` is read-only. Activity
marks, their append-only ledger, tagging, readiness marking, launch, resume,
adoption, signaling, and termination are out of scope for session discovery.
Turn-level control and callback handling live only in `crowprims-controllers`
(Class 3 and Class 4 operations, per ADR-0001).
