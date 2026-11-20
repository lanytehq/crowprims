# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Purge policy:** this file retains the **latest 10 releases**.
> Once a release falls outside that window, its entry is removed here
> and remains in `docs/releases/v<semver>.md`. The landing page
> (`RELEASE_NOTES.md`) keeps only the latest three cuts.

## [Unreleased]

## 0.3.1 - 2026-09-18

### Added

- Bounded, identity-targeted session metadata observation for Codex and Grok,
  implementing the request, report, and failure contracts introduced in
  0.3.0 without enumerating sibling entries.

## 0.3.0 - 2026-09-18

### Added

- Bounded, identity-targeted session metadata observation contracts, including
  request, report, and closed failure schemas with synthetic validation cases.
  The operation itself is not implemented in this cut.

## 0.2.0 - 2026-09-17

### Added

- Bounded, content-free recovery census for Claude Code, Codex, Grok, and
  OpenCode sessions. The separate `recovery-census` CLI operation accepts a
  structured request and returns per-harness coverage, budget use, and a
  newest-first shortlist with explicit partial and truncation evidence.
- Recovery request, report, and failure contracts composed with the existing
  session-record schema, plus synthetic examples and semantic rejection cases.

### Changed

- Report decoding validates request joins, retained-result limits, and
  coverage consistency before treating a serialized census as an observation.

## 0.1.0 - 2026-09-07

First release slice. Observation only.

### Added

- Read-only session census: library drivers normalize content-free
  session metadata from Claude Code, Codex, Grok, and OpenCode, with
  bounded discovery, exact lookup, and label-only marker search.
- Diagnostic CLI (`crowprims`) with `list`, `get`, and `search`;
  machine JSON on stdout, diagnostics on stderr.
- Fixture builders plus a deterministic synthetic release demo
  (`make demo-release`) and a separate bounded live-host census check.
- Provisional `v0` JSON schemas, driver-boundary decision record,
  five-cell native CI.

[Unreleased]: https://github.com/lanytehq/crowprims/commits/main
