# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Purge policy:** this file retains the **latest 10 releases**.
> Once a release falls outside that window, its entry is removed here
> and remains in `docs/releases/v<semver>.md`. The landing page
> (`RELEASE_NOTES.md`) keeps only the latest three cuts.

## [Unreleased]

## [0.4.1] - 2026-12-07

First public release. Version 0.4.0 was tagged but not published; its
changes are included here.

### Added

- `crowprims-controllers` crate: the `controllers/v0` contract for operating
  owned native coding-harness attachments, with JSON Schema 2020-12
  contracts, a versioned semantic validation layer, sterile fixtures and an
  evidence packet. Protocol adapters are opt-in features
  (`codex-app-server`, `acp`, `opencode-http`, `claude-stream-json`); the
  default build has no adapter dependencies. The census crates and CLI stay
  observation-only and do not depend on it. Boundary recorded in ADR-0001.
- Signed releases: GPG-signed annotated tags, prebuilt CLI archives for five
  platforms, a source archive, a CycloneDX SBOM, and `SHA256SUMS` /
  `SHA512SUMS` manifests signed with both minisign and OpenPGP. Public keys
  and fingerprint anchors are committed under `docs/security/` and `keys/`;
  see `docs/security/README.md` for verification. Policy recorded in ADR-0002.

### Changed

- Minimum supported Rust version is now 1.89.0.
- Dependency refresh, including `rsfulmen` 0.2.1 and `rusqlite` 0.43.

### Fixed

- Release tooling reads a draft release's state with `gh release view`, and
  proves a release absent only from the complete release list read with push
  access. GitHub's get-release-by-tag endpoint does not return drafts.

### Security

- `serde_json` 1.0.157, which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650
  and RUSTSEC-2026-0659.
- `cargo-deny` carries one dated advisory ignore, `RUSTSEC-2024-0449`
  (`unsafe-libyaml`, unmaintained, no patched release).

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

[Unreleased]: https://github.com/lanytehq/crowprims/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/lanytehq/crowprims/releases/tag/v0.4.1
