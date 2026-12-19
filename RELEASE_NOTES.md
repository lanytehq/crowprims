# Release Notes

> **Purge policy:** this file keeps the **latest 3 releases** in
> reverse chronological order. Each release's section is also kept in
> `docs/releases/` and, until the changelog purge, in `CHANGELOG.md`.
> The signed / GitHub payload is this cut's extract under
> `docs/releases/`, not this landing page.

---

## v0.5.0

Adds Agy (`Harness::Agy`, `agy-sqlite-v1`) and Grok 2.x SQLite
(`grok-sqlite-v1`) session discovery, pushes `--cwd` and `--since-hours`
filters into drivers, introduces caller process-table injection
(`DriverRegistry::discover_with_processes`), moves all Cargo dependencies to
crates.io with zero `cargo-deny` advisory or git exceptions, and hardens
immutable release publication checks.

### Highlights

- **Agy session driver (`Harness::Agy`, `agy-sqlite-v1`).** Content-free
  session discovery, exact-marker search, and budgeted recovery census over
  `.gemini/antigravity-cli/conversation_summaries.db` and
  `conversations/<id>.db`, excluding subagent trajectories and binding live
  PIDs from open `presence/<id>.lock` file descriptors (`sysprims-proc`) with
  `--conversation` `argv` fallback.
- **Grok 2.x SQLite driver (`grok-sqlite-v1`) and filter pushdown.** Discovers
  Grok 2.x SQLite stores alongside `grok-session-directory-v1` using WAL-safe,
  zero-sidecar read-only SQLite opens (`open_readonly_wal_sqlite`, supporting
  Unix and Windows verbatim drive/UNC paths). `ClaudeCodeDriver` extracts
  bounded content-free header metadata and prunes unrelated project slugs, and
  `--cwd` / `--since-hours` push down across file-walking and SQLite drivers
  before `max_sessions` truncation.
- **Caller process injection (`ObservedProcess`,
  `DriverRegistry::discover_with_processes`).** Polling daemons can supply one
  host process snapshot (including `executable_path` and omitted `None` vs
  observed empty `Some(&[])` command lines) with zero ambient
  `sysprims_proc::snapshot()` fallback and content-free
  `source_partially_enumerated` diagnostics when omitted `argv` leaves emitted
  sessions unbound.
- **Crates.io-only dependency graph and release hardening.** `sysprims-proc`
  upgrades to `0.7.0` from crates.io and unused `rsfulmen` is removed,
  eliminating `unsafe-libyaml` (`RUSTSEC-2024-0449`) and leaving `deny.toml`
  with `advisories.ignore = []` and `sources.allow-git = []`. Release tooling
  adds `config/release/release-definition.json`, external pre-publication
  records, public-visibility pre-promotion checks, non-clobbering draft
  uploads, `licvet` license checks, and release-scope `limensafe audit-publish`
  verification.

### Migration Notes (0.4.x -> 0.5.0)

- `Harness` adds `Harness::Agy`; exhaustive `match` expressions on `Harness`
  must add an arm for `Harness::Agy`.
- `DriverContext` now holds private extended-process state; replace
  `DriverContext { request, processes }` struct literals with
  `DriverContext::new(request, processes)` (or
  `DriverContext::with_observed_processes`).
- Regular SQLite file paths in `RecoveryCensusRequest.source_roots` now scan
  only that file and its `-wal`/`-shm` sidecars; pass the enclosing store
  directory when compound index-plus-directory recovery is desired.

### Install

```toml
crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.5.0" }
```

---

## v0.4.1

First public release. crowprims is a host-side census of coding-harness
sessions: a library plus a diagnostic CLI that reads the content-free session
metadata Claude Code, Codex, Grok, and OpenCode leave on the host.
Pre-1.0: APIs may still move. Pin a git tag, not a crates.io version.

Version 0.4.0 was tagged but not published; this release supersedes it.

### Highlights

- **Controller contract (`crowprims-controllers`).** A new, separately
  governed crate defines the `controllers/v0` contract for operating owned
  native coding-harness attachments: JSON Schema 2020-12 contracts, a
  versioned semantic validation layer, sterile fixtures and an evidence
  packet. Protocol adapters are opt-in features (`codex-app-server`, `acp`,
  `opencode-http`, `claude-stream-json`); the default build has no adapter
  dependencies. The census crates and CLI remain observation-only and do not
  depend on it (ADR-0001).
- **Signed, verifiable releases.** The tag is a GPG-signed annotated tag.
  Release assets are CLI archives for linux-amd64, linux-arm64, darwin-arm64,
  windows-amd64 and windows-arm64, a source archive, a CycloneDX SBOM, and the
  licenses and NOTICE, all covered by `SHA256SUMS` and `SHA512SUMS`. Each
  manifest carries a minisign signature and an OpenPGP signature. Expected
  key fingerprints are committed in `keys/expected-fingerprints.txt`;
  verification steps are in `docs/security/README.md` (ADR-0002).

### Changed

- Minimum supported Rust version is 1.89.0.
- Dependency refresh, including `rsfulmen` 0.2.1 and `rusqlite` 0.43.
- `serde_json` 1.0.157, which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650
  and RUSTSEC-2026-0659.
- One dated `cargo-deny` advisory ignore, `RUSTSEC-2024-0449`
  (`unsafe-libyaml`, unmaintained, no patched release); crowprims has no YAML
  call sites.

### Fixed

- Release tooling reads a draft release's state with `gh release view`, and
  proves a release absent only from the complete release list read with push
  access. GitHub's get-release-by-tag endpoint does not return drafts.

### Install

```toml
crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.4.1" }
```
