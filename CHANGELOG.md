# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Purge policy:** this file retains the **latest 10 releases**.
> Once a release falls outside that window, its entry is removed here
> and remains in `docs/releases/v<semver>.md`. The landing page
> (`RELEASE_NOTES.md`) keeps only the latest three cuts.

## [Unreleased]

## [0.6.1] - 2026-12-25

### Added

- First `crates.io` publication of the five workspace library crates
  (`crowprims-store`, `crowprims-controllers`, `crowprims-sessions`, and
  `crowprims` under `MIT OR Apache-2.0`, plus `crowprims-transcripts` under
  `(MIT OR Apache-2.0) AND Unicode-3.0`), with topological CI `.crate`
  verification (`release.yml` Tier-0 `crate-check` plus tag-bound
  `crates-verify.yml` for Tier 1 and Tier 2), exact-`cksum` credential-provider
  upload (`scripts/release-cargo-provider.py`), and exact-version workspace
  dependency pinning (`crowprims-store = "=0.6.1"`). `crowprims-cli`
  (distributed via signed GitHub Release archives) and `crowprims-testkit`
  remain `publish = false` (`ADR-0002`).
- `crowprims search-text --source-root <harness>=<path>` repeatable CLI flag
  (mutually exclusive with `--home`, requiring `--liveness all`) exposing
  cold-backup and forensic `TextSearchRequest::from_source_roots` store scans
  with `stderr` source-root path redaction.
- Release tag-message pre-seeding from `docs/releases/vX.Y.Z.md` and `HEAD`'s
  validated three-line attribution footer (`--validate-commit-footer HEAD` in
  `make release-preflight`).

### Changed

- Bare `crowprims` invocation now renders built-in `--help` command usage
  overview (`arg_required_else_help = true`) while invalid flags and operands
  continue to emit non-echoing `stderr` diagnostics.
- Human `crowprims search-text` output adds the `observed-live` / `not-observed`
  liveness column (matching `crowprims list`) and appends aggregate coverage
  counts (`eligible`, `inspected`, `unavailable`, `capped`, `skipped_budget`)
  to the summary footer line.
- Human `crowprims transcript` output moves `next_cursor` off the top `session`
  header line onto a dedicated trailing `next_cursor\t<token>` footer line when
  present (`--json` wire output unchanged).
- `deny.toml` explicitly bans unapproved YAML and JCS crates
  (`serde_json_canonicalizer`, `serde_yaml`, `serde_yaml_ng`, `serde_yml`, and
  `unsafe-libyaml`) to preserve the `yamlprims` / `canonprims` dependency
  boundary.

### Fixed

- `crowprims_store::open_readonly_wal_sqlite_with_timeout` and
  `crowprims-transcripts` `AdmittedDir::open_sqlite_leaf_250ms` now perform one
  bounded `10 ms` retry strictly on clean `-wal`/`-shm` live-writer checkpoint
  transitions (still failing closed immediately on any symlink, reparse point,
  non-regular file, or directory/database swap), and `search_text` batches
  read-only Agy `conversation_summaries.db` summary lookups into bounded
  `<= 32`-session chunks while preserving per-session scan byte accounting.
- Agy `agy-sqlite-v1` `GENERIC` `ToolResult` parsing marks non-zero `exit_code`
  and failure/cancellation statuses as `is_error: true`, and propagates
  `tool_name` in FIFO order from immediately preceding `PLANNER_RESPONSE`
  `tool_calls` across contiguous turn slices without misattributing mid-turn
  backward `Tail` slices.
- Agy `decode_agy_summary_row` now sets `budget_exhausted` when
  `last_modified_time` is byte-clipped under tight per-session scan budgets, and
  `grok-sqlite-v1`, `opencode-sqlite-v2`, and `agy-sqlite-v1` enforce a uniform
  32-byte `sqlite_master` catalog-probe floor (`initial_budget < 32`), resolving
  both `v0.6.0` Known Limitations.

## [0.6.0] - 2026-12-23

### Added

- `crowprims-transcripts` (`publish = false`) Capability B (`search_text`):
  stateless, fair-budget human keyword/phrase search and empty-query browse
  (`crowprims/session-text-search-report/v0`) delegating candidate enumeration
  directly to `crowprims-sessions` without divergent directory traversal,
  normalizing query terms (`1..=8` terms, `1..=256` UTF-8 bytes each) and
  searchable session fields with Unicode `18.0.0` NFC (`icu_normalizer = "=2.4.0"`,
  `default-features = false`, zero new crates in `Cargo.lock`) followed by
  Unicode `18.0.0` Simple Case Folding (`CaseFolding.txt` statuses `C` + `S`,
  vendored at `crates/crowprims-transcripts/data/CaseFolding-18.0.0.txt`),
  defaulting both `include_snippets` and `include_tool_payloads` to `false`, and
  reporting per-harness coverage counts (`store_status`, `eligible_sessions`,
  `inspected_sessions`, `skipped_budget_sessions`, `bytes_capped_sessions`,
  `unavailable_sessions`, `discovery_truncated`) with cooperative `Cancellation`
  and `max_elapsed_ms` enforcement.
- `crowprims-cli` `transcript` and `search-text` subcommands with `--json` wire
  contract output, `--query-stdin` for sensitive search queries (avoiding `argv`
  exposure), active time-window summary reporting (`--since-hours` default `168`),
  and full-field ANSI, control-character, and Unicode `BiDi` format scrubbing
  across all rendered human output fields.
- `crowprims-transcripts` (`publish = false`) Capability A (`read_transcript_page`):
  stateless, read-only paginated normalized session transcript reader across all
  five supported harnesses (`agy`, `opencode` `v1`/`v2`, `grok` 2.x `SQLite` and
  1.x `JSONL`, `claude-code`, and `codex`) under strict `DDR-0004` file, table,
  and key allowlists, IEEE-754-safe sequence identifiers (`seq <= 2^53 - 1`),
  untrusted path-free cursors with `stale_cursor` and `transcript_unavailable`
  reporting, and bounded `64 KiB` forward and `Tail` backward `JSONL` scans.

### Changed

- Post-admission `SQLite` VDBE `progress_handler` budget interruptions
  (`SQLITE_INTERRUPT`) on `grok-sqlite-v1` `cursorDiskKV` root and child blob
  reads now return a schema-valid bounded truncated page (`page_truncated: true`,
  `has_more: true`), matching `opencode-sqlite-v2` and `JSONL` scan-budget
  truncation (`DDR-0004` §4).
- Extracted content-free filesystem and `SQLite` store-admission primitives into
  an internal `crowprims-store` workspace crate (`publish = false`) with no
  `crowprims-sessions` public API change, and tightened read-only store
  admission in four ways: `-journal` sidecar pre/post-open checks, post-open
  `-wal` and `-shm` sidecar re-verification, failing `SQLite` opens on
  non-`NotFound` `-shm` metadata errors, and refusing Windows
  `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) handles and paths.
- `crowprims_store::open_readonly_wal_sqlite[_with_timeout]` (shared by
  `crowprims-sessions` session listing/recovery and `crowprims-transcripts`) now
  enforces zero-disk-write sidecar admission and memory-only temporary storage
  (`PRAGMA temp_store = MEMORY`, `cache_size = -16384`, `mmap_size = 0`,
  `threads = 0`), plus non-blocking Unix `O_NONBLOCK` and Windows
  `FILE_SHARE_DELETE`-preserving flags on `open_nofollow_raw`: `SQLite` stores
  with an unrecovered non-empty rollback `-journal` or an incomplete `-wal`/`-shm`
  pair (non-empty `-wal` missing `-shm`, or orphaned `-shm` missing `-wal`) now
  fail closed with a read-only `SQLite` error rather than touching disk (where
  `v0.5.0` opened them via `SQLITE_OPEN_READ_ONLY`), `?immutable=1` is used only
  when `-shm` is absent, and any WAL store with an existing `-shm` (including a
  `0`-byte post-checkpoint `-wal`) opens via `?mode=ro&readonly_shm=1`.
- `GrokSqliteDriver` (`grok-sqlite-v1`) pre-orders `recovery_census` candidate
  directories by `max(mtime(session.sqlite), mtime(session.sqlite-wal))`
  descending (with lexical session-identifier tie-breaking) under bounded
  `metadata_reads`.

## [0.5.0] - 2026-12-19

### Added

- `Harness::Agy` (`"agy"`) and `AgyDriver` (`agy-sqlite-v1`): content-free
  session discovery, exact-marker search, and budgeted recovery census over
  `.gemini/antigravity-cli/conversation_summaries.db` and per-conversation
  `conversations/<id>.db` stores, with top-level trajectory filtering, open
  `presence/<id>.lock` file-descriptor PID binding, and `--conversation`
  `argv` fallback.
- `GrokSqliteDriver` (`grok-sqlite-v1`, priority `200`): content-free session
  discovery, exact-marker search, and budgeted recovery census for Grok 2.x
  SQLite stores (`.grok/agent-host/data.sqlite` and
  `sessions/<id>/session.sqlite`) with live writer-lease PID cross-checking
  and coexistence alongside `grok-session-directory-v1`.
- `ObservedProcess` and `DriverRegistry::discover_with_processes`: caller
  process-table injection seam with zero ambient `sysprims_proc::snapshot()`
  fallback, `.grok/runtime/.../node` and executable-basename process
  classification without `argv`, and content-free
  `source_partially_enumerated` diagnostics when omitted command lines leave
  emitted sessions unbound on `argv`-dependent liveness paths.
- Tagged release declaration (`config/release/release-definition.json`),
  `scripts/license-check.sh` (`NOTICE` wording and `licvet` SPDX checks), and
  release-scope `limensafe audit-publish` verification.

### Changed

- **Breaking (Cargo `0.y.z` SemVer):** `Harness` adds `Harness::Agy`, so
  exhaustive `match` arms on `Harness` must cover `Harness::Agy`.
  `DriverContext` now carries private extended-process state; callers that
  constructed `DriverContext` via struct literals should migrate to
  `DriverContext::new(request, processes)` (or
  `DriverContext::with_observed_processes`).
- `ClaudeCodeDriver` extracts bounded content-free `working_directory`,
  `harness_version`, and `created_at` header metadata and prunes non-matching
  project directories via forward-slug matching under `--cwd`.
- Working-directory (`--cwd`) and recency (`--since-hours` / `modified_since`)
  filters push down into file-walking and SQLite drivers before `max_sessions`
  truncation so large historical stores do not starve later drivers.
- Regular SQLite file paths supplied in `RecoveryCensusRequest.source_roots`
  are strictly bounded to single-file scope (no sibling `sessions/` or
  `conversations/` directory traversal).
- `sysprims-proc` upgrades from git `v0.2.1` to crates.io `0.7.0`, and unused
  `rsfulmen` is removed; `config/release/git-dependencies.txt` and
  `deny.toml` `allow-git` are now empty.
- Release publication requires external pre-publication records outside the
  checkout, explicit `latest` / `prerelease` intent, non-clobbering draft
  asset uploads, and public repository visibility before immutable promotion.

### Fixed

- Read-only SQLite opening (`open_readonly_wal_sqlite`) uses `file:///` /
  `file:////` immutable URIs when `-wal` is absent (normalizing Windows
  `\\?\` verbatim drive and UNC paths) so inspecting cleanly closed WAL-mode
  databases never creates `-wal` or `-shm` sidecar files on disk.
- Direct `.grok/agent-host` recovery roots missing `data.sqlite` select
  `grok-sqlite-v1`, report partial `source_missing` coverage, and recover
  remaining `sessions/<id>/session.sqlite` databases consistently with `.grok`
  parent roots.

### Security

- Removing `rsfulmen` eliminates `serde_yaml_ng` and unmaintained
  `unsafe-libyaml` (`RUSTSEC-2024-0449`), clearing `advisories.ignore` in
  `deny.toml` to `[]` and updating `serde` past yanked `1.0.229`.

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

[Unreleased]: https://github.com/lanytehq/crowprims/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/lanytehq/crowprims/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/lanytehq/crowprims/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/lanytehq/crowprims/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/lanytehq/crowprims/releases/tag/v0.4.1
