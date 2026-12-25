# Release Notes

> **Purge policy:** this file keeps the **latest 3 releases** in
> reverse chronological order. Each release's section is also kept in
> `docs/releases/` and, until the changelog purge, in `CHANGELOG.md`.
> The signed / GitHub payload is this cut's extract under
> `docs/releases/`, not this landing page.

---

## v0.6.0

Adds the opt-in `crowprims-transcripts` crate (`read_transcript_page` and
`search_text`) and `crowprims-cli` `transcript` and `search-text` subcommands
for stateless, read-only five-harness conversation paging and Unicode `18.0.0`
keyword/phrase search, extracts internal content-free store-admission primitives
into `crowprims-store` while keeping `crowprims-sessions` and the `crowprims`
facade strictly content-free, and pre-orders Grok 2.x SQLite recovery-census
candidates by database and WAL modification time.

### Highlights

- **Opt-in five-harness transcript reader (`crowprims-transcripts`,
  `crowprims/session-transcript-page/v0`).** Stateless, zero-disk-write
  `read_transcript_page` (`Forward`, `After`, `Around`, and `Tail`) across
  Agy (`agy-sqlite-v1`), OpenCode `v1`/`v2` (`opencode-sqlite-v1` /
  `opencode-sqlite-v2`), Grok 2.x SQLite (`grok-sqlite-v1`) and 1.x JSONL
  (`grok-session-directory-v1`), Claude Code (`claude-code-jsonl-v1`), and
  Codex (`codex-rollout-jsonl-v1`) under explicit `DDR-0004` file, table, and
  key allowlists. Emits IEEE-754-safe monotonic sequence identifiers
  (`0 <= seq <= 2^53 - 1`), path-free opaque cursors bound to
  `(driver, session_id)`, and explicit `available`, `stale_cursor`, and
  `transcript_unavailable` outcomes.
- **Fair-budget session text search and browse (`search_text`,
  `crowprims/session-text-search-report/v0`).** Delegates candidate enumeration
  and empty-query browse 1:1 to `crowprims-sessions` (`discover` /
  `discover_with_processes` for `Home` roots and `recovery_census` for
  `SourceRoots`), normalizes query terms (`1..=8` terms, `1..=256` UTF-8 bytes
  each, `AllTerms` or `Phrase`) and searchable fields via Unicode `18.0.0` NFC
  (`icu_normalizer = "=2.4.0"`, adding zero new crates to `Cargo.lock`) plus
  1:1 Unicode `18.0.0` Simple Case Folding (`CaseFolding-18.0.0.txt`, statuses
  `C` + `S`), defaults both `include_snippets` and `include_tool_payloads` to
  `false`, and reports per-harness `coverage` partition counts with cooperative
  `Cancellation` and `max_elapsed_ms` bounds.
- **CLI `transcript` and `search-text` subcommands.** Supports `--json` wire
  output and full-field ANSI, control-character, and Unicode `BiDi` scrubbing
  across all rendered human fields without echoing caller inputs on `stderr`.
  `crowprims search-text` defaults to a `168`-hour recency window
  (`--since-hours 168`; pass `--since-hours 0` to scan without a lower time
  bound) and prints the active `since=` / `before=` window in human summaries.
  Because `--query <text>` is visible in the process argument list (`argv`),
  `--query-stdin` is provided as the standard-input alternative when searching
  for sensitive strings.
- **Content-free boundary and hardened read-only store admission
  (`crowprims-store`).** `crowprims-sessions` and `crowprims` remain 100%
  content-free and free of `crowprims-transcripts` and `icu_normalizer`.
  Shared `crowprims-store` helpers enforce zero-disk-write sidecar checks,
  memory-only SQLite temporary storage (`PRAGMA temp_store = MEMORY`),
  non-blocking Unix `O_NONBLOCK` opens, Windows `FILE_SHARE_DELETE` and
  reparse-point refusal, and Grok 2.x `recovery_census` candidate pre-ordering
  by `max(mtime(session.sqlite), mtime(session.sqlite-wal))` descending.

### Behavioral & Migration Notes (0.5.0 -> 0.6.0)

- `crowprims-sessions` and `crowprims` introduce no breaking API or schema
  changes and do not re-export `crowprims-transcripts`; depend on
  `crowprims-transcripts` explicitly when transcript paging or text search is
  needed.
- Shared read-only SQLite admission (`crowprims_store::open_readonly_wal_sqlite`)
  now refuses unrecovered non-empty rollback `-journal` files and incomplete
  `-wal`/`-shm` sidecar pairs (non-empty `-wal` without `-shm`, or orphaned
  `-shm` without `-wal`) before `sqlite3_open_v2` rather than touching disk,
  uses `?immutable=1` only when `-shm` is absent, and opens WAL stores with an
  existing `-shm` via `?mode=ro&readonly_shm=1`. As a consumer-visible result,
  `crowprims-sessions` session listing and recovery census (and
  `crowprims-transcripts` transcript reads and text search) report stores with
  unrecovered non-empty `-journal` files or incomplete `-wal`/`-shm` sidecar
  pairs as unreadable rather than opening them.

### Known Limitations

- `grok-sqlite-v1` charges a fixed 32-byte floor for its allowlisted
  `sqlite_master` table-existence probe before reading `ItemTable` metadata.
- Under tight custom per-session scan budgets, a byte-clipped Agy
  `last_modified_time` column in `conversation_summaries.db` drops `updated_at`
  (falling back to `transcript.jsonl` filesystem modification time) without
  flagging budget exhaustion, whereas clipped `title` and `workspace_uris`
  fields flag `bytes_capped_sessions`.

### Install

```toml
crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.6.0" }
# Optional content-bearing transcript reader and keyword/phrase search:
crowprims-transcripts = { git = "https://github.com/lanytehq/crowprims", tag = "v0.6.0" }
```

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
