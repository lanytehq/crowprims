# Release Notes

> **Purge policy:** this file keeps the **latest 3 releases** in
> reverse chronological order. Each release's section is also kept in
> `docs/releases/` and, until the changelog purge, in `CHANGELOG.md`.
> The signed / GitHub payload is this cut's extract under
> `docs/releases/`, not this landing page.

---

## v0.6.1

Publishes the five workspace library crates (`crowprims`, `crowprims-sessions`,
`crowprims-transcripts`, `crowprims-controllers`, and internal `crowprims-store`)
to crates.io for the first time, polishes `crowprims-cli` human ergonomics and
cold-backup `--source-root` search, hardens read-only SQLite admission against
concurrent live-WAL checkpoint transitions, improves Agy `ToolResult` fidelity,
and resolves both `v0.6.0` known limitations.

### Highlights

- **First `crates.io` library publication (`ADR-0002`, crucible `PDR-0011`).**
  Publishes `crowprims-store`, `crowprims-controllers`, `crowprims-sessions`,
  and `crowprims` (`MIT OR Apache-2.0`), plus `crowprims-transcripts`
  (`(MIT OR Apache-2.0) AND Unicode-3.0`), to crates.io in topological
  verification waves (`release.yml` Tier-0 `crate-check` plus tag-bound
  `crates-verify.yml` for Tier 1 and Tier 2), uploaded strictly through
  `scripts/release-cargo-provider.py` with exact `cksum` verification. The
  `v0.6.0` `publish = false` setting on those five library crates (and the
  `README` note that library crates were not on crates.io) no longer holds
  starting in `v0.6.1`; `crowprims-cli` (distributed via signed multi-platform
  GitHub Release archives) and `crowprims-testkit` remain `publish = false`, and
  internal `crowprims-store` is exact-pinned (`=0.6.1`).
- **`crowprims-cli` ergonomics and cold-backup `--source-root` search.** Bare
  `crowprims` renders built-in `--help` command usage
  (`arg_required_else_help = true`) while invalid flags and operands continue to
  emit non-echoing `stderr` diagnostics. Human `crowprims search-text` output
  adds the `observed-live` / `not-observed` liveness column (matching
  `crowprims list`) and appends aggregate coverage counts (`eligible`,
  `inspected`, `unavailable`, `capped`, `skipped_budget`) to the summary footer
  line; human `crowprims transcript` output moves `next_cursor` off the top
  `session` header line onto a trailing `next_cursor\t<token>` footer line when
  present (`--json` wire output unchanged). `crowprims search-text` also exposes
  repeatable `--source-root <harness>=<path>` (mutually exclusive with `--home`,
  requiring `--liveness all`) for cold-backup and forensic store scans with
  `stderr` source-root path redaction.
- **Concurrent live-WAL checkpoint resilience and Agy summary batching.**
  `crowprims_store::open_readonly_wal_sqlite_with_timeout` and
  `crowprims-transcripts` `AdmittedDir::open_sqlite_leaf_250ms` perform at most
  one bounded `10 ms` retry strictly on clean `-wal`/`-shm` live-writer
  checkpoint transitions (still failing closed immediately with zero retries on
  any symlink, reparse point, non-regular file, unrecovered rollback journal, or
  directory/database swap), and `search_text` batches read-only Agy
  `conversation_summaries.db` lookups into bounded `<= 32`-session chunks while
  preserving per-session scan byte accounting.
- **Agy `ToolResult` fidelity and `v0.6.0` carry-forwards resolved.** Agy
  `GENERIC` `ToolResult` items with non-zero `exit_code` or error/cancellation
  status set `is_error: true`, and `tool_name` propagates in FIFO order from
  immediately preceding `PLANNER_RESPONSE` `tool_calls` across contiguous turn
  slices without misattributing mid-turn backward `Tail` slices. Resolves both
  `v0.6.0` Known Limitations: byte-clipped Agy `last_modified_time` under tight
  per-session scan budgets now sets `budget_exhausted` (`bytes_capped_sessions`),
  and `grok-sqlite-v1`, `opencode-sqlite-v2`, and `agy-sqlite-v1` share a
  uniform 32-byte `sqlite_master` catalog-probe floor (`initial_budget < 32`).

### Behavioral & Migration Notes (0.6.0 -> 0.6.1)

- `crowprims`, `crowprims-sessions`, `crowprims-transcripts`, and
  `crowprims-controllers` introduce no breaking Rust API or `v0` JSON Schema
  changes.
- The `v0.6.0` `publish = false` setting on the five library crates (and the
  `README` note that library crates were not on crates.io) no longer holds
  starting in `v0.6.1`: `crowprims`, `crowprims-sessions`,
  `crowprims-transcripts`, `crowprims-controllers`, and internal
  `crowprims-store` are now `publish = true` on crates.io, while `crowprims-cli`
  and `crowprims-testkit` remain `publish = false`. Consumers may depend on
  crates.io releases or continue pinning GPG-signed git tags (`v0.6.1`). Do not
  depend directly on `crowprims-store` (an internal helper crate exact-pinned at
  `=0.6.1`, not a standalone stability surface). Because `crowprims-sessions`
  and `crowprims-transcripts` both require `crowprims-store` at their exact
  release version, keep all `crowprims` and `crowprims-*` crates on the same
  version.
- Human `crowprims search-text` TSV rows insert the `observed-live` /
  `not-observed` liveness column between `working_directory` (`cwd`) and
  `transcript_status` (matching the leading five columns of `crowprims list`)
  and append coverage counts to the summary footer; human `crowprims transcript`
  output moves `next_cursor` to a trailing `next_cursor\t<token>` footer line.
  Callers parsing machine output should continue using `--json`, whose wire
  contracts are unchanged.

### Known Residuals

- Under `#![forbid(unsafe_code)]` (using SQLite's built-in VFS rather than a
  custom `unsafe` C `sqlite3_vfs`), upstream SQLite provides `readonly_shm=1`
  and `immutable=1` but no `readonly_wal=1` URI flag. When `-shm` is absent,
  `?immutable=1` creates zero sidecars; when `-shm` is present,
  `?mode=ro&readonly_shm=1` prevents `-shm` creation, except in the
  sub-millisecond post-admission / pre-`SHARED_LOCK` race window if a same-UID
  live writer checkpoints and unlinks `-wal` and `-shm` right before
  `PRAGMA schema_version;` acquires `SHARED_LOCK` (where `sqlite3WalOpen` can
  leave an empty `0`-byte `-wal` before `readonly_shm=1` fails open and the
  single `10 ms` retry re-opens cleanly via `?immutable=1`; `<db>` and `-shm`
  are untouched, `DDR-0004` §4).

### Install

```toml
# From crates.io:
crowprims-sessions = "0.6.1"
# Optional content-bearing transcript reader and keyword/phrase search:
crowprims-transcripts = "0.6.1"

# Or pinned to the GPG-signed git tag:
# crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.6.1" }
# crowprims-transcripts = { git = "https://github.com/lanytehq/crowprims", tag = "v0.6.1" }
```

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
