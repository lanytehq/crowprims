# DDR-0004: Separate Opt-In Crate for Normalized Session Transcripts and Text Search

Status: Proposed (2026-12-21)

## Context

`crowprims-sessions` (`DDR-0001`, `DDR-0002`, `DDR-0003`) provides content-free
discovery, targeted observation, exact-marker identity checks, and budgeted
recovery census across local coding-harness stores. Background telemetry daemons
depend on `crowprims-sessions` precisely because its public types and reports
never emit prompt text, assistant turns, generated titles, or source excerpts.

Interactive operator tools (such as on-demand session viewers and CLI diagnostic
commands) also need to render normalized conversation turns for a known
`(Harness, session_id)` and perform bounded, case-insensitive human keyword or
phrase search across local active and inactive sessions. Adding content-bearing
types or widenings to `crowprims-sessions` would violate its content-free
charter and pull transcript-parsing code into background census consumers.

## Decision

### 1. One-Way Crate Graph and Helper Extraction

1. **`crates/crowprims-store` (internal content-free admission primitives):**
   - Low-level, format-agnostic read-only filesystem and `SQLite` admission
     helpers (`open_readonly_wal_sqlite`, `open_readonly_wal_sqlite_with_timeout`,
     `open_regular_nofollow`, `open_nofollow_raw`, `ensure_regular_nofollow`,
     `path_has_symlink`, `is_symlink_or_reparse_point`, `table_exists`, and
     `is_safe_session_segment`) live in `crowprims-store`.
   - Because `crowprims-store` enters the transitive dependency tree of every
     `crowprims-sessions` consumer (including background daemons), it must
     remain permanently content-free, format-agnostic, stateless, and free of
     transcript or Unicode text-search dependencies.
2. **`crates/crowprims-sessions` and `crates/crowprims` (content-free charter preserved):**
   - `crowprims-sessions` public types and `schemas/crowprims/v0/` remain 100%
     content-free and unwidened.
   - Neither `crowprims-sessions` nor the root `crowprims` facade depends on or
     re-exports `crowprims-transcripts`.
3. **`crates/crowprims-transcripts` (opt-in content-bearing reader and search):**
   - Depends one-way on `crowprims-sessions` and `crowprims-store` (never the
     reverse).
   - **Stateless by charter:** performs bounded on-demand reads and scans only,
     writing zero persisted index files, zero FTS sidecars, zero cache files,
     and zero `-wal`/`-shm` sidecars on cleanly closed `SQLite` databases.
   - **Caller input boundary:** accepts `(home_or_source_root, Harness, session_id)`
     admitted under `DDR-0002` store-root rules — never an arbitrary
     caller-supplied transcript file path.

### 2. Explicit Per-Harness File, Table, and Key Allowlists

`crowprims-transcripts` opens only the following read-only store surfaces after
validating `session_id` as a safe single path segment and verifying no-symlink
ancestors plus `O_NOFOLLOW` leaf opens:

1. **Agy (`.gemini/antigravity-cli/`):**
   - Opens **only** `conversation_summaries.db` (read-only `SQLite`, reading
     `conversation_summaries.title` for `COALESCE(nesting_depth, 0) = 0`) and
     `brain/<validated_id>/.system_generated/logs/transcript.jsonl`.
   - Keeps `conversations/<id>.db`,
     `brain/<id>/.system_generated/logs/transcript_full.jsonl`,
     `antigravity-oauth-token-unified`, `daemon/cli_*.json`, `history.jsonl`,
     `settings.json`, and `conversations_fts*` closed.
   - When `transcript.jsonl` is absent on disk, returns
     `transcript_status: "transcript_unavailable"`.
2. **OpenCode (`.local/share/opencode/opencode.db`):**
   - Executes parameterized `SELECT` queries **only** against
     `{session_v2, session_message, session_part, session, message, part}`, and
     queries `sqlite_master` **only** with
     `WHERE type = 'table' AND name IN ('session_v2', 'session_message', 'session_part', 'session', 'message', 'part')`
     to check existence of those six table names.
   - Never queries `credential`, `env_secret`, `account`, `control_account`, or
     any other table, and never scans raw `opencode.db` bytes.
   - Excludes `system` and prompt-scaffolding rows from emitted dialogue turns
     and `search_text`.
3. **Grok 2.x (`.grok/agent-host/`):**
   - Opens **only** `sessions/<validated_id>/session.sqlite` (never opening
     `agent-host/data.sqlite` in `crowprims-transcripts`).
   - Queries `ItemTable` **only** for exact keys
     `{'agentHost:sessionManifest', 'agentHost:listingProjection', 'agentHost:turnModel'}`
     and `cursorDiskKV` **only** for `agentKv:blob:<latestRootBlobIdHex>`
     (`manifestVersion == 1`, repeated wire field `1` exact 32-byte SHA-256
     hashes) and those exact field-1 child keys.
   - Skips `role == "system"` prompt-scaffolding blobs and fails closed to
     `transcript_status: "transcript_unavailable"` on any unverified manifest
     version, wire layout, or non-JSON child blob.
4. **Grok 1.x (`.grok/sessions/`):**
   - Opens **only** `<percent_encoded_cwd>/<validated_id>/summary.json` and
     `chat_history.jsonl` (skipping `type == "system"` rows; keeping
     `system_prompt.txt`, `prompt_context.json`, `tool_definitions.json`, and
     lock files closed; returning `transcript_unavailable` when
     `chat_history.jsonl` is absent).
5. **Claude Code (`.claude/projects/`):**
   - Opens **only** `<encoded_cwd>/<validated_id>.jsonl`, excluding
     `**/subagents/**` and all files outside `projects/`.
6. **Codex (`.codex/sessions/`):**
   - Opens **only** `YYYY/MM/DD/rollout-*-<validated_id>.jsonl`, accepted only
     after verifying line-1 `session_meta.payload.id == session_id` (keeping
     `auth.json`, `config.toml`, `history.jsonl`, and `SQLite` caches closed).

### 3. Sequence Identifiers, Cursors, Text Matching, and Safe Defaults

- **IEEE-754-safe `seq`:** Every emitted `TranscriptItem.seq` (`0 <= seq <= 9007199254740991`,
  `2^53 - 1`) is unique and strictly increasing within a session, encoded as
  `(primary_pos << 12) | sub_item_ordinal` (`sub_item_ordinal < 4096`; lines or
  messages exceeding 4,096 blocks truncate at 4,096 with `page_truncated: true`
  and never wrap).
- **Untrusted path-free cursors and `Tail` scan bound:** Opaque cursors carry
  structured position and digest anchors only (never filesystem paths) and bind
  `(driver, session_id)`. Driver or session mismatches, or out-of-range fields
  (`seq > 9007199254740991`, `sub_item_ordinal >= 4096`, or
  `target_seq > 9007199254740991`), are refused before any seek
  (`InvalidCursor` / `InvalidRequest`); truncated, rewritten, or non-line-start
  JSONL offsets return `transcript_status: "stale_cursor"` rather than
  restarting silently. JSONL `Tail` scans backward from `EOF` in `64 KiB` chunks
  up to `max_source_scan_bytes` aligned strictly to line starts (`offset == 0`
  or preceded by `b'\n'`), setting `page_truncated: true` when clipped before
  `last_n`.
- **Zero-fork candidate selection and Unicode `18.0.0` matching:**
  `search_text` delegates candidate selection and empty-query browse directly to
  `crowprims-sessions`, normalizes text with Unicode `18.0.0` NFC
  (`icu_normalizer = "=2.4.0"`, exact-pinned runtime dependency of
  `crowprims-transcripts` only) followed by Unicode `18.0.0` Simple Case Folding
  (`CaseFolding.txt` statuses `C` + `S`, vendored at
  `crates/crowprims-transcripts/data/CaseFolding-18.0.0.txt` with SHA-256
  `a004797658a457bec4dc11683e39f69249ea3b595b752dbea6721c4c9f587b0d` and
  verified against the compiled table by unit test), pins `unicode_version` to
  `"const": "18.0.0"` and `case_fold_mode` to `"const": "unicode_simple"` in
  `schemas/crowprims/transcripts/v0/session-text-search-report.schema.json`,
  reports per-harness coverage counts (`eligible_sessions == inspected_sessions + unavailable_sessions + skipped_budget_sessions`),
  and defaults both `include_snippets` and `include_tool_payloads` to `false`.
  Advancing either `icu_normalizer` or the vendored `CaseFolding-*.txt` table is
  a coordinated contract change made together with the report schema's
  `unicode_version` constant.
- **Untrusted text handling and CLI query input:** JSON turn text fields are
  untrusted store text bounded by `max_item_text_bytes`; `title`, `snippet`, and
  all fields rendered by human CLI output strip ANSI escapes, control
  characters, and Unicode BiDi format controls. On the CLI, `crowprims search-text --query <text>`
  places the query string in the process argument vector (`argv`), which is
  observable to local process-table inspection (`ps`) and interactive shell
  history; `--query-stdin` reads a bounded non-empty query from standard input so
  operators searching for sensitive strings (such as leaked credentials) can
  avoid `argv` and shell-history exposure.

### 4. Local Filesystem Threat-Model Boundary and Recorded Residuals

- **Threat-model boundary:** Same-UID writers actively racing inside a harness
  store directory during a read are out of scope for TOCTOU race-freedom. A
  principal running with the user's own UID and write access to the harness
  store already has direct read/write access to the user's transcript bytes.
- **Enforced reader controls:** Within that boundary, `crowprims-transcripts`
  observes without holding locks or files a running harness needs, and must:
  1. Never follow a symbolic link or Windows reparse point out of the admitted
     root (enforced via directory-descriptor-relative `O_NOFOLLOW` traversal on
     Unix, handle-free `fs::symlink_metadata` `FILE_ATTRIBUTE_REPARSE_POINT`
     checks without long-held ancestor handles on Windows, and `O_NOFOLLOW` /
     `SQLITE_OPEN_NOFOLLOW` leaf opens; regular JSONL leaf opens on Windows use
     `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`).
  2. Never open a non-regular file it has observed via `lstat` / `statat`, and
     use non-blocking open flags (`O_NONBLOCK`) on raw Unix opens so raced
     writerless FIFOs cannot stall descriptor acquisition.
  3. Stay strictly inside the per-harness file, table, and key allowlists.
  4. Bound scanned source bytes, emitted items, serialized page bytes, `SQLite`
     rows, `SQLite` VDBE virtual-machine instructions (`progress_handler` tied
     to `max_source_scan_bytes`, zero worker threads, zero attached databases),
     directory entries (counting rejected non-UTF-8 entries before name
     filtering), and live-WAL busy wait (`250 ms`), while forcing all `SQLite`
     ephemeral B-trees and `ORDER BY` sorters strictly into memory
     (`PRAGMA temp_store = MEMORY`, verified `== 2`). Once session existence
     and admission have succeeded (`opencode` `v1`/`v2` message/part queries and
     `grok-sqlite-v1` `cursorDiskKV` root/child blob fetches; `agy` reads turns
     from `transcript.jsonl` after closing `conversation_summaries.db`), a VDBE
     `progress_handler` budget interruption (`SQLITE_INTERRUPT`) degrades to a
     schema-valid bounded truncated page (`transcript_status: "available"`,
     `page_truncated: true`, `has_more: true`), matching `JSONL` byte-budget
     truncation; a pre-admission VDBE interruption while looking up session
     existence or admission rows (`conversation_summaries`, `session_v2`/`session`,
     or `ItemTable` manifest) surfaces `TranscriptError::Sqlite`
     (`OperationInterrupted`) from `read_transcript_page` rather than
     fabricating an `available` page for an unverified session, and is recorded
     by multi-session `search_text` as a bounded scan cap (`bytes_capped_sessions`)
     with a content-free warning. Scan limits act as bounded work budgets rather
     than byte-exact source counters: any clipped searched or timestamp/metadata
     summary text (including Agy `last_modified_time`, `title`, and
     `workspace_uris`) is always flagged, and all three `SQLite` transcript
     drivers (`agy-sqlite-v1`, `opencode-sqlite-v2`, and `grok-sqlite-v1`)
     enforce a uniform 32-byte catalog-probe floor (`initial_budget < 32` fails
     closed with `SQLITE_INTERRUPT` and `budget_exhausted`).
  5. Write **zero** staging directories, temporary sort spills, hard links, or
     `-shm` sidecars anywhere on disk: `SQLite` stores open directly on the
     real path through `crowprims_store::open_readonly_wal_sqlite_with_timeout`
     with **zero** raw descriptors/handles of ours on `<db>`, `-wal`, `-shm`, or
     `-journal` on both Unix and Windows (avoiding same-process POSIX `fcntl`
     lock-drop hazards without link-count or fd-table machinery). `?immutable=1`
     is used **only** when `-shm` is absent (`wal_len` absent or `0` bytes and
     `journal_len` absent or `0` bytes, writing zero files under all conditions);
     whenever both `-wal` (including a `0`-byte `-wal` immediately after a live
     writer's `TRUNCATE` checkpoint or pre-first-write `BEGIN IMMEDIATE`) and
     `-shm` exist, the store opens via `?mode=ro&readonly_shm=1` so WAL read
     locks coordinate with live writers while `-shm` is never opened read-write,
     created, truncated, or extended; incomplete sidecar pairs (non-empty `-wal`
     missing `-shm`, or orphaned `-shm` missing `-wal`) and non-empty rollback
     `-journal` files are refused before `sqlite3_open_v2` so hot-journal
     recovery and `-shm` synthesis never touch disk (with a narrow upstream
     `sqlite3WalOpen` sub-millisecond race residual noted in Recorded Residual 4).
     When a concurrent live writer checkpoints or opens/closes `-wal`/`-shm`
     mid-open while directory and database identity remain regular and unchanged,
     `open_readonly_wal_sqlite_with_timeout` and
     `AdmittedDir::open_sqlite_leaf_250ms` perform one bounded `10 ms` retry
     before returning `SourceChangedDuringRead`, while symlinks, reparse points,
     non-regular files, and directory/database swaps fail closed immediately
     without retry. Regular files open through
     `crowprims_store::open_regular_nofollow`. When directory or file identity
     changes mid-open, the reader returns `SourceChangedDuringRead` (or
     `UnsafeSource` on a planted symlink, reparse point, or non-regular file;
     `transcript_unavailable` when an optional transcript store representation
     is absent).
- **Recorded residuals:**
  1. Same-UID or other authorized store writers may rename or mutate store files
     during a read; the reader fails closed or reports identity change rather
     than freezing a filesystem snapshot.
  2. A store directory or file configured writable by another UID/GID is a host
     permission-hygiene residual; no mode-`0700` hard-link staging directory is
     created in `v0.6.0`.
  3. An ordinary JSONL filename hard-linked onto a live `<db>` or `<db>-shm`
     inode requires a store-directory writer and falls under the same-UID writer
     boundary above; no `st_nlink == 1` restriction is imposed, so concurrent
     multi-process readers and user/backup hard-linked store files remain
     supported.
  4. Under `[workspace.lints.rust] unsafe_code = "forbid"` (no custom `unsafe`
     C `sqlite3_vfs` shim) and zero caller-owned descriptors on `<db>`, upstream
     SQLite's built-in VFS implements `readonly_shm=1` (never creating `-shm`)
     but has no `readonly_wal=1` URI flag. Stage 1 post-open sidecar verification
     drops `?mode=ro&readonly_shm=1` connections before `lockBtree` (`0` sidecars)
     if a writer unlinked `-wal`/`-shm` before or during `sqlite3_open_v2`; if a
     same-UID writer unlinks `-wal`/`-shm` strictly in the sub-millisecond
     post-Stage-1 / pre-`SHARED_LOCK` window before `PRAGMA schema_version;`
     locks `<db>`, upstream `sqlite3WalOpen` can create an empty `0`-byte `-wal`
     before `readonly_shm=1` refuses `-shm` (`<db>` and `-shm` untouched), and
     the single `10 ms` retry re-admits `<db>` cleanly via `?immutable=1`
     without unlinking files in the store directory.

## Consequences

- `crowprims-sessions` consumers keep a strictly content-free dependency and
  data surface.
- UI and CLI tools share one read-only, schema-validated 5-harness transcript
  and text-search implementation under explicit file, table, and key allowlists.
- Unverified store variants degrade deterministically to
  `transcript_unavailable` rather than guessing binary layouts.
