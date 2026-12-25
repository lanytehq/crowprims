# crowprims

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)

**Host-side census and opt-in transcript inspection for coding-harness sessions. Library plus CLI. Not a coding harness.**

`crowprims` and `crowprims-sessions` read content-free session metadata that Agy, Claude Code, Codex, Grok, and OpenCode already store on the host. Pluggable drivers normalize that metadata into one record shape without returning prompt or turn text. When an interactive viewer or diagnostic tool needs conversation turns or human keyword search, the separate opt-in `crowprims-transcripts` crate provides stateless, read-only transcript paging and fair-budget text search under explicit per-harness allowlists ([DDR-0004](docs/decisions/DDR-0004-transcript-crate-boundary.md)). Nothing in this workspace launches, resumes, adopts, signals, or terminates sessions.

The library is the product. The `crowprims` binary is a thin diagnostic wrapper and is not published to crates.io. Normalized records use the `v0` contracts in [docs/README.md](docs/README.md). Per-release notes are in [CHANGELOG.md](CHANGELOG.md).

**Pre-1.0: APIs may still move.** That is about interface stability, not maturity. The library APIs, the `v0` contracts and the CLI flags may change between releases while they converge on stable contracts. Pin a version or git tag and read the release notes before upgrading.

## What this is

- Read-only content-free discovery (`crowprims-sessions`): `list`, `get`, `search`, and `recovery-census`
- Normalized session records from harness-owned local sources
- Label-only marker search (`search`): exact strings in, marker labels out — never matched values, snippets, or surrounding content
- Opt-in stateless transcript paging and Unicode `18.0.0` keyword/phrase search (`crowprims-transcripts`, CLI `transcript` and `search-text`) with zero disk writes or index sidecars
- MIT OR Apache-2.0

## What this is not

- Not a coding harness
- Not a daemon or persistent background indexer
- Not a launcher, resume path, adoption tool, or process killer

`crowprims` and `crowprims-sessions` remain strictly content-free and do not depend on or re-export `crowprims-transcripts` ([DDR-0004](docs/decisions/DDR-0004-transcript-crate-boundary.md)). The workspace also contains `crowprims-controllers`: the `controllers/v0` contract and feature-gated native protocol adapters for owned coding-harness attachments. Default features are empty, so that crate compiles with no adapter dependencies unless you enable `codex-app-server`, `acp`, `opencode-http`, or `claude-stream-json`. The census crates and the CLI do not depend on it, and a discovery result is not permission to act. See [ADR-0001](docs/decisions/ADR-0001-controller-crate-boundary.md) and [`crates/crowprims-controllers/docs/`](crates/crowprims-controllers/docs/).

## Crates

| Crate | Role |
| ----- | ---- |
| `crowprims` | Content-free facade over session discovery |
| `crowprims-sessions` | Content-free drivers, normalized discovery, marker search, and recovery census |
| `crowprims-store` | Internal content-free read-only filesystem and SQLite admission primitives (not a standalone stability surface) |
| `crowprims-transcripts` | Opt-in stateless five-harness transcript reader and fair-budget text search (`DDR-0004`) |
| `crowprims-controllers` | `controllers/v0` contract and feature-gated native protocol adapters. Not used by discovery or the CLI. |
| `crowprims-testkit` | Deterministic fixtures (`publish = false`) |
| `crowprims-cli` | Diagnostic CLI (`crowprims`); distributed via signed GitHub Release archives (`publish = false`) |

Install from crates.io (or pin the GPG-signed git tag):

```toml
crowprims-sessions = "0.6.1"
# Optional content-bearing transcript reader and keyword/phrase search:
crowprims-transcripts = "0.6.1"

# Or pinned to the GPG-signed git tag:
# crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.6.1" }
# crowprims-transcripts = { git = "https://github.com/lanytehq/crowprims", tag = "v0.6.1" }
```

Keep all `crowprims` and `crowprims-*` crates on the same version (`crowprims-sessions` and `crowprims-transcripts` both require internal `crowprims-store` at their exact release version).

Official tags are GPG-signed. `SHA256SUMS` and `SHA512SUMS` are each signed with minisign and OpenPGP. Read [docs/security/README.md](docs/security/README.md) before trusting a download.

See [`docs/README.md`](docs/README.md) for the driver boundary and `v0` schemas. The deterministic [`release demo`](crates/crowprims-sessions/examples/release_demo.rs) covers list, lookup, and search against fixed synthetic fixtures; run `make demo-release`. The [`session census demo`](demos/session-census/README.md) is a separate bounded live-host check; its raw JSON stays local.

```bash
crowprims list --since-hours 24 --json
crowprims get opencode SESSION_ID --since-hours 24 --json
crowprims search --marker 'role=example-role' --json
crowprims recovery-census --request REQUEST.json --json
crowprims transcript codex SESSION_ID --tail 20 --json
crowprims search-text --liveness inactive --since-hours 0 --query 'keyword' --json
printf '%s\n' 'sensitive-term' | crowprims search-text --query-stdin --include-tool-payloads --json
```

`list` and `get` print normalized metadata. `--since-hours` defaults to 168; pass `0` to disable that bound. `get` takes a harness (`agy`, `claude-code`, `codex`, `grok`, or `opencode`) and an exact session id.

`search` takes one or more `--marker LABEL=VALUE` pairs. It inspects bounded driver-owned sources for those exact strings and returns only the labels. Marker values must not be secrets.

`recovery-census` reads a JSON request and reports content-free session metadata from the roots named in that request. It does not return file contents.

`transcript` and `search-text` use `crowprims-transcripts` for bounded, read-only conversation paging and Unicode `18.0.0` keyword/phrase search (or empty-query browse when `--query` and `--query-stdin` are omitted). `search-text` defaults `--since-hours` to `168` (`0` disables), supports repeatable `--source-root <harness>=<path>` (with `--liveness all`) for cold-backup or forensic roots, and keeps both `--snippets` and `--include-tool-payloads` off unless requested; use `--query-stdin` instead of `--query` when the search string should not appear in process arguments (`argv`).

All reports are locally sensitive: session IDs, paths, timestamps, process IDs, and warnings can reveal host activity. Keep JSON output local unless it has been deliberately reviewed and redacted.

## Development

```bash
make check
make demo-release
```

Rust 1.89.0 or newer. The required CI gate is `fast` on `ubuntu-latest` (`cargo fmt --check`, clippy `-D warnings`, locked workspace tests, `make demo-release`). See [`.github/CI.md`](.github/CI.md).

The diagnostic binary lands at `target/debug/crowprims`.

```bash
crowprims --help
crowprims --version
```

Install the diagnostic binary from this tree (it is not on crates.io):

```bash
cargo install --path crates/crowprims-cli --locked --force
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. See [NOTICE](NOTICE) for project name and trademark terms.
