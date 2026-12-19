# crowprims

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)

**Host-side census of coding-harness sessions. Library plus CLI. Not a coding harness, and not a transcript reader.**

crowprims reads content-free session metadata that Agy, Claude Code, Codex, Grok, and OpenCode already store on the host. Pluggable drivers normalize that metadata into one record shape. It does not launch, resume, adopt, signal, or terminate sessions, and it does not return transcripts.

The library is the product. The `crowprims` binary is a thin diagnostic wrapper and is not published to crates.io. Normalized records use the `v0` contracts in [docs/README.md](docs/README.md). Per-release notes are in [CHANGELOG.md](CHANGELOG.md).

**Pre-1.0: APIs may still move.** That is about interface stability, not maturity. The library APIs, the `v0` contracts and the CLI flags may change between releases while they converge on stable contracts. Pin a tag and read the release notes before upgrading.

## What this is

- Read-only discovery: `list`, `get`, and `search`
- A bounded recovery census (`recovery-census`) over the source roots in a JSON request
- Normalized session records from harness-owned local sources
- Label-only search: exact strings in, marker labels out — never matched values, snippets, or surrounding content
- MIT OR Apache-2.0

## What this is not

- Not a coding harness
- Not a daemon
- Not a launcher, resume path, adoption tool, or process killer
- Not a transcript or log reader

Those limits apply to `crowprims`, `crowprims-sessions`, and the CLI. The workspace also contains `crowprims-controllers`: the `controllers/v0` contract and feature-gated native protocol adapters for owned coding-harness attachments. Default features are empty, so that crate compiles with no adapter dependencies unless you enable `codex-app-server`, `acp`, `opencode-http`, or `claude-stream-json`. The census crates and the CLI do not depend on it, and a discovery result is not permission to act. See [ADR-0001](docs/decisions/ADR-0001-controller-crate-boundary.md) and [`crates/crowprims-controllers/docs/`](crates/crowprims-controllers/docs/).

## Crates

| Crate | Role |
| ----- | ---- |
| `crowprims` | Facade over session discovery |
| `crowprims-sessions` | Drivers and normalized discovery |
| `crowprims-controllers` | `controllers/v0` contract and feature-gated native protocol adapters. Not used by discovery or the CLI. |
| `crowprims-testkit` | Deterministic fixtures |
| `crowprims-cli` | Diagnostic CLI (`crowprims`); not published |

Pin a git tag (not on crates.io):

```toml
crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.5.0" }
```

Official tags are GPG-signed. `SHA256SUMS` and `SHA512SUMS` are each signed with minisign and OpenPGP. Read [docs/security/README.md](docs/security/README.md) before trusting a download.

See [`docs/README.md`](docs/README.md) for the driver boundary and `v0` schemas. The deterministic [`release demo`](crates/crowprims-sessions/examples/release_demo.rs) covers list, lookup, and search against fixed synthetic fixtures; run `make demo-release`. The [`session census demo`](demos/session-census/README.md) is a separate bounded live-host check; its raw JSON stays local.

```bash
crowprims list --since-hours 24 --json
crowprims get opencode SESSION_ID --since-hours 24 --json
crowprims search --marker 'role=example-role' --json
crowprims recovery-census --request REQUEST.json --json
```

`list` and `get` print normalized metadata. `--since-hours` defaults to 168; pass `0` to disable that bound. `get` takes a harness (`agy`, `claude-code`, `codex`, `grok`, or `opencode`) and an exact session id.

`search` takes one or more `--marker LABEL=VALUE` pairs. It inspects bounded driver-owned sources for those exact strings and returns only the labels. Marker values must not be secrets.

`recovery-census` reads a JSON request and reports content-free session metadata from the roots named in that request. It does not return file contents.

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
