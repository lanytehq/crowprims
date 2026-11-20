# crowprims

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)

**Host-side census of coding-harness sessions. Library plus CLI. Not a coding harness, not a log reader.**

crowprims observes content-free session metadata that Claude Code, Codex, Grok, and OpenCode already leave on the host. Pluggable drivers normalize that metadata. It does not launch, resume, adopt, signal, or terminate sessions, and it does not return transcripts.

**Lifecycle:** `pre-alpha`. The library is the product; the CLI is a thin diagnostic wrapper. Not on crates.io. APIs may still move. See [RELEASE_NOTES.md](RELEASE_NOTES.md) for the current cut.

## What this is

- Read-only discovery: `list`, `get`, and `search`
- Normalized session records from harness-owned local sources
- Label-only search: exact strings in, marker labels out — never matched values, snippets, or surrounding content
- MIT OR Apache-2.0

## What this is not

- Not a coding harness
- Not a daemon
- Not a launcher, resume path, adoption tool, or process killer
- Not a transcript or log reader (that is a later consumer, not this crate)

These limits apply to the census crates and CLI. A separately governed
controller crate for owned native session operations is defined in
[ADR-0001](docs/decisions/ADR-0001-controller-crate-boundary.md); discovery
results never confer control.

## Crates

| Crate | Role |
| ----- | ---- |
| `crowprims` | Facade |
| `crowprims-sessions` | Drivers and normalized discovery |
| `crowprims-testkit` | Deterministic fixtures |
| `crowprims-cli` | Diagnostic CLI (`crowprims`); not published |

Pin a git tag (not on crates.io):

```toml
crowprims-sessions = { git = "https://github.com/lanytehq/crowprims", tag = "v0.4.0" }
```

See [`docs/README.md`](docs/README.md) for the driver boundary and `v0` schemas, and [`RELEASE_NOTES.md`](RELEASE_NOTES.md) for per-release notes. The deterministic [`release demo`](crates/crowprims-sessions/examples/release_demo.rs) covers list, lookup, and search against fixed synthetic fixtures; run `make demo-release` (primary). The [`session census demo`](demos/session-census/README.md) is a separate bounded live-host check; its raw JSON stays local.

```bash
crowprims list --since-hours 24 --json
crowprims get opencode SESSION_ID --since-hours 24 --json
crowprims search --marker 'role=EXAMPLE_ROLE=example-role' --json
```

`search` inspects bounded driver-owned sources for exact strings and returns only caller-provided marker labels. Marker values must not be secrets.

All reports are locally sensitive: session IDs, paths, timestamps, process IDs, and warnings can reveal host activity. Keep JSON output local unless it has been deliberately reviewed and redacted.

## Development

```bash
make check
make demo-release
```

The required CI gate is `fast` on `ubuntu-latest` (`cargo fmt --check`, clippy `-D warnings`, locked workspace tests, `make demo-release`, MSRV 1.89.0). Hosted smokes are three cells (linux-x64, macos-arm64, windows-x64) on every push/PR. arm64 labs are same-repo only and are not a required gate. Fork PRs do not run the arm64 cells. See [`.github/CI.md`](.github/CI.md).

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
