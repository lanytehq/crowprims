# crowprims

Host-side primitives for observing coding-harness sessions.

`crowprims` is the strictly content-free root facade crate re-exporting [`crowprims-sessions`](https://crates.io/crates/crowprims-sessions) (`crowprims::sessions`). It reads normalized session metadata across Agy, Claude Code, Codex, Grok, and OpenCode without reading or returning conversation content and without launching, resuming, signaling, or terminating processes.

## Crate family

- [`crowprims`](https://crates.io/crates/crowprims) — content-free root facade over `crowprims-sessions`
- [`crowprims-sessions`](https://crates.io/crates/crowprims-sessions) — content-free session discovery, exact-marker search, process observation, and recovery census
- [`crowprims-transcripts`](https://crates.io/crates/crowprims-transcripts) — opt-in stateless five-harness transcript pagination and fair-budget Unicode 18.0.0 keyword/phrase search
- [`crowprims-controllers`](https://crates.io/crates/crowprims-controllers) — separately governed `controllers/v0` contract and feature-gated native protocol adapters for owned attachments

The `crowprims` diagnostic CLI binary is distributed via signed multi-platform archives on [GitHub Releases](https://github.com/lanytehq/crowprims/releases) rather than crates.io.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option. See `NOTICE` and the [repository documentation](https://github.com/lanytehq/crowprims).
