# crowprims-sessions

Pluggable, strictly content-free, read-only session discovery, exact-marker search, targeted process observation, and recovery census across Agy, Claude Code, Codex, Grok, and OpenCode host stores.

`crowprims-sessions` never reads or returns prompt/turn content, never writes to disk or modifies SQLite WAL/SHM sidecars, and never launches, resumes, signals, or terminates processes.

## Related crates

- [`crowprims`](https://crates.io/crates/crowprims) — content-free root facade re-exporting `crowprims-sessions`
- [`crowprims-transcripts`](https://crates.io/crates/crowprims-transcripts) — opt-in stateless transcript pagination and Unicode 18.0.0 text search
- [`crowprims-controllers`](https://crates.io/crates/crowprims-controllers) — separately governed `controllers/v0` contract and feature-gated protocol adapters

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option. See `NOTICE` and the [repository documentation](https://github.com/lanytehq/crowprims).
