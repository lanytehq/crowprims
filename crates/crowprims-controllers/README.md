# crowprims-controllers

`controllers/v0` contract constants and feature-gated native protocol adapters (`codex-app-server`, `acp`, `opencode-http`, `claude-stream-json`) for operating owned coding-harness attachments.

Default features are empty (`default = []`), so this crate compiles with zero runtime adapter dependencies unless specific protocol features are enabled. Observation-only census crates (`crowprims`, `crowprims-sessions`) and `crowprims-transcripts` do not depend on this crate.

## Related crates

- [`crowprims`](https://crates.io/crates/crowprims) — content-free root facade re-exporting `crowprims-sessions`
- [`crowprims-sessions`](https://crates.io/crates/crowprims-sessions) — content-free session discovery, marker search, and recovery census
- [`crowprims-transcripts`](https://crates.io/crates/crowprims-transcripts) — opt-in stateless transcript pagination and Unicode 18.0.0 text search

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option. See `NOTICE` and the [repository documentation](https://github.com/lanytehq/crowprims).
