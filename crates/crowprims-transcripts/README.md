# crowprims-transcripts

Opt-in, stateless, zero-disk-write session transcript pagination (`read_transcript_page`) and fair-budget Unicode 18.0.0 NFC + Simple Case Folding text search (`search_text`) across Agy, Claude Code, Codex, Grok, and OpenCode session stores.

Keep content-free callers on [`crowprims`](https://crates.io/crates/crowprims) or [`crowprims-sessions`](https://crates.io/crates/crowprims-sessions); depend on `crowprims-transcripts` only in interactive viewers or diagnostic tools that explicitly inspect conversation turns.

## Related crates

- [`crowprims`](https://crates.io/crates/crowprims) — content-free root facade re-exporting `crowprims-sessions`
- [`crowprims-sessions`](https://crates.io/crates/crowprims-sessions) — content-free session discovery, marker search, and recovery census
- [`crowprims-controllers`](https://crates.io/crates/crowprims-controllers) — separately governed `controllers/v0` contract and feature-gated protocol adapters

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option (bundled Unicode Character Database 18.0.0 `CaseFolding-18.0.0.txt` under Unicode-3.0). See `NOTICE` and the [repository documentation](https://github.com/lanytehq/crowprims).
