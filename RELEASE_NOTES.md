# Release Notes

> **Purge policy:** this file keeps the **latest 3 releases** in
> reverse chronological order. Each release's section is also kept in
> `docs/releases/` and, until the changelog purge, in `CHANGELOG.md`.
> The signed / GitHub payload is this cut's extract under
> `docs/releases/`, not this landing page.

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
