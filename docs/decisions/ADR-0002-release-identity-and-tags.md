# ADR-0002: Release Identity: One Signed Tag, Committed Public Pins, Verified Immutable and Registry Publication

Status: Accepted (2026-11-20; updated 2026-12-23 for `crates.io` publication from `v0.6.1`)

## Context

crowprims ships a Rust workspace (`crowprims`, `crowprims-store`,
`crowprims-sessions`, `crowprims-transcripts`, `crowprims-controllers`,
`crowprims-testkit`, `crowprims-cli`) and one command-line binary, `crowprims`,
built from `crowprims-cli`. Through `v0.6.0`, consumers pinned the workspace
from git by tag. Starting with `v0.6.1`, the five library crates listed in
`config/release/publishable-crates.txt` (`crowprims-store`,
`crowprims-controllers`, `crowprims-sessions`, `crowprims`,
`crowprims-transcripts`) are also published to crates.io as a secondary
distribution surface after verified immutable GitHub release publication, while
`crowprims-cli` and `crowprims-testkit` remain `publish = false`.

The release process follows crucible PDR-0008 (public pins are committed and
read from the tagged commit, one checker derives and verifies the fingerprint
anchors, the checker and the release tag are explicit inputs with no
fallback), crucible PDR-0010 (the staged asset set is verified before an
explicit, maintainer-controlled publication, and the published immutable
release is verified afterwards), and the Cargo package-registry profile of
crucible PDR-0011 (credential-free CI compiles and verifies each `.crate`
archive, and maintainer-side `--no-verify` packaging uploads only an archive
matching that exact verified SHA-256 through a single-use credential provider).
It is adapted from the release tooling of 3leaps/canonprims.

## Decision

1. **One version, one tag.** A release `X.Y.Z` is the annotated tag
   `vX.Y.Z`, signed by the committed signing subkey and pointing at a commit
   of `main`. The tag set is fixed in the release scripts, not configuration,
   so nothing in a checkout can change it; verification requires exactly this
   one tag and refuses a tag that is missing, unsigned, lightweight, names
   another tag, or points at another commit. The tag is created locally and
   then pushed. A tag is never moved, deleted or reused to repair a release.
2. **One GitHub release**, bound to `vX.Y.Z`, declared by
   `config/release/release-definition.json` and
   `config/release/binary-platforms.txt` (both read strictly as data from the
   tagged commit, decoupled from ceremony scripts per PDR-0010 Rule 6). Its
   assets are the `crowprims` CLI archives for the declared platforms
   (linux amd64/arm64, darwin arm64, windows amd64/arm64), the source archive
   (`git archive` of the tagged commit, rebuilt and compared by the
   maintainer before the draft), an SBOM of the source tree and its locked
   dependencies, the licenses and NOTICE, the public pins and anchors, the
   release notes, and the signed checksum manifests. Forge-generated source
   archives are not part of the signed set.
3. **The release source is inert for Cargo.** Before the tag workflow or the
   pre-tag gate compiles anything, the tagged source must contain no
   toolchain selector, Cargo configuration, build script, procedural macro,
   symlink or escaping manifest path; its workspace members must be exactly
   `config/release/workspace-members.txt`; `[workspace.package]` must keep
   `publish = false` as the fail-closed default while bidirectionally requiring
   every crate in `config/release/publishable-crates.txt` to set
   `publish = true` and every unlisted crate to resolve to `publish = false`;
   and its only git dependencies are the exact entries of
   `config/release/git-dependencies.txt` (crate, version, repository, tag),
   with every git source in `Cargo.lock` locked to one of those repositories
   at that tag and its recorded commit (currently empty; all dependencies
   resolve from crates.io).
4. **Explicit inputs.** The release tag comes only from
   `CROWPRIMS_RELEASE_TAG`; a bare `RELEASE_TAG` and the retired
   `CROWPRIMS_RELEASE_KEY` are refused by `make` from any origin, and no step
   derives a tag from `VERSION`, `git describe` or the branch. The checker
   comes only from the absolute path in `CROWPRIMS_DECERNOR_BIN` (decernor
   0.1.8 or newer), with no `PATH` or unprefixed fallback; the workflow
   checkers read YAML only through the digest-pinned yamlprims CLI named by
   `CROWPRIMS_YAMLPRIMS_BIN`.
5. **Read-only CI.** The tag workflow (`release.yml`) and the crate
   verification workflow (`crates-verify.yml`) verify the tag against the
   committed pin, validate the committed anchors with a digest-pinned checker,
   check the release source, and build or package-verify artifacts. Every
   workflow is pinned by digest and declares `permissions: contents: read`; no
   job holds write, signing, release or registry authority.
6. **Verified immutable publication (PDR-0010).** The maintainer creates the
   draft locally, uploads the signed set without clobbering attached draft
   bytes, and publishes with `make release-publish`, which verifies public
   repository visibility, writes an external pre-publication record outside the
   checkout (`CROWPRIMS_RELEASE_RECORD_FILE` or
   `$CROWPRIMS_RELEASE_EVIDENCE_ROOT/<tag>/release.record`, covering tag
   object, commit, declaration digests, release notes SHA-256, `prerelease` and
   `latest` intent, and every asset's size and SHA-256), compares the remote
   draft with it, publishes with the declared intent (defaulting to
   `CROWPRIMS_RELEASE_LATEST=true` and `CROWPRIMS_RELEASE_PRERELEASE=false`),
   and reads the release back: not a draft, immutable by its own field, the
   same tag and commit, matching `prerelease`/`latest`/notes, exactly the
   recorded bytes, valid manifests and signatures, and `gh release verify` and
   `gh release verify-asset` passing with an explicit repository and tag.
   Each failure has its own outcome code (`RELEASE_CHECKLIST.md` section 4);
   only a fully verified release is complete. Immutable releases, public
   repository visibility, and Tag Publish Protection on `refs/tags/v*` are
   required before promotion.
7. **Separated compilation and crates.io publication authority (PDR-0010 §3,
   PDR-0011 Cargo profile; starting `v0.6.1`).** Registry publication runs only
   after verified immutable GitHub release publication completes (`exit 0`).
   Credential-free CI compiles and verifies each `.crate` archive against the
   crates.io sparse index (`release.yml` `crate-check` for the Tier-0 leaf
   crates `crowprims-store` and `crowprims-controllers`; `crates-verify.yml`
   dispatched on `--ref vX.Y.Z` for `crowprims-sessions`, then `crowprims` and
   `crowprims-transcripts` once their internal predecessors are indexed) and
   records its SHA-256 bound to the tag object, commit, run ID and attempt.
   The maintainer never compiles package code locally: `cargo package
   --no-verify` in an isolated Cargo home must reproduce the CI-verified
   `.crate` archive byte for byte, and `cargo publish --no-verify` uploads
   strictly through `scripts/release-cargo-provider.py` (`cache: "never"`,
   `operation_independent: false`), releasing the token from
   `CROWPRIMS_CARGO_TOKEN_FILE` only for that exact registry URL, crate name,
   version and SHA-256 `cksum` while refusing `--token`,
   `CARGO_REGISTRY_TOKEN`, and `CARGO_REGISTRIES_*_TOKEN`. Completion requires
   both the crates.io sparse-index `cksum` and downloaded `.crate` bytes to
   match the verified digest. Publishing the root `crowprims` facade crate
   claims the bare `crowprims` name directly on crates.io.

## Signing identity

The OpenPGP primary, signing subkey, public export and tagger identity are the
same as the other 3 Leaps prims (byte-identical committed files). The minisign
key is this organization's release key (`Ed25519-only` state per PDR-0008
§2.9); its public pin `docs/security/crowprims-minisign.pub` and the two anchor
files are written once by the maintainer and reviewed before the first release
under this record.

## Deviations

Recorded under PDR-0008 §4 and PDR-0010 rather than silently weakening a
control:

- **Minisign signature state (`Ed25519-only`).** Under PDR-0008 §2.9, manifest
  signatures currently use classical Ed25519 minisign (`.minisig`) alongside
  OpenPGP (`.asc`). Dual post-quantum SLH-DSA (`.minisig2` / `minisign2`) is
  deferred until host/CI signing tools, `decernor`, and organization SLH-DSA
  keys are deployed across peer `*prims` repositories.
- **Default publication intent booleans.** Maintainer-approved convenience:
  when `CROWPRIMS_RELEASE_LATEST` and `CROWPRIMS_RELEASE_PRERELEASE` are unset,
  `release_intent` defaults to `latest=true` and `prerelease=false` (documented
  in `RELEASE_CHECKLIST.md`). Explicitly set empty or non-boolean values and
  `true` + `true` fail closed, and the resolved values are recorded in the
  pre-publication record and verified post-publish.
- **Git dependency allowlist gate (`config/release/git-dependencies.txt`).** The
  release source check enforces `config/release/git-dependencies.txt` against
  every manifest and `Cargo.lock` source. With `sysprims-proc` consumed from
  crates.io, the allowlist is currently empty and `deny.toml` sets
  `allow-git = []`.
- **Shared OpenPGP pins committed in advance.** The template's one-time pin
  export writes all three pins. Here the OpenPGP export and subkey file are
  committed in advance, byte-identical to the other 3 Leaps prims, so the
  export writes only the missing minisign pin and requires the committed
  OpenPGP pins to equal the approved export.
- **Synthetic home paths.** The content check accepts `/home/test`, a
  synthetic fixture path used by the crate tests, as it accepts the other
  synthetic home names.
- **Profile coverage.** `release.yml` and `crates-verify.yml` are held to
  step-by-step reviewed profiles; `ci.yml` is digest-pinned and read-only but
  not profiled.

## Consequences

- The workspace crates and the CLI always carry the same version.
- A consumer pinning `vX.Y.Z` from git or depending on the `X.Y.Z` library
  crates from crates.io gets the exact source revision verified and anchored by
  the immutable release.
- Changing the platform matrix, publishable crate list, a git dependency, a
  workflow or a pin is a reviewed change to a committed trust file, and the
  release tooling refuses any mismatch.
- Releases before this record are not carried over; `v0.4.1` is the first
  immutable GitHub release under it, and `v0.6.1` is the first release
  publishing the five library crates to crates.io.
