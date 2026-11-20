# ADR-0002: Release Identity: One Signed Tag, Committed Public Pins, Verified Immutable Publication

Status: Accepted (2026-11-20)

## Context

crowprims ships a Rust workspace (`crowprims`, `crowprims-sessions`,
`crowprims-controllers`, `crowprims-testkit`, `crowprims-cli`) and one
command-line binary, `crowprims`, built from `crowprims-cli`. Nothing is
published to a package registry; consumers depend on the workspace from git
by tag.

The release process follows crucible PDR-0008 (public pins are committed and
read from the tagged commit, one checker derives and verifies the fingerprint
anchors, the checker and the release tag are explicit inputs with no
fallback) and crucible PDR-0010 (the staged asset set is verified before an
explicit, maintainer-controlled publication, and the published immutable
release is verified afterwards). It is adapted from the release tooling of
3leaps/canonprims.

## Decision

1. **One version, one tag.** A release `X.Y.Z` is the annotated tag
   `vX.Y.Z`, signed by the committed signing subkey and pointing at a commit
   of `main`. The tag set is fixed in the release scripts, not configuration,
   so nothing in a checkout can change it; verification requires exactly this
   one tag and refuses a tag that is missing, unsigned, lightweight, names
   another tag, or points at another commit. The tag is created locally and
   then pushed. A tag is never moved, deleted or reused to repair a release.
2. **One GitHub release**, bound to `vX.Y.Z`. Its assets are the `crowprims`
   CLI archives for the platforms in `config/release/binary-platforms.txt`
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
   `config/release/workspace-members.txt`; and its only git dependencies are
   the exact entries of `config/release/git-dependencies.txt` (crate,
   version, repository, tag), with every git source in `Cargo.lock` locked to
   one of those repositories at that tag and its recorded commit. Today that
   is `sysprims-proc` from 3leaps/sysprims `v0.2.1`.
4. **Explicit inputs.** The release tag comes only from
   `CROWPRIMS_RELEASE_TAG`; a bare `RELEASE_TAG` and the retired
   `CROWPRIMS_RELEASE_KEY` are refused by `make` from any origin, and no step
   derives a tag from `VERSION`, `git describe` or the branch. The checker
   comes only from the absolute path in `CROWPRIMS_DECERNOR_BIN` (decernor
   0.1.8 or newer), with no `PATH` or unprefixed fallback; the workflow
   checkers read YAML only through the digest-pinned yamlprims CLI named by
   `CROWPRIMS_YAMLPRIMS_BIN`.
5. **Read-only CI.** The tag workflow verifies the tag against the committed
   pin, validates the committed anchors with a digest-pinned checker, checks
   the release source, and builds artifacts. Every workflow is pinned by
   digest and declares `permissions: contents: read`; no job holds write,
   signing or release authority.
6. **Verified immutable publication (PDR-0010).** The maintainer creates the
   draft locally, uploads the signed set, and publishes with
   `make release-publish`, which writes a pre-publication record (tag object,
   commit, declaration revision, every asset's size and SHA-256), compares the
   remote draft with it, publishes with the declared intent (not a
   prerelease, latest), and reads the release back: not a draft, immutable by
   its own field, the same tag and commit, exactly the recorded bytes, valid
   manifests and signatures, and `gh release verify` and
   `gh release verify-asset` passing with an explicit repository and tag.
   Each failure has its own outcome code (`RELEASE_CHECKLIST.md` section 4);
   only a fully verified release is complete. Immutable releases and Tag
   Publish Protection on `refs/tags/v*` are enabled before the first draft.

## Signing identity

The OpenPGP primary, signing subkey, public export and tagger identity are the
same as the other 3 Leaps prims (byte-identical committed files). The minisign
key is this organization's release key; its public pin
`docs/security/crowprims-minisign.pub` and the two anchor files are written
once by the maintainer and reviewed before the first release under this
record.

## Deviations

Recorded under PDR-0008 §4 and PDR-0010 rather than silently weakening a
control:

- **Asset declaration format.** PDR-0010 asks for a committed,
  machine-readable release definition read from the tagged commit. Here the
  declaration is `config/release/binary-platforms.txt` plus the asset
  producer in `scripts/release-common.sh`, read from the working tree. The
  download, staging, draft, signing, upload and publication steps first
  require both files to be byte-identical to their blobs in the anchored
  tagged commit, so the working-tree copy cannot differ from the tagged
  definition. There is no
  shared declaration schema yet.
- **Git dependency in the release source.** The template forbids every git
  dependency. crowprims depends on `sysprims-proc` from git; the release
  source check accepts it only as the exact allowlisted entry and lock
  source described above.
- **Shared OpenPGP pins committed in advance.** The template's one-time pin
  export writes all three pins. Here the OpenPGP export and subkey file are
  committed in advance, byte-identical to the other 3 Leaps prims, so the
  export writes only the missing minisign pin and requires the committed
  OpenPGP pins to equal the approved export.
- **Latest state.** Every release is published as latest. A release on an
  older line would need a reviewed change to the declared intent first.
- **Synthetic home paths.** The content check accepts `/home/test`, a
  synthetic fixture path used by the crate tests, as it accepts the other
  synthetic home names.
- **Profile coverage.** Only `release.yml` is held to a step-by-step
  reviewed profile; `ci.yml` is digest-pinned and read-only but not
  profiled.

## Consequences

- The workspace crates and the CLI always carry the same version.
- A consumer pinning `vX.Y.Z` from git gets the commit the release was built
  and verified from.
- Changing the platform matrix, a git dependency, a workflow or a pin is a
  reviewed change to a committed trust file, and the release tooling refuses
  any mismatch.
- Releases before this record are not carried over; the first tag under it
  is the adoption evidence.
