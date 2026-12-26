# Release Checklist

How a maintainer cuts a crowprims release. A release is one signed annotated
tag, `vX.Y.Z`, at a commit of `main`, one immutable GitHub release bound to it,
and (starting with `v0.6.1`) verified crates.io publication of the five library
crates listed in `config/release/publishable-crates.txt`
([ADR-0002](docs/decisions/ADR-0002-release-identity-and-tags.md)).
`crowprims-cli` (distributed via signed GitHub release archives) and
`crowprims-testkit` remain `publish = false`. The signing material and the
trust rules are in [docs/security/README.md](docs/security/README.md).

Signing, tagging, publishing and registry uploads are maintainer steps on the
maintainer's machine. CI holds no signing, release or registry authority.

## Prerequisites

- `gpg`, `minisign`, `licvet` (0.1.0 or newer), `gh`, `jq`, `python3` (3.11 or
  newer) and the workspace MSRV toolchain installed. `make doctor` reports each
  tool's version against the recommended minimum in `.goneat/tools.yaml` and
  fails on any tool that is missing, older, or whose version it cannot read.
- decernor 0.1.8 or newer as a regular file at an absolute path.
- The `yamlprims` CLI from a release archive pinned in
  `config/yamlprims-cli.txt`, at an absolute path: the workflow pin checks read
  YAML only through it, and only if its SHA-256 is the committed binary digest
  for the host platform (the path itself is not trusted).
- limensafe and the maintainer's catalog, which the pre-tag gate requires for
  the public-surface scan and `limensafe audit-publish` ref audit (it never runs
  in CI).
- No `~/.cargo/credentials.toml` or `~/.cargo/credentials` file on disk, no
  registry `token` key in any Cargo configuration file, and
  `CROWPRIMS_CARGO_TOKEN_FILE`, `CARGO_REGISTRY_TOKEN` and
  `CARGO_REGISTRIES_*_TOKEN` unset during preflight and build/test steps: the
  crates.io token lives strictly in `CROWPRIMS_CARGO_TOKEN_FILE` outside the
  repository, is exported only in §5 after `make release-publish` completes,
  and is read only by `scripts/release-cargo-provider.py`.
- The ceremony environment (outside this repository):

  ```bash
  eval "$(make -s release-env-reset)"                    # start from a clean shell state
  unset CROWPRIMS_CARGO_TOKEN_FILE                       # exported only in §5 (crates.io)
  export CROWPRIMS_RELEASE_TAG="vX.Y.Z"                  # explicit; never derived
  export CROWPRIMS_TAG_MESSAGE_DIR="/path/outside/the/repository/$CROWPRIMS_RELEASE_TAG"
  export CROWPRIMS_DECERNOR_BIN=/absolute/path/to/decernor
  export CROWPRIMS_YAMLPRIMS_BIN=/absolute/path/to/yamlprims
  export CROWPRIMS_TAGGER_NAME='3 Leaps Infosec Team'    # config/release/tagger-identity.txt
  export CROWPRIMS_TAGGER_EMAIL=infosec@3leaps.net
  export CROWPRIMS_PGP_KEY_ID='<signing subkey>!'        # config/release/signing-subkey.txt
  export CROWPRIMS_GPG_HOMEDIR=/path/outside/the/repository
  export CROWPRIMS_GPG_SIGNING_FINGERPRINT='<primary>'   # approved primary, from a trusted channel
  export CROWPRIMS_MINISIGN_KEY=/path/to/minisign/secret/key
  export CROWPRIMS_RELEASE_EVIDENCE_ROOT=/path/outside/the/repository/evidence
  export CROWPRIMS_RELEASE_ANCHOR_FILE="$CROWPRIMS_RELEASE_EVIDENCE_ROOT/$CROWPRIMS_RELEASE_TAG/release.anchor"
  export CROWPRIMS_RELEASE_RECORD_FILE="$CROWPRIMS_RELEASE_EVIDENCE_ROOT/$CROWPRIMS_RELEASE_TAG/release.record"
  export CROWPRIMS_RELEASE_LATEST=true                   # default: true (set false for maintenance lines)
  export CROWPRIMS_RELEASE_PRERELEASE=false              # default: false (prerelease=true requires latest=false)
  export LIMENSAFE_CATALOG_PATH=/path/outside/the/repository/catalog
  ```

  `make` refuses a bare `RELEASE_TAG` from any origin. `make release-env-check`
  refuses per-release values left over from another release (including stale
  anchor/record paths, workflow run IDs, or invalid `CROWPRIMS_RELEASE_LATEST` /
  `CROWPRIMS_RELEASE_PRERELEASE` combinations).

## 0. First adoption only: public pins

The pins are written once and land on `main` through review before any release
uses them. Until they are committed, `make release-validate-pin`,
`make release-preflight` and the tag workflow fail closed.

- [ ] With `CROWPRIMS_GPG_HOMEDIR`, `CROWPRIMS_PGP_KEY_ID` and
  `CROWPRIMS_MINISIGN_PUB_EXPORT` (the approved minisign public key) loaded:
  `make release-export-pin`. It writes the files that are missing among
  `docs/security/release-signing-keys.asc`,
  `docs/security/crowprims-minisign.pub` and
  `config/release/signing-subkey.txt`, refusing to overwrite and writing
  nothing unless all of them validate. The OpenPGP export and the subkey file
  are already committed and must stay byte-identical to the other 3 Leaps
  prims; the minisign pin is this organization's release key. Commit the pin,
  then `scripts/release-validate-pin.sh --pins-only`.
- [ ] `make release-insert-anchors`: decernor derives
  `keys/expected-fingerprints.{txt,ndjson}` from the committed exports, twice,
  and compares. Commit them.
- [ ] `make release-validate-pin`. The anchors must match the organization's
  published release fingerprints (the `gpg` line equals the other 3 Leaps
  prims'; the `minisign` line equals this organization's other releases); a
  mismatch is a stop.

## Changing a workflow

Every file under `.github/workflows/` and `.github/actions/` is pinned by
digest in `config/release/release-workflow.sha256`; every workflow must declare
top-level `permissions: contents: read`, no job may grant more, and every
container image (job container, service or `docker://` step) must be pinned by
an `@sha256:` digest. (Any
workflow can be edited into one that runs on a tag, so all of them are
pinned.) `release.yml` and `crates-verify.yml` are further held to reviewed
step-by-step profiles by `scripts/release-workflow-permissions.py`, including a
CLI build matrix equal to `config/release/binary-platforms.txt`. Editing a
workflow fails `make workflow-pin`, the CI `release-tooling` job and
`make release-preflight` until the pin is updated, and tag verification checks
the pin in the tagged commit. To change one:

- [ ] Edit the workflow or action and update its line in the pin file in the
  same change (`shasum -a 256 <file>`).
- [ ] Have the change reviewed as a trust-file change: the pin moving is the
  signal that CI or release behavior changed.

## 1. Release pack

- [ ] All in-scope PRs merged; on `main`, clean, in sync with `origin/main`.
- [ ] Version bumped through Make only: `make version-set V=X.Y.Z`,
  `make version-sync`, `make version-check`.
- [ ] `CHANGELOG.md`: move `[Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, and
  advance the compare links by hand. Every `## [x.y.z]` heading needs its
  footer definition.
- [ ] `RELEASE_NOTES.md` has `## vX.Y.Z`; copy that section only to
  `docs/releases/vX.Y.Z.md` (the signed release notes asset, whose opening
  summary paragraph also pre-seeds `make release-prepare-tag-message`).
- [ ] If a git dependency moves, update `config/release/git-dependencies.txt`
  in the same change (crate, version, repository, tag and the commit the tag
  names); the release source check compares it with `Cargo.lock`.
- [ ] Merge the release pack with an exact squash message whose body ends with
  the standard three-line attribution footer, then check it:
  `git log -1 --format=%B`.
- [ ] `make release-preflight` on the merged `main`: clean tree, no ambient
  Cargo registry credentials, on `main`, equal to `origin/main`, `HEAD` commit
  footer validated (`--validate-commit-footer HEAD`),
  `make release-github-preflight` (the `Tag Publish Protection` ruleset is
  active on exactly `refs/tags/v*`, immutable releases are enabled, and the
  repository is public), the release source inert for Cargo with crate
  publishability reconciled against `config/release/publishable-crates.txt` and
  git dependencies allowlisted (checked before anything compiles),
  `make license-check` (with `licvet` required and per-crate `NOTICE` parity),
  `make check`, `make version-check`, `make workflow-pin`,
  `make release-tooling-test`, `make release-check`, the public-surface scan
  (including `limensafe audit-publish` across all remote refs), and the cut
  notes and changelog compare links present.
- [ ] Main CI is green on this exact commit. Preflight alone is not enough.
- [ ] Confirm on crates.io that all five crate names in
  `config/release/publishable-crates.txt` are either unclaimed (initial
  bootstrap) or already owned by the maintainer; stop if any name is held by
  another owner. Because the GitHub release becomes immutable in §4 before the
  first crates.io upload in §5, a registry name collision discovered after
  tagging cannot be corrected in the signed release notes.

## 2. Tag

- [ ] `make release-prepare-tag-message`. It creates `vX.Y.Z.txt` in
  `CROWPRIMS_TAG_MESSAGE_DIR` (never overwriting an existing file), pre-seeded
  with subject `Release X.Y.Z`, the opening summary from
  `docs/releases/vX.Y.Z.md`, and the canonical three-line attribution footer
  from `HEAD`. Inspect `vX.Y.Z.txt` and confirm it reports `[ok] ... (complete)`.
- [ ] `make release-validate-pin`.
- [ ] `make release-tag`: the tag, signed by the committed subkey, local only,
  at `HEAD`, which must equal `origin/main`.
- [ ] `make release-verify-tag`: message bytes, tagger, target, and the
  signature against the pin committed in the tagged commit.
- [ ] `make release-push-tag`: one push, then the remote object is
  re-verified.
- [ ] `make release-verify-remote-tag`: the tag verifies against the committed
  pin and the approved primary, and GitHub reports it verified.
- [ ] Record the ceremony identity once, outside the repository, and keep
  `CROWPRIMS_RELEASE_ANCHOR_FILE` set for every later step (download refuses
  to run without it):
  `CROWPRIMS_EXPECTED_TAG_OBJECT=<vX.Y.Z object> CROWPRIMS_EXPECTED_COMMIT=<commit> make release-record-anchor`.
  Every later step (download, draft, sign, upload, publish, crates.io) is bound
  to the tag object and the commit. `make release-env-check` confirms the shell.
- [ ] A failed tag is never moved or re-pushed: fix forward with a new version.

## 3. Release workflow

- [ ] The tag-triggered `Release` workflow is green: the tag verified, the
  committed anchors checked by the pinned decernor, the release source checked,
  five CLI archives (one per row of `config/release/binary-platforms.txt`), the
  verified Tier-0 `.crate` packages and identity records (`crate-crowprims-store`
  and `crate-crowprims-controllers`), the source archive, the SBOM and the
  release identity with the licenses and NOTICE uploaded as workflow artifacts.
  It has read-only permissions and creates no release. `make release-download`
  rebuilds the source archive from the verified commit and refuses one that
  differs.
- [ ] Record in `docs/releases/vX.Y.Z.md` (in a follow-up commit after the
  release) the runner group and the runner image version from the job logs of
  the two arm64 cells, which have no versioned runner label.

## 4. GitHub release (draft, then publish)

- [ ] Immutable releases are enabled on the repository (a maintainer setting)
  before the first draft is created, `refs/tags/v*` is under Tag Publish
  Protection, and the repository is **public** before running
  `make release-publish` (`make release-github-preflight`). On GitHub
  Free/Pro/Team plans, Sigstore release attestations (`gh release verify`) are
  minted only when a release is published on a public repository; if a
  first-release repository was staged while private, flip visibility to public
  **before** `make release-publish`.

One publisher per tag. Draft creation, upload and publication take a local
lock for the tag and release it on exit. The lock lives in the clone's common
git directory (`crowprims-release-locks/lanytehq-crowprims-vX.Y.Z`), so runs
from any staging directory and any worktree of one clone cannot interleave; a
run that finds it held exits 3 (`busy`) and changes nothing. The lock cannot
see another clone or another host. A maintainer who publishes from a
different machine or clone must agree with any other publisher, outside this
tooling, that only one of them works on the tag. A lock left by a crashed run
names its process and host; remove it only after confirming nothing else is
running.

Publish one version at a time. Publication intent defaults to
`CROWPRIMS_RELEASE_LATEST=true` and `CROWPRIMS_RELEASE_PRERELEASE=false`
(override `CROWPRIMS_RELEASE_LATEST=false` when cutting a maintenance release on
an older line, or `CROWPRIMS_RELEASE_PRERELEASE=true` with
`CROWPRIMS_RELEASE_LATEST=false` for a prerelease; `true` + `true` is refused).
Because "latest" is repository-wide, the per-tag lock does not order two
versions. Finish one version (published, read back, and its external
pre-publication record retained in `CROWPRIMS_RELEASE_RECORD_FILE` /
`CROWPRIMS_RELEASE_EVIDENCE_ROOT`) before you publish another version.

Run from the trusted operator checkout of the tagged commit; release steps
read the tagged commit as inert git objects, and the machine-readable asset
declaration (`config/release/release-definition.json`,
`config/release/binary-platforms.txt`) must equal its tagged copy.

- [ ] `make release`: clean, download the exact successful workflow run,
  stage notes and public material from the tagged commit, checksum, create the
  draft, sign both manifests, verify and upload (non-clobbering: any attached
  draft bytes must match local staged bytes, and only missing assets are
  uploaded). The release stays a draft.
  (In a two-step ceremony, run `make release-stage` first, inspect
  `dist/release/SHA256SUMS`, and then run `make release-sign`,
  `make release-upload` and `make release-publish` without re-running
  `make release-clean`. If `make release` is interrupted after
  `release-create-draft`, do not re-run `make release`; resume directly with
  `make release-sign` (if not yet signed), `make release-upload` and
  `make release-publish` — or if `dist/release` was cleaned, restage first with
  `make release-download release-notes release-checksums`.)
  - Expected assets: `crowprims-X.Y.Z-{linux-amd64,linux-arm64,darwin-arm64}.tar.gz`,
    `crowprims-X.Y.Z-{windows-amd64,windows-arm64}.zip`,
    `crowprims-X.Y.Z-src.tar.gz`, `sbom-X.Y.Z.cdx.json`,
    `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, `release-notes-vX.Y.Z.md`,
    `expected-fingerprints.{txt,ndjson}`, `crowprims-minisign.pub`,
    `crowprims-release-signing-key.asc`, `SHA256SUMS`, `SHA512SUMS` and their
    `.minisig` and `.asc` signatures. Both signatures on both manifests are
    required; the OpenPGP signatures must be made by the committed signing
    subkey.
- [ ] `make release-publish`. It reads the release state first (a published
  release is only verified, never edited again), verifies `release_intent` and
  public repository visibility, re-verifies the local set, writes the external
  pre-publication record (`CROWPRIMS_RELEASE_RECORD_FILE` or
  `$CROWPRIMS_RELEASE_EVIDENCE_ROOT/<tag>/release.record`, never inside the
  checkout; installed with a no-clobber hard link and never replaced), compares
  the remote draft's bytes with the record, requires the draft's notes to equal
  `docs/releases/vX.Y.Z.md` in the tagged commit and its prerelease flag to
  match `CROWPRIMS_RELEASE_PRERELEASE`, publishes with `--draft=false` and the
  declared `--prerelease` / `--latest` flags, and then reads the published
  release back (`scripts/release-verify-publication.sh`). Its exit status is
  the outcome:

  | Code | Outcome | Meaning |
  | --- | --- | --- |
  | 0 | complete | published, immutable and verified |
  | 2 | (none) | nothing judged (no tag or no valid record); no outcome line |
  | 3 | busy | another release operation for this tag in this clone holds the lock; nothing was done (also from `release-create-draft.sh` and `upload-release-assets.sh`) |
  | 10 | staged-unpublished | a check before publication failed (including draft notes or prerelease flag that differ from the declared release); the draft was not changed |
  | 11 | publication-failed | the release still reads as a draft |
  | 12 | publication-unknown | the release state could not be read |
  | 21 | published-verification-failed | the release is not immutable |
  | 22 | published-verification-failed | the tag or target commit differs from the record |
  | 23 | published-verification-failed | the asset set or bytes differ from the record |
  | 24 | published-verification-failed | the published manifests or signatures do not verify |
  | 25 | published-verification-failed | `gh release verify` (release attestation) fails |
  | 26 | published-verification-failed | `gh release verify-asset` fails for an asset |
  | 27 | published-verification-failed | prerelease, latest or release notes differ from the recorded intent |

  Only 0 is complete. For any other outcome, the maintainer who ran the
  publication records themselves as the recovery owner for the release,
  together with the outcome, its cause and the evidence location, in the
  release evidence kept outside this repository, and stays the owner until the
  release is complete or corrected by a new version. After a published-release
  outcome (11 to 27) the diagnostics are kept in a private `evidence/` directory
  beside the external pre-publication record (never uploaded) whose path is
  printed; keep it with the release evidence. After an interruption or an
  unknown response, read the actual state with `make release-verify-publication`
  before anything else. A published release is never deleted, re-created or
  re-uploaded to repair a failure; an unavailable service is retried by
  re-reading, and a failed verification is investigated and corrected with a new
  version.

## 5. crates.io (crucible PDR-0010 §3, crucible PDR-0011 Cargo profile)

Pre-tag crates.io name availability/ownership for all five crates in
`config/release/publishable-crates.txt` must already have been confirmed at the
end of §1 before cutting the tag (the GitHub release becomes immutable in §4
before the first crates.io upload, so a name collision discovered here cannot
be corrected in the signed release notes).

Run only after `make release-publish` finishes with `outcome=complete` (`exit 0`).
The maintainer steps never compile release code locally: credential-free CI
compiles and verifies each `.crate` archive and records its SHA-256; local
`cargo package --no-verify` reproduces that archive byte for byte; and
`cargo publish --no-verify` uploads strictly through
`scripts/release-cargo-provider.py`, which releases the token only for that
exact crate, version and SHA-256 `cksum`. If a remaining crate upload cannot
complete after any crate from the release (in an earlier wave or earlier in the
same wave) has already landed on crates.io, fix forward with a new patch
version; published crates.io versions and the immutable GitHub release are
permanent.

Crates publish in `make release-crates-list` topological waves:
1. **Tier 0 (leaf crates, verified in `release.yml` `crate-check`):**
   `crowprims-store`, `crowprims-controllers`
2. **Tier 1 (depends on `crowprims-store`):** `crowprims-sessions`
3. **Tier 2 (depend on `crowprims-sessions` / `crowprims-store`):**
   `crowprims`, `crowprims-transcripts`

- [ ] Token & ownership hygiene (export only now, after `make release-publish`
  exited `0`; `make release-crate-publish` re-verifies the external
  `release.record` and `scripts/release-verify-publication.sh` before reading
  or releasing the token):

  ```bash
  export CROWPRIMS_CARGO_TOKEN_FILE=/path/outside/the/repository/crates-io.token
  ```

  `CROWPRIMS_CARGO_TOKEN_FILE` points to an external file (`0600`) holding the
  crates.io token; `CARGO_REGISTRY_TOKEN` and `CARGO_REGISTRIES_*_TOKEN` are
  unset, and no Cargo config or credentials file carries a token.
  - **Initial `v0.6.1` bootstrap only:** use a short-lived token under
    `@3leapsdave` (sole human owner) carrying `publish-new` + `publish-update`.
    Publishing the five crates claims bare `crowprims` directly on crates.io as
    the live root facade crate. Immediately after all five crates publish,
    optionally add a GitHub team owner (`cargo owner --add github:lanytehq:<team>`
    for each of the five crates), revoke the `publish-new` bootstrap token on
    crates.io, and replace `CROWPRIMS_CARGO_TOKEN_FILE` with an update-only
    (`publish-update`) token scoped strictly to `crowprims-store`,
    `crowprims-controllers`, `crowprims-sessions`, `crowprims`, and
    `crowprims-transcripts`.
- [ ] `make release-crates-clean` so no `dist/crates/*.identity.json` from an
  earlier release remains.

For each crate in wave order:

- [ ] CI package verification is green on the release tag:
  - **Tier 0 (`crowprims-store`, `crowprims-controllers`):** already verified by
    the `crate-check` job of the tag-triggered `Release` workflow (`release.yml`).
  - **Tier 1 (`crowprims-sessions`, once `crowprims-store` is indexed) & Tier 2
    (`crowprims` and `crowprims-transcripts`, dispatched in parallel once
    `crowprims-sessions` is indexed):**
    `gh workflow run crates-verify.yml --ref "$CROWPRIMS_RELEASE_TAG" -f crate="$CRATE"`
- [ ] `make release-crates-fetch CRATE=$CRATE`: downloads the verified `.crate`
  and `<crate>.identity.json` from the exact successful run at the anchored
  commit (if multiple runs exist for `crates-verify.yml`, set
  `CROWPRIMS_CRATE_RUN_ID=<run-id>` for that crate's run, then unset
  `CROWPRIMS_CRATE_RUN_ID` before the next crate).
- [ ] `make release-crate-dry-run CRATE=$CRATE`: packages locally with
  `--no-verify` in an empty Cargo home and confirms exact SHA-256 byte equality
  with the CI-verified archive; nothing is uploaded.
- [ ] `make release-crate-publish CRATE=$CRATE`: after typed confirmation (or
  `CROWPRIMS_CRATE_PUBLISH_CONFIRM=$CRATE@X.Y.Z:<sha256>`), uploads through
  `scripts/release-cargo-provider.py`, polls the crates.io sparse index, and
  verifies both the sparse-index `cksum` and downloaded `.crate` bytes against
  the verified SHA-256 before moving to the next wave.

## 6. After the release

- [ ] Verify that the external pre-publication record
  (`CROWPRIMS_RELEASE_RECORD_FILE` / `$CROWPRIMS_RELEASE_EVIDENCE_ROOT/<tag>/release.record`)
  and the ceremony anchor (`CROWPRIMS_RELEASE_ANCHOR_FILE`) are archived in the
  release evidence directory outside this repository, then run
  `make release-clean`.
- [ ] A consumer can resolve the release both from crates.io
  (`crowprims-sessions = "X.Y.Z"`, `crowprims-transcripts = "X.Y.Z"`) and from
  the signed git tag (`git = "https://github.com/lanytehq/crowprims", tag = "vX.Y.Z"`).
- [ ] Someone other than the publisher verifies the published release: the
  tag, the anchors, immutability, the manifests and every digest
  (`CROWPRIMS_RELEASE_TAG=vX.Y.Z make release-stage-published`).
