# Release Signing and Verification

Official crowprims releases use GPG-signed annotated Git tags and
`SHA256SUMS` and `SHA512SUMS` manifests that each carry a minisign signature
and an OpenPGP signature by the committed signing subkey. These are separate
signatures, and all are required. Manifest minisign signatures are currently in
the **`Ed25519-only`** state (`PDR-0008 §2.9`); dual SLH-DSA `.minisig2`
signatures will be added once the post-quantum toolchain and org key rollout
completes.

Establish the expected GPG primary key, the exact signing subkey, and the
minisign public-blob fingerprint through an independently trusted maintainer
channel before accepting downloaded public keys. A key distributed beside a
signature is not independent authentication.

## Public pins

| File | Contents |
| --- | --- |
| `docs/security/release-signing-keys.asc` | Public OpenPGP export: the approved primary key and the exact signing subkey, nothing else (the same export the other 3 Leaps prims commit) |
| `docs/security/crowprims-minisign.pub` | The minisign public key that signs the checksum manifests |
| `config/release/signing-subkey.txt` | The fingerprint of the one signing subkey tags may use |
| `config/release/tagger-identity.txt` | The exact git tagger identity |
| `keys/expected-fingerprints.txt` | Two lines: the OpenPGP primary fingerprint, then the minisign public-blob SHA-256 |
| `keys/expected-fingerprints.ndjson` | The checker's fingerprint records for the same two keys |
| `config/release/decernor-ci-sha256.txt` | Digest and filename of the checker archive the tag workflow and CI download |
| `config/yamlprims-cli.txt` | The `yamlprims` CLI the workflow checkers read YAML with: the SHA-256 of the binary for each platform (the trust anchor; `CROWPRIMS_YAMLPRIMS_BIN` only says where to read it, and only a private copy with a committed digest runs), the minimum version, and the archive digests CI downloads |
| `config/release/release-workflow.sha256` | Digests of every reviewed workflow and local action (workflows must be read-only) |
| `config/release/release-definition.json` | Machine-readable release asset declaration, public material map, checksum/signature inventory, and required `public` repository visibility |
| `config/release/binary-platforms.txt` | The command-line archive matrix; release staging and the tag workflow's build matrix must both equal it |
| `config/release/git-dependencies.txt` | The only git dependencies the release source may use, each with its repository, tag and locked commit |

The minisign pin and the two anchor files are written once by the maintainer
(`make release-export-pin`, `make release-insert-anchors`; see
`RELEASE_CHECKLIST.md` section 0). Until they are committed, pin validation,
the pre-tag gate and the tag workflow fail closed.

Release staging extracts the public keys from the verified tagged commit as
inert blobs, not from the current checkout or an external public-key locator.
The published `crowprims-minisign.pub` asset must match the committed file
byte-for-byte; fingerprint verification remains required.

## Fingerprint anchors

The text and NDJSON anchors in each tagged commit are derived by
`decernor 0.1.8` or newer. The minisign fingerprint covers the decoded public
blob, not its comment or the whole file. Verify exported public material
against both anchors with that tool, then use the approved minisign public key
to verify both manifests and check every listed digest. Require the complete
expected asset set.

## Tags

A release is one tag, `vX.Y.Z` (see
[ADR-0002](../decisions/ADR-0002-release-identity-and-tags.md)). It must be
annotated, signed by the committed signing subkey, and point at the release
commit. Verification refuses a release where the tag is missing or points
elsewhere. The GitHub release is bound to `vX.Y.Z`.

Tag verification reads committed public data in an isolated keyring and
requires the exact signing subkey. The forge's own "verified" flag is an
additional check. Historical tags are not retroactively signed.

The tag workflow has read-only permissions and creates no release. A passing
tag workflow is a consistency signal; it is not release authorization. Every
workflow's reviewed contents are pinned by digest in
`config/release/release-workflow.sha256`; `make workflow-pin`, the CI
`release-tooling` job, the pre-tag gate and tag verification fail on any
change until that pin is updated, so a workflow change is always a reviewed
change to a trust file.

## Publication

The maintainer creates the draft locally from the tag workflow's artifacts,
signs both manifests and uploads them without clobbering already-attached draft
bytes. Before publishing, the release tooling verifies that the GitHub
repository is public (required on GitHub Free/Pro/Team plans for Sigstore
release attestations), writes an external pre-publication record outside the
checkout (`CROWPRIMS_RELEASE_RECORD_FILE` or
`$CROWPRIMS_RELEASE_EVIDENCE_ROOT/<tag>/release.record`, recording the tag
object and commit, the declaration digests, the normalized release notes
SHA-256, the `prerelease`/`latest` intent, and every asset's size and SHA-256),
and compares the remote draft's bytes and metadata with it. After publishing,
it reads the release back and requires that the release is not a draft, reports
itself immutable, names the same tag and commit, matches the recorded
`prerelease`, `latest` and `notes_sha256` fields, holds exactly the recorded
bytes with valid manifests and signatures, and that `gh release verify` and
`gh release verify-asset` pass for the repository and tag. Each failure has its
own outcome; only a fully verified release is complete. GitHub's release
attestation supplements the OpenPGP and minisign chains; it does not replace
them.

The pre-publication record is installed atomically and never replaced, and
draft creation, upload and publication for one tag are serialized by a local
lock in the clone's common git directory, shared by every worktree and
staging directory of that clone. It does not reach another clone or host:
there is one publisher per tag, and maintainers on different hosts coordinate
outside this tooling before any of them stages, uploads or publishes it.

Nothing is published to a package registry. Consumers pin a release tag from
git.

## Not applicable

- The `crowprims` binary verifies no signatures, so it embeds no key.
- No signing key has been retired; there are no retired pins.
- The build verifies no third-party tool with a minisign key; the checker and
  the `yamlprims` CLI that CI downloads are pinned by SHA-256.
