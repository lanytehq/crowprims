# Release checklist

For the operator cutting a release. Version through **Make only**. Tag
is annotated and **unsigned**. The `v` prefix is mandatory.

Do **not** invent `CROWPRIMS_RELEASE_TAG`. One operator input:

```text
CROWPRIMS_RELEASE_KEY=vX.Y.Z
```

That value must match `^v[0-9]+\.[0-9]+\.[0-9]+$` and equal
`v$(tr -d ' \t\r\n' < VERSION)`. A bare `X.Y.Z` is rejected.

## Prepare

- [ ] Bump **only** via Make: `make version-set V=X.Y.Z` then
      `make version-sync` then `make version-check`. Never hand-edit
      crate versions.
- [ ] `CHANGELOG.md` has `## [X.Y.Z]` and compare footer links.
- [ ] `RELEASE_NOTES.md` has `## vX.Y.Z`; copy **that section only**
      to `docs/releases/vX.Y.Z.md` (signed / GitHub payload).
- [ ] `make check` and `make demo-release` green on the release tree.
- [ ] `main` CI green on the merge commit.

Run the Make targets even when `VERSION` already matches, so the bump
path is the one on record.

## Tag (annotated, unsigned)

CI does not sign. Do **not** `git tag -s`. The maintainer signs the
**draft artifacts** locally after the draft exists.

```bash
: "${CROWPRIMS_RELEASE_KEY:?set to vX.Y.Z}"
make release-guard-tag-version
git tag -a "$CROWPRIMS_RELEASE_KEY" -m "$CROWPRIMS_RELEASE_KEY: bounded recovery census"
git push origin "$CROWPRIMS_RELEASE_KEY"
```

The tag must be annotated (`git cat-file -t` reports `tag`) and on
`HEAD`, or the release workflow fails closed.

## Monitor

- [ ] Tag push runs **CI** on `vX.Y.Z` **and** `release.yml`.
- [ ] `release.yml` validates the tag, packages the workspace, builds
      the CLI matrix, attaches the SBOM, and opens a **draft** release.
- [ ] If Release fails: delete the tag
      (`git push --delete origin "$CROWPRIMS_RELEASE_KEY"`,
      `git tag -d "$CROWPRIMS_RELEASE_KEY"`), fix, retag. Never move a
      tag.
- [ ] Maintainer signs checksums locally before anything is announced.
