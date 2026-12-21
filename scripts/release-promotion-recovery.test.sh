#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Remote bytes and partial/completed retry controls, without real API writes.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
root="$fixture_root"
scratch="$fixture_dir"
fixture="$scratch/repo"
git init -q -b main "$fixture"
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
mkdir -p "$fixture/scripts" "$fixture/config/release" "$scratch/local" "$scratch/remote" "$scratch/state" "$scratch/bin"
cp "$root/scripts/"{release-common.sh,release-publish.sh,release-verify-publication.sh,upload-release-assets.sh,validate-release-assets.sh,verify-checksums.sh,release-gh.sh} "$fixture/scripts/"
cp "$root/config/release/binary-platforms.txt" "$root/config/release/release-definition.json" "$fixture/config/release/"
for helper in verify-staged-public verify-signatures; do printf '#!/usr/bin/env bash\nexit 0\n' >"$fixture/scripts/$helper.sh"; done
cat >"$fixture/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${MOVED:-0}" == 0 && "$CROWPRIMS_EXPECTED_COMMIT" == "$(git rev-parse refs/tags/v1.2.3^{})" ]]
SH
chmod +x "$fixture/scripts/"*.sh
# The release notes the draft must carry, from the tagged commit.
mkdir -p "$fixture/docs/releases"
printf 'synthetic release-notes-v1.2.3.md\n' >"$fixture/docs/releases/v1.2.3.md"
git -C "$fixture" add -A
git -C "$fixture" commit -qm fixture
git -C "$fixture" tag v1.2.3
export CROWPRIMS_RELEASE_TAG=v1.2.3
source "$root/scripts/release-common.sh"
while IFS= read -r name; do printf 'synthetic %s\n' "$name" >"$scratch/local/$name"; done < <(release_signable_assets)
files=()
while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
(
    cd "$scratch/local"
    shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
    shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
)
printf synthetic >"$scratch/local/SHA256SUMS.minisig"
printf synthetic >"$scratch/local/SHA512SUMS.minisig"
printf synthetic >"$scratch/local/SHA256SUMS.asc"
printf synthetic >"$scratch/local/SHA512SUMS.asc"
cp "$scratch/local/"* "$scratch/remote/"
commit="$(git -C "$fixture" rev-parse HEAD)"
printf 'tag=v1.2.3\nobject=%040d\ncommit=%s\n' 1 "$commit" >"$scratch/local.anchor"
cp "$scratch/local.anchor" "$scratch/ceremony.anchor"
export CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/ceremony.anchor"
fixture_release_gh "$scratch/bin"
export PATH="$scratch/bin:$PATH" FIXTURE_REMOTE="$scratch/remote" FIXTURE_COMMIT="$commit" FIXTURE_CALLS="$scratch/calls" \
    FIXTURE_STATE="$scratch/state"
cd "$fixture"
fail() {
    : >"$scratch/calls"
    if "$@" >"$scratch/output" 2>&1; then
        echo 'error: expected promotion/recovery rejection' >&2
        exit 1
    fi
    if grep -q -- '--draft=false' "$scratch/calls"; then
        echo 'error: held bytes were promoted' >&2
        exit 1
    fi
}
./scripts/release-publish.sh "$scratch/local" >/dev/null
rm "$scratch/state/published"
for name in crowprims-1.2.3-linux-amd64.tar.gz SHA256SUMS SHA256SUMS.minisig; do
    printf poison >"$scratch/remote/$name"
    fail ./scripts/release-publish.sh "$scratch/local"
    cp "$scratch/local/$name" "$scratch/remote/$name"
done
# Known draft subsets and complete signed drafts may be safely resumed without
# clobbering attached bytes; divergent attached bytes are refused.
# Exercise mixed-case signed vs checksummed sets under a UTF-8 locale so BSD/GNU
# comm never diverges from LC_ALL=C sort order (uppercase SHA* vs lowercase
# crowprims-*), while fake gh refuses duplicate uploads when --clobber is absent.
rm -f "$scratch/local.record"
rm "$scratch/remote/SHA256SUMS.minisig" "$scratch/remote/SHA512SUMS.minisig" \
    "$scratch/remote/SHA256SUMS.asc" "$scratch/remote/SHA512SUMS.asc"
env -u LC_ALL LANG=en_US.UTF-8 LC_COLLATE=en_US.UTF-8 \
    ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local" >/dev/null
rm "$scratch/remote/SHA512SUMS.minisig"
printf poison >"$scratch/remote/SHA256SUMS.minisig"
fail ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local"
grep -q 'attached draft asset SHA256SUMS.minisig differs from verified local staged bytes; refusing to clobber' "$scratch/output"
cp "$scratch/local/SHA256SUMS.minisig" "$scratch/remote/SHA256SUMS.minisig"
# Direct negative control: gh release upload without --clobber rejects an already-attached asset.
fail gh release upload v1.2.3 "$scratch/local/SHA256SUMS" --repo lanytehq/crowprims
grep -q 'asset under the same name already exists: \[SHA256SUMS\]' "$scratch/output"
env -u LC_ALL LANG=en_US.UTF-8 LC_COLLATE=en_US.UTF-8 \
    ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local" >/dev/null
: >"$scratch/calls"
env -u LC_ALL LANG=en_US.UTF-8 LC_COLLATE=en_US.UTF-8 \
    ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local" >/dev/null
if grep -q '^release upload ' "$scratch/calls"; then
    echo 'error: complete draft retry unexpectedly invoked gh release upload' >&2
    exit 1
fi
./scripts/release-publish.sh "$scratch/local" >/dev/null
rm "$scratch/state/published"
printf extra >"$scratch/remote/extra"
fail ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local"
rm "$scratch/remote/extra"
fail env BAD_TARGET=wrong ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local"
# A branch name as targetCommitish (a draft created without --target) is refused,
# never resolved: the draft must name the anchored commit.
fail env BAD_TARGET=main ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local"
fail env PUBLIC=1 ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local"
fail env MOVED=1 ./scripts/upload-release-assets.sh v1.2.3 "$scratch/local"
echo '[ok] remote byte agreement and safe partial/completed draft-upload retries'
