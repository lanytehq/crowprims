#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# release-stage-published.sh stages only a published (non-draft), immutable
# GitHub release at the verified tagged commit, whose public material equals
# the tagged commit's. Mocked remote state; the tag and signature checks are
# covered by their own suites and stubbed here.
# shellcheck disable=SC2031 # The sourced release-common.sh assigns these names only inside its own subshell functions.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
scratch="$fixture_dir"
repo="$scratch/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
mkdir -p "$repo/scripts" "$repo/config/release" "$repo/keys" "$repo/docs/security" "$repo/docs/releases" \
	"$scratch/remote" "$scratch/state" "$scratch/bin"
cp "$fixture_root/scripts/"{release-stage-published.sh,release-common.sh,release-gh.sh,release-decernor.sh,verify-checksums.sh,validate-release-assets.sh} "$repo/scripts/"
cp "$fixture_root/config/release/binary-platforms.txt" "$fixture_root/config/release/release-definition.json" "$repo/config/release/"
for stub in verify-pinned-tag verify-public-keys verify-signatures release-verify-published-tag; do
	printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/$stub.sh"
done
chmod +x "$repo/scripts/"*.sh
printf 'gpg %040d\nminisign %064d\n' 0 0 >"$repo/keys/expected-fingerprints.txt"
printf '{"synthetic":true}\n' >"$repo/keys/expected-fingerprints.ndjson"
printf 'synthetic public key export\n' >"$repo/docs/security/release-signing-keys.asc"
printf 'untrusted comment: synthetic\nsynthetic\n' >"$repo/docs/security/crowprims-minisign.pub"
printf '## v1.2.3\n\nSynthetic notes.\n' >"$repo/docs/releases/v1.2.3.md"
git -C "$repo" add -A
git -C "$repo" commit -qm fixture
git -C "$repo" tag -a -m v1.2.3 v1.2.3
commit="$(git -C "$repo" rev-parse HEAD)"
export CROWPRIMS_RELEASE_TAG=v1.2.3
# shellcheck source=scripts/release-common.sh
source "$repo/scripts/release-common.sh"
# The published set: synthetic payloads, the committed public material, and
# manifests that match.
while IFS= read -r name; do printf 'synthetic %s\n' "$name" >"$scratch/remote/$name"; done < <(release_signable_assets)
cp "$repo/keys/expected-fingerprints.txt" "$repo/keys/expected-fingerprints.ndjson" "$scratch/remote/"
cp "$repo/docs/security/release-signing-keys.asc" "$scratch/remote/crowprims-release-signing-key.asc"
cp "$repo/docs/security/crowprims-minisign.pub" "$scratch/remote/crowprims-minisign.pub"
cp "$repo/docs/releases/v1.2.3.md" "$scratch/remote/release-notes-v1.2.3.md"
files=()
while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
(
	cd "$scratch/remote"
	shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
	shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
)
for signature in SHA256SUMS.minisig SHA512SUMS.minisig SHA256SUMS.asc SHA512SUMS.asc; do
	printf 'synthetic signature\n' >"$scratch/remote/$signature"
done
cp -R "$scratch/remote" "$scratch/remote.good"
fixture_release_gh "$scratch/bin"
CROWPRIMS_DECERNOR_BIN="$(fixture_decernor)"
export CROWPRIMS_DECERNOR_BIN PATH="$scratch/bin:$PATH" FIXTURE_REMOTE="$scratch/remote" FIXTURE_COMMIT="$commit" \
	FIXTURE_CALLS="$scratch/calls" FIXTURE_STATE="$scratch/state"
unset CROWPRIMS_GPG_SIGNING_FINGERPRINT CROWPRIMS_RELEASE_ANCHOR_FILE
touch "$scratch/state/published"
cd "$repo"
stage() { rm -rf "$scratch/out" "$scratch/out.anchor"; ./scripts/release-stage-published.sh v1.2.3 "$scratch/out"; }
refused() {
	expect_fail_with "$@" stage
	[[ ! -e "$scratch/out" && ! -e "$scratch/out.anchor" ]] || {
		echo "error: a refused release was staged ($1)" >&2
		exit 1
	}
}

# A published, immutable release at the tagged commit stages, with its anchor.
stage >/dev/null
[[ -f "$scratch/out/SHA256SUMS" ]]
grep -qx "commit=$commit" "$scratch/out.anchor"
grep -q '^api repos/lanytehq/crowprims/releases/tags/v1.2.3 --hostname github.com$' "$scratch/calls"

# The release object's own immutability field is required: false or absent
# both fail, after every other release check has passed.
IMMUTABLE=false refused 'published release v1.2.3 is not immutable \(immutable=false\)'
IMMUTABLE=absent refused 'published release v1.2.3 is not immutable \(immutable=null\)'
# A draft, or a release at another commit, is not a published release.
rm "$scratch/state/published"
refused 'must be published \(non-draft\) at the verified tagged commit'
touch "$scratch/state/published"
BAD_TARGET="$(printf '%040d' 2)" refused 'must be published \(non-draft\) at the verified tagged commit'
# Published public material must equal the tagged commit's.
printf 'other key\n' >"$scratch/remote/crowprims-minisign.pub"
refused 'public material differs from verified commit \(docs/security/crowprims-minisign.pub\)'
rm -rf "$scratch/remote" && cp -R "$scratch/remote.good" "$scratch/remote"
# The inventory comes from the tagged declaration: a working-tree platform
# list that drifted from it (even consistently with a smaller remote set) is
# refused before anything is downloaded.
grep -v '^windows-arm64 ' config/release/binary-platforms.txt >"$scratch/platforms"
cp "$scratch/platforms" config/release/binary-platforms.txt
rm "$scratch/remote/crowprims-1.2.3-windows-arm64.zip"
: >"$scratch/calls"
refused 'release declaration config/release/binary-platforms.txt differs from the tagged commit'
if grep -q '^release download' "$scratch/calls"; then
	echo 'error: assets were downloaded under a drifted declaration' >&2
	exit 1
fi
git checkout -q -- config/release/binary-platforms.txt
rm -rf "$scratch/remote" && cp -R "$scratch/remote.good" "$scratch/remote"
# An unexpected or missing asset changes the inventory.
printf extra >"$scratch/remote/extra.txt"
refused 'published GitHub release asset inventory mismatch'
rm "$scratch/remote/extra.txt" "$scratch/remote/NOTICE"
refused 'published GitHub release asset inventory mismatch'
rm -rf "$scratch/remote" && cp -R "$scratch/remote.good" "$scratch/remote"
stage >/dev/null
echo '[ok] published-release staging: immutable, non-draft, same commit, committed public material, exact inventory'
