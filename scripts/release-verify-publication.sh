#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Read a published release independently and judge it against the
# pre-publication record written by scripts/release-publish.sh
# (<dir>.record): the release object, the tag it resolves to, the attached
# asset set and its downloaded bytes, the manifests and signatures, and the
# forge release and asset attestations. Safe to re-run: it changes nothing.
#
# Outcome (exit status, also printed as "outcome=<name> cause=<cause>"):
#   0   complete
#   11  publication-failed: the release still reads as a draft
#   12  publication-unknown: the release state cannot be read
#   21  published-verification-failed: the release is not immutable
#   22  published-verification-failed: the tag or target commit differs
#   23  published-verification-failed: the asset set or bytes differ from the
#       pre-publication record
#   24  published-verification-failed: the published manifests or signatures
#       do not verify
#   25  published-verification-failed: the release attestation does not verify
#   26  published-verification-failed: an asset attestation does not verify
#   27  published-verification-failed: prerelease or latest differs from the
#       declared intent (not a prerelease, latest)
#   2   nothing judged: no valid record or tag input
#
# Usage: release-verify-publication.sh [dir]   (CROWPRIMS_RELEASE_TAG required)
# shellcheck disable=SC2031 # The sourced release-common.sh assigns these names only inside its own subshell functions.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
directory="${1:-dist/release}"
record="$directory.record"
tag="$(release_tag)" || exit 2

# On any outcome other than complete, the diagnostics read so far (release
# object, downloads, command output) are kept in a private evidence directory
# under the staged directory's parent (dist/evidence/ by default, never
# uploaded), with the record and the outcome, and its location is printed.
keep_evidence() {
	local code="$1" name="$2" cause="$3" evidence_root evidence complete=1
	evidence_root="$(dirname "$directory")/evidence"
	evidence="$evidence_root/$tag-$(date -u +%Y%m%dT%H%M%SZ)-$$"
	if ! mkdir -p "$evidence_root" 2>/dev/null || ! mkdir -m 700 "$evidence" 2>/dev/null; then
		echo "warning: the diagnostics could not be kept under $evidence_root" >&2
		return 0
	fi
	cp -R "$scratch/." "$evidence/" 2>/dev/null || complete=0
	cp "$record" "$evidence/pre-publication.record" 2>/dev/null || complete=0
	{ printf 'outcome=%s\ncode=%s\ncause=%s\n' "$name" "$code" "$cause" >"$evidence/outcome.txt"; } 2>/dev/null || complete=0
	if ((complete)); then
		echo "evidence: $evidence" >&2
	else
		echo "warning: the diagnostics were kept only in part" >&2
		echo "evidence: $evidence (partial)" >&2
	fi
}

outcome() {
	local code="$1" name="$2" cause="$3"
	# Best-effort: a failure to keep evidence never replaces the outcome.
	keep_evidence "$code" "$name" "$cause" || true
	echo "error: $cause" >&2
	echo "outcome=$name cause=$cause" >&2
	exit "$code"
}
failed() { outcome "$1" published-verification-failed "$2"; }

[[ -f "$record" && ! -L "$record" ]] || {
	echo "error: pre-publication record $record is required" >&2
	exit 2
}
object="$(release_record_field "$record" object)" || exit 2
commit="$(release_record_field "$record" commit)" || exit 2
[[ "$(release_record_field "$record" tag)" == "$tag" && "$object" =~ ^[0-9a-f]{40}$ && "$commit" =~ ^[0-9a-f]{40}$ ]] || {
	echo "error: $record is not a pre-publication record for $tag" >&2
	exit 2
}

scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-publication.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

# The release object, read by tag. Unreadable is unknown, never assumed.
if ! release_gh api "repos/$CROWPRIMS_REPOSITORY/releases/tags/$tag" >"$scratch/release.json" 2>"$scratch/err" ||
	! jq -e 'type == "object"' "$scratch/release.json" >/dev/null 2>&1; then
	# This endpoint answers 404 while the release is still a draft; only a
	# draft that the CLI's release view finds by its tag turns that 404 into
	# "still a draft".
	if grep -q 'HTTP 404' "$scratch/err" &&
		[[ "$(release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" --json isDraft --jq .isDraft 2>/dev/null)" == true ]]; then
		outcome 11 publication-failed "release $tag is still a draft"
	fi
	outcome 12 publication-unknown "release $tag state could not be read"
fi
draft="$(jq -r '.draft' "$scratch/release.json")"
[[ "$draft" != true ]] || outcome 11 publication-failed "release $tag is still a draft"
[[ "$draft" == false ]] || outcome 12 publication-unknown "release $tag reports no draft state"

# The same tag and target commit, and the tag ref still the recorded object.
[[ "$(jq -r '.tag_name' "$scratch/release.json")" == "$tag" &&
	"$(jq -r '.target_commitish' "$scratch/release.json")" == "$commit" ]] ||
	failed 22 "release $tag names another tag or target commit than the record"
CROWPRIMS_RELEASE_TAG="$tag" CROWPRIMS_EXPECTED_TAG_OBJECT="$object" CROWPRIMS_EXPECTED_COMMIT="$commit" \
	"$root/scripts/release-verify-published-tag.sh" >"$scratch/tag.out" 2>&1 ||
	failed 22 "tag $tag no longer resolves to the recorded tag object and commit"

# The release object's own immutability field is the evidence; a repository
# setting is not.
[[ "$(jq -r '.immutable' "$scratch/release.json")" == true ]] ||
	failed 21 "release $tag is not immutable (immutable=$(jq -c '.immutable' "$scratch/release.json"))"

# The attached set and the downloaded bytes are the recorded ones.
jq -r '.assets[]?.name' "$scratch/release.json" | LC_ALL=C sort >"$scratch/listed"
grep '^asset=' "$record" | awk '{print $3}' | LC_ALL=C sort >"$scratch/recorded"
cmp -s "$scratch/listed" "$scratch/recorded" ||
	failed 23 "release $tag lists another asset set than the pre-publication record"
mkdir "$scratch/assets"
release_gh release download "$tag" --repo "$CROWPRIMS_REPOSITORY" --pattern '*' --dir "$scratch/assets" >/dev/null 2>"$scratch/err" ||
	failed 23 "release $tag assets could not be downloaded"
release_record_compare "$record" "$scratch/assets" 2>"$scratch/err" ||
	failed 23 "$(tr '\n' ' ' <"$scratch/err" | sed 's/^error: //; s/ *$//') (release $tag)"

# The downloaded manifests list the set and carry both valid signatures.
if ! "$root/scripts/verify-checksums.sh" "$scratch/assets" >"$scratch/out" 2>&1 ||
	! "$root/scripts/verify-signatures.sh" "$scratch/assets" >"$scratch/out" 2>&1; then
	failed 24 "release $tag manifests or signatures do not verify"
fi

# The forge attestations, with an explicit repository and tag. They
# supplement the OpenPGP and minisign chains above; they never replace them.
release_gh release verify "$tag" --repo "$CROWPRIMS_REPOSITORY" >"$scratch/out" 2>&1 ||
	failed 25 "release $tag attestation does not verify"
while IFS= read -r name; do
	release_gh release verify-asset "$tag" "$scratch/assets/$name" --repo "$CROWPRIMS_REPOSITORY" >"$scratch/out" 2>&1 </dev/null ||
		failed 26 "release $tag asset attestation does not verify: $name"
done <"$scratch/recorded"

# The declared intent: not a prerelease, and the latest release.
[[ "$(jq -r '.prerelease' "$scratch/release.json")" == false ]] ||
	failed 27 "release $tag is marked prerelease"
latest="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/releases/latest" --jq .tag_name 2>/dev/null)" ||
	failed 27 "the latest release could not be read"
[[ "$latest" == "$tag" ]] || failed 27 "release $tag is not the latest release (latest is $latest)"

echo "outcome=complete"
echo "[ok] release $tag is published, immutable and verified against $record"
