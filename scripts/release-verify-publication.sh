#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Read a published release independently and judge it against the external
# pre-publication record written by scripts/release-publish.sh
# (release_record_path): the release object, the tag it resolves to, the
# attached asset set and its downloaded bytes, the manifests and signatures,
# the release notes and latest/prerelease intent, and the forge release and
# asset attestations. Safe to re-run: it changes nothing.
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
#   27  published-verification-failed: prerelease, latest or release notes
#       differ from the recorded intent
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
tag="$(release_tag)" || exit 2
record="$(release_record_path "$directory")" || exit 2

# On any outcome other than complete, the diagnostics read so far (release
# object, downloads, command output) are kept in a private evidence directory
# beside the external record (never uploaded), with the record and the outcome,
# and its location is printed. Refuses symlinked record parent or evidence dirs
# while allowing system ancestor symlinks (e.g., macOS /tmp and /var).
keep_evidence() {
	local code="$1" name="$2" cause="$3" evidence_root evidence complete=1
	evidence_root="$(dirname "$record")/evidence"
	if ! python3 -I -B - "$evidence_root" <<'PYTHON' 2>/dev/null; then
import os
import pathlib
import stat
import sys

target = pathlib.Path(sys.argv[1])
parent = target.parent
if not os.path.lexists(parent):
    sys.exit(1)
st_parent = os.lstat(parent)
if stat.S_ISLNK(st_parent.st_mode) or not stat.S_ISDIR(st_parent.st_mode):
    sys.exit(1)
if os.path.lexists(target):
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        sys.exit(1)
else:
    os.mkdir(target, 0o700)
PYTHON
		echo "warning: the diagnostics could not be kept under $evidence_root" >&2
		return 0
	fi
	evidence="$evidence_root/$tag-$(date -u +%Y%m%dT%H%M%SZ)-$$"
	if [[ -L "$evidence" ]] || ! mkdir -m 700 "$evidence" 2>/dev/null; then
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
notes_sha256="$(release_record_field "$record" notes_sha256 2>/dev/null || true)"
want_prerelease="$(release_record_field "$record" prerelease 2>/dev/null || echo false)"
want_latest="$(release_record_field "$record" latest 2>/dev/null || echo true)"
[[ "$(release_record_field "$record" tag)" == "$tag" && "$object" =~ ^[0-9a-f]{40}$ && "$commit" =~ ^[0-9a-f]{40}$ &&
	("$want_prerelease" == true || "$want_prerelease" == false) &&
	("$want_latest" == true || "$want_latest" == false) &&
	! ("$want_prerelease" == true && "$want_latest" == true) &&
	(-z "$notes_sha256" || "$notes_sha256" =~ ^[0-9a-f]{64}$) ]] || {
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

# The recorded intent: prerelease flag, latest release state, and release notes.
actual_prerelease="$(jq -r '.prerelease' "$scratch/release.json")"
if [[ "$actual_prerelease" != "$want_prerelease" ]]; then
	if [[ "$actual_prerelease" == true ]]; then
		failed 27 "release $tag is marked prerelease"
	fi
	failed 27 "release $tag prerelease state ($actual_prerelease) differs from the recorded intent ($want_prerelease)"
fi
if [[ "$want_latest" == true ]]; then
	latest="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/releases/latest" --jq .tag_name 2>/dev/null)" ||
		failed 27 "the latest release could not be read"
	[[ "$latest" == "$tag" ]] || failed 27 "release $tag is not the latest release (latest is $latest)"
else
	if latest="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/releases/latest" --jq .tag_name 2>"$scratch/latest.err")"; then
		[[ -n "$latest" ]] || failed 27 "the latest release could not be read"
		[[ "$latest" != "$tag" ]] || failed 27 "release $tag is marked latest contrary to the recorded intent (latest=false)"
	elif grep -q 'HTTP 404' "$scratch/latest.err"; then
		: # GitHub returns 404 only when no non-prerelease release exists yet.
	else
		failed 27 "the latest release could not be read"
	fi
fi
if [[ -n "$notes_sha256" ]]; then
	jq -j '.body // ""' "$scratch/release.json" >"$scratch/published-body"
	actual_notes_sha256="$(python3 -I -B - "$scratch/published-body" <<'PYTHON'
import hashlib, pathlib, sys
norm = pathlib.Path(sys.argv[1]).read_bytes().replace(b"\r\n", b"\n").rstrip(b"\n")
print(hashlib.sha256(norm).hexdigest())
PYTHON
)"
	[[ "$actual_notes_sha256" == "$notes_sha256" ]] ||
		failed 27 "release $tag notes differ from the pre-publication record"
fi

echo "outcome=complete"
echo "[ok] release $tag is published, immutable and verified against $record"
