#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Maintainer promotion of a verified, exact draft release, then an independent
# read of the published result (scripts/release-verify-publication.sh).
#
# Before publication the staged set is verified again, the external
# pre-publication record is written (release_record_path), the remote draft is
# re-read and compared with that record, the draft's notes and prerelease flag
# are compared with the tagged release notes and the declared intent, and the
# repository is verified to be public so GitHub mints the immutable release
# attestation. Only then is the draft published with the declared intent.
#
# Outcome (exit status, also printed as "outcome=<name> cause=<cause>"):
#   0      complete: published, immutable and verified
#   10     staged-unpublished: a check before publication failed; the draft
#          was not changed
#   12     publication-unknown: the release state could not be read first
#   3      busy: another local release operation for this tag holds the lock;
#          nothing was done
#   11-27  publication-failed, publication-unknown or
#          published-but-verification-failed, as reported by
#          scripts/release-verify-publication.sh after the publication request
# None but 0 is complete. A published release is never deleted, re-created or
# re-uploaded to repair a failure; re-run the read with
# `make release-verify-publication`.
#
# Usage: release-publish.sh [dir]   (CROWPRIMS_RELEASE_TAG required)
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
directory="${1:-dist/release}"
tag="$(release_tag)"

# One local release operation per tag at a time; the lock is released on exit.
release_lock_or_busy
trap release_unlock EXIT

staged() {
	echo "error: $1; the draft was not published" >&2
	echo "outcome=staged-unpublished cause=$1" >&2
	exit 10
}
# Each check runs as its own process, so its failure is never masked.
check() {
	local cause="$1"
	shift
	"$@" || staged "$cause"
}
# shellcheck disable=SC2329 # Invoked through check.
in_child() {
	bash -c 'set -euo pipefail; source "$1/scripts/release-common.sh"; shift; "$@"' _ "$root" "$@"
}

# A release that is already published is never edited again: the actual state
# is read first, and a published release goes straight to verification.
# GitHub's get-release-by-tag endpoint answers 404 for a draft, so the state is
# read with the CLI's release view, which also resolves a draft by its tag.
state="$(release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" --json isDraft --jq .isDraft 2>/dev/null)" || {
	echo "error: release $tag state could not be read before publication" >&2
	echo "outcome=publication-unknown cause=release $tag state could not be read before publication" >&2
	exit 12
}
case "$state" in
true) ;;
false)
	echo "note: release $tag is already published; verifying it, not publishing again" >&2
	status=0
	"$root/scripts/release-verify-publication.sh" "$directory" || status=$?
	exit "$status"
	;;
*)
	echo "error: release $tag reports no draft state" >&2
	echo "outcome=publication-unknown cause=release $tag reports no draft state" >&2
	exit 12
	;;
esac

check 'publication intent' in_child release_intent >/dev/null
intent="$(release_intent)"
read -r want_prerelease want_latest <<<"$intent"

check 'staged inventory' "$root/scripts/validate-release-assets.sh" "$directory" signed
check 'staged checksums' "$root/scripts/verify-checksums.sh" "$directory"
check 'staged public material' "$root/scripts/verify-staged-public.sh" "$directory"
check 'staged signatures' "$root/scripts/verify-signatures.sh" "$directory"
check 'tag identity' in_child require_published_anchor "$directory"
check 'repository visibility' in_child verify_repository_public_visibility "$directory"
check 'pre-publication record' in_child write_publication_record "$directory"
check 'remote draft differs from the pre-publication record' in_child verify_remote_release_record "$directory"
check 'draft notes or prerelease flag differ from the declared release' in_child verify_draft_metadata "$directory"
# Immediately before the publication request, the tag, declaration and visibility again.
check 'tag identity' in_child require_published_anchor "$directory"
check 'repository visibility' in_child verify_repository_public_visibility "$directory"

latest_flag="--latest"
if [[ "$want_latest" == false ]]; then
	latest_flag="--latest=false"
fi
status=0
release_gh release edit "$tag" --repo "$CROWPRIMS_REPOSITORY" --draft=false --prerelease="$want_prerelease" "$latest_flag" || status=$?
if ((status != 0)); then
	echo "warning: the publication request failed (exit $status); reading the actual release state" >&2
fi
status=0
"$root/scripts/release-verify-publication.sh" "$directory" || status=$?
exit "$status"
