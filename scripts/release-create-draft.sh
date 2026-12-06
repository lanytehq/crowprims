#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Maintainer-only draft creation from the complete checksummed release set.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
source "$root/scripts/release-common.sh"
export CROWPRIMS_RELEASE_TAG="${1:?canonical tag required}"
directory="${2:-dist/release}"
# One local release operation per tag at a time (exit 3, outcome=busy, when
# another holds the lock); the lock is released on exit.
release_lock_or_busy
trap release_unlock EXIT
tag="$(release_tag)"
"$root/scripts/validate-release-assets.sh" "$directory" checksummed
"$root/scripts/verify-checksums.sh" "$directory"
"$root/scripts/verify-staged-public.sh" "$directory"
# The CLI's release view finds a published release or a draft by its tag (the
# get-release-by-tag endpoint answers 404 for a draft, so it cannot prove
# absence). Its "release not found" is the only absence proof;
# transport/auth failures are not absence.
if release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" --json tagName >/dev/null 2>"$directory.draft-error"; then
    echo 'error: release already exists' >&2
    exit 1
fi
grep -qx 'release not found' "$directory.draft-error" || {
    echo 'error: release absence unknown' >&2
    exit 1
}
rm -f "$directory.draft-error"
files=()
while IFS= read -r name; do files+=("$directory/$name"); done < <(release_checksummed_assets)
require_published_anchor "$directory"
commit="$(awk -F= '$1=="commit" {print $2}' "$directory.anchor")"
release_gh release create "$tag" --repo "$CROWPRIMS_REPOSITORY" --verify-tag --draft --target "$commit" \
    --title "$tag" --notes-file "$directory/release-notes-$tag.md" ${files[@]+"${files[@]}"}
