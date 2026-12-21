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
require_published_anchor "$directory"
commit="$(awk -F= '$1=="commit" {print $2}' "$directory.anchor")"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || {
    echo 'error: anchored commit is not a full SHA' >&2
    exit 1
}
# Absence is proven only from the complete release list, which includes drafts
# only for an identity with push access. Neither the get-release-by-tag
# endpoint (404 for a draft) nor the CLI's release view (which reports "release
# not found" when its draft lookup fails) proves absence. Any listing failure,
# including on a later page, is not absence. An untagged draft targeting the
# anchored commit counts as existing.
[[ "$(release_gh api "repos/$CROWPRIMS_REPOSITORY" --jq .permissions.push 2>/dev/null)" == true ]] || {
    echo 'error: release absence unknown: this GitHub identity cannot see drafts' >&2
    exit 1
}
existing="$(release_gh api --paginate "repos/$CROWPRIMS_REPOSITORY/releases?per_page=100" --jq \
    "if type == \"array\" then .[] | select(.tag_name == \"$tag\" or (.draft == true and (.tag_name | startswith(\"untagged-\")) and .target_commitish == \"$commit\")) | \"\\(.id) \\(.draft) \\(.tag_name) \\(.target_commitish)\" else error(\"not a release list\") end")" || {
    echo 'error: release absence unknown: the release list could not be read' >&2
    exit 1
}
if [[ -n "$existing" ]]; then
    echo 'error: a release or draft for this tag already exists, or an untagged draft targets its commit' >&2
    if awk -v tag="$tag" -v commit="$commit" '
        { count++; ok = (NF == 4 && $2 == "true" && ("" $3 == "" tag) && ("" $4 == "" commit)) }
        END { exit !(count == 1 && ok) }
    ' <<<"$existing"; then
        echo 'hint: to resume an existing draft without recreating it, run: make release-sign release-upload (then make release-publish)' >&2
    fi
    exit 1
fi
files=()
while IFS= read -r name; do files+=("$directory/$name"); done < <(release_checksummed_assets)
release_gh release create "$tag" --repo "$CROWPRIMS_REPOSITORY" --verify-tag --draft --target "$commit" \
    --title "$tag" --notes-file "$directory/release-notes-$tag.md" ${files[@]+"${files[@]}"}
