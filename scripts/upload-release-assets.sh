#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Upload only missing verified signed assets to an existing draft, without
# clobbering attached bytes (PDR-0010 §2); remain a draft.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
source "$root/scripts/release-common.sh"
export CROWPRIMS_RELEASE_TAG="${1:?canonical tag required}"
directory="${2:-dist/release}"
tag="$(release_tag)"
# One local release operation per tag at a time (exit 3, outcome=busy, when
# another holds the lock); the lock is released on exit.
release_lock_or_busy
trap 'release_unlock; rm -rf "${scratch:-}"' EXIT
"$root/scripts/validate-release-assets.sh" "$directory" signed
"$root/scripts/verify-checksums.sh" "$directory"
"$root/scripts/verify-staged-public.sh" "$directory"
"$root/scripts/verify-signatures.sh" "$directory"
assert_github_release_state release_signed_assets resume
require_published_anchor "$directory"

scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-upload.XXXXXX")"
release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" --json assets >"$scratch/state.json"
jq -r '.assets[].name' "$scratch/state.json" | LC_ALL=C sort >"$scratch/attached"
release_signed_assets | LC_ALL=C sort >"$scratch/expected"

if [[ -s "$scratch/attached" ]]; then
	mkdir "$scratch/remote"
	release_gh release download "$tag" --repo "$CROWPRIMS_REPOSITORY" --pattern '*' --dir "$scratch/remote"
	while IFS= read -r name; do
		if [[ ! -f "$scratch/remote/$name" || -L "$scratch/remote/$name" ]] ||
			! cmp -s "$directory/$name" "$scratch/remote/$name"; then
			echo "error: attached draft asset $name differs from verified local staged bytes; refusing to clobber" >&2
			exit 1
		fi
	done <"$scratch/attached"
fi

missing=()
while IFS= read -r name; do
	missing+=("$directory/$name")
done < <(LC_ALL=C comm -23 "$scratch/expected" "$scratch/attached")

if ((${#missing[@]} > 0)); then
	release_gh release upload "$tag" --repo "$CROWPRIMS_REPOSITORY" ${missing[@]+"${missing[@]}"}
fi
require_published_anchor "$directory"
release_gh release edit "$tag" --repo "$CROWPRIMS_REPOSITORY" --notes-file "$directory/release-notes-$tag.md"
