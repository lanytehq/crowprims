#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# The Makefile is the outermost layer the maintainer invokes: it refuses a bare
# RELEASE_TAG and the retired CROWPRIMS_RELEASE_KEY from any origin, derives no
# release tag, and every `make` target the checklist names exists.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"

# Every checklist `make` target exists.
while IFS= read -r target; do
	grep -Eq "^${target}:" "$fixture_root/Makefile" || {
		echo "error: RELEASE_CHECKLIST.md names missing make target $target" >&2
		exit 1
	}
done < <(grep -oE 'make [a-z][a-z0-9-]+' "$fixture_root/RELEASE_CHECKLIST.md" | awk '{print $2}' | sort -u)

# A bare RELEASE_TAG is refused from the environment, the command line, and
# even when empty.
expect_fail_with 'RELEASE_TAG is not accepted' env RELEASE_TAG=v9.9.9 make -s -C "$fixture_root" -n help
expect_fail_with 'RELEASE_TAG is not accepted' env -u RELEASE_TAG make -s -C "$fixture_root" -n help RELEASE_TAG=v9.9.9
expect_fail_with 'RELEASE_TAG is not accepted' env RELEASE_TAG= make -s -C "$fixture_root" -n help
# The retired release key variable is refused the same way, so a stale shell
# cannot stand it in for the tag.
expect_fail_with 'CROWPRIMS_RELEASE_KEY is retired' env -u RELEASE_TAG CROWPRIMS_RELEASE_KEY=v9.9.9 make -s -C "$fixture_root" -n help
expect_fail_with 'CROWPRIMS_RELEASE_KEY is retired' env -u RELEASE_TAG -u CROWPRIMS_RELEASE_KEY make -s -C "$fixture_root" -n help CROWPRIMS_RELEASE_KEY=v9.9.9
expect_fail_with 'CROWPRIMS_RELEASE_KEY is retired' env -u RELEASE_TAG CROWPRIMS_RELEASE_KEY= make -s -C "$fixture_root" -n help
# A tag-consuming target without the explicit tag fails before any side effect.
expect_fail_with 'CROWPRIMS_RELEASE_TAG=vX.Y.Z is required' env -u RELEASE_TAG -u CROWPRIMS_RELEASE_KEY -u CROWPRIMS_RELEASE_TAG make -s -C "$fixture_root" release-tag
# Nothing derives a tag: no default for the tag variable, no tag built from
# VERSION, and no trace of the retired variable or guard outside the refusal.
if grep -En 'CROWPRIMS_RELEASE_TAG[[:space:]]*\?=|v\$\(VERSION\)' "$fixture_root/Makefile"; then
	echo 'error: the Makefile derives a release tag' >&2
	exit 1
fi
if grep -rn 'CROWPRIMS_RELEASE_KEY\|release-guard-tag-version' "$fixture_root/scripts" "$fixture_root/.github" "$fixture_root/RELEASE_CHECKLIST.md" |
	grep -v '^[^:]*/scripts/release-make\.test\.sh:'; then
	echo 'error: the retired release key or tag guard is still referenced' >&2
	exit 1
fi
echo '[ok] Makefile release input refusals'
