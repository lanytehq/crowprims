#!/usr/bin/env bash
# release-guard-tag-version.sh - Verify tag matches VERSION file
#
# Use in CI to ensure version consistency, or before signing locally.
#
# Environment variables:
#   CROWPRIMS_RELEASE_KEY - Operator-provided release key (v-prefixed tag)
#   CROWPRIMS_REQUIRE_TAG - Set to 1 to fail if no tag found (for CI)
#
# There is intentionally no CROWPRIMS_RELEASE_TAG variable: one input
# only. The key must include the `v` prefix and equal v$(cat VERSION);
# a bare semver is rejected by the comparison below.

set -euo pipefail

repo_root() {
	git rev-parse --show-toplevel
}

read_version() {
	if [ ! -f VERSION ]; then
		echo "error: VERSION file not found" >&2
		exit 1
	fi
	tr -d ' \t\r\n' <VERSION
}

detect_tag() {
	if [ -n "${CROWPRIMS_RELEASE_KEY:-}" ]; then
		printf '%s' "${CROWPRIMS_RELEASE_KEY}"
		return 0
	fi
	# Exact tag on HEAD if present. Never the nearest older tag.
	local exact
	exact="$(git describe --tags --exact-match 2>/dev/null || true)"
	if [ -n "$exact" ]; then
		printf '%s' "$exact"
		return 0
	fi
	# Untagged HEAD: target the in-tree VERSION, not an older tag.
	printf 'v%s' "$(read_version)"
}

main() {
	local root
	root="$(repo_root)"
	cd "$root"

	local version
	version="$(read_version)"

	local expected="v${version}"

	local tag
	tag="$(detect_tag)"

	if [ -z "$tag" ]; then
		local require_tag="${CROWPRIMS_REQUIRE_TAG:-}"
		if [ "${require_tag}" = "1" ]; then
			echo "error: no exact tag found and no explicit release key provided" >&2
			exit 1
		fi
		echo "[--] release guard: no tag detected (set CROWPRIMS_REQUIRE_TAG=1 to enforce in CI)"
		exit 0
	fi

	if [ "$tag" != "$expected" ]; then
		echo "error: release tag/version mismatch" >&2
		echo "  tag:     $tag" >&2
		echo "  VERSION: $version (expected tag: $expected)" >&2
		exit 1
	fi

	if [ "${CROWPRIMS_REQUIRE_TAG:-}" = "1" ]; then
		if ! git tag --points-at HEAD --format='%(refname:short)' |
			grep -Fqx "$tag"; then
			echo "error: required release tag is not on HEAD: $tag" >&2
			exit 1
		fi
		if [ "$(git cat-file -t "refs/tags/$tag" 2>/dev/null || true)" != "tag" ]; then
			echo "error: required release tag is not annotated: $tag" >&2
			echo "hint: actions/checkout maps the tag commit into a lightweight local ref;" >&2
			echo "hint: fetch '+refs/tags/<tag>:refs/tags/<tag>' before this guard." >&2
			exit 1
		fi
	fi

	echo "[ok] release guard: tag matches VERSION ($tag)"
}

main "$@"
