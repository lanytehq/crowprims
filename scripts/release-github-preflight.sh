#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Read-only GitHub repository preflight check:
#   1. The active repository `Tag Publish Protection` ruleset must protect
#      exactly `refs/tags/v*` against creation, update, deletion, and
#      non_fast_forward with only OrganizationAdmin bypass.
#   2. Immutable releases must be enabled on the repository via the authoritative
#      `repos/lanytehq/crowprims/immutable-releases` settings endpoint.
#   3. Outside GitHub Actions, the repository visibility must match the declared
#      visibility in config/release/release-definition.json (`public`), because
#      GitHub release attestations on Free/Pro/Team plans require a public repo.
# Nothing here publishes; the repository has no deployment environment.
#
# Usage: scripts/release-github-preflight.sh [--read-only | --full]
set -euo pipefail

die() {
	echo "error: $*" >&2
	exit 1
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--full | --read-only) ;;
	*) die "usage: release-github-preflight.sh [--read-only | --full]" ;;
	esac
	shift
done

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
# shellcheck source=scripts/release-tag-common.sh
source "$root/scripts/release-tag-common.sh"

for cmd in gh jq; do
	command -v "$cmd" >/dev/null 2>&1 || die "$cmd not found in PATH"
done
tag_origin

check_tag_ruleset() {
	local rulesets_json ruleset_id ruleset_json actions_mode="false"
	[[ "${GITHUB_ACTIONS:-}" == "true" ]] && actions_mode="true"
	rulesets_json="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/rulesets?per_page=100" 2>/dev/null)" ||
		die "could not read rulesets for $CROWPRIMS_REPOSITORY"
	ruleset_id="$(jq -r '
		[ .[] | select(.name == "Tag Publish Protection") ] |
		if length == 1 then .[0].id else empty end
	' <<<"$rulesets_json")"
	[[ -n "$ruleset_id" ]] || die "expected exactly one 'Tag Publish Protection' ruleset on $CROWPRIMS_REPOSITORY"

	ruleset_json="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/rulesets/$ruleset_id" 2>/dev/null)" ||
		die "could not read ruleset $ruleset_id on $CROWPRIMS_REPOSITORY"
	# GitHub omits bypass_actors (null) when read by an Actions GITHUB_TOKEN
	# with contents: read (no Administration scope); maintainer preflight still
	# requires the exact OrganizationAdmin bypass_actors array.
	jq -e --arg repo "$CROWPRIMS_REPOSITORY" --arg actions "$actions_mode" '
		.name == "Tag Publish Protection" and
		.source_type == "Repository" and
		.source == $repo and
		.target == "tag" and
		.enforcement == "active" and
		.conditions.ref_name.exclude == [] and
		.conditions.ref_name.include == ["refs/tags/v*"] and
		(.rules | length) == 4 and
		([.rules[].type] | sort) == ["creation", "deletion", "non_fast_forward", "update"] and
		(
			.bypass_actors == [{"actor_id": null, "actor_type": "OrganizationAdmin", "bypass_mode": "always"}] or
			($actions == "true" and .bypass_actors == null)
		)
	' >/dev/null <<<"$ruleset_json" ||
		die "ruleset 'Tag Publish Protection' does not match the required tag protection policy"
	echo "[ok] GitHub ruleset 'Tag Publish Protection': active on refs/tags/v*"
}

check_immutable_releases() {
	local imm_json rel_json tag
	if imm_json="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/immutable-releases" 2>/dev/null)"; then
		jq -e '.enabled == true' >/dev/null <<<"$imm_json" ||
			die "immutable_releases is not enabled on $CROWPRIMS_REPOSITORY"
		echo "[ok] GitHub immutable_releases: enabled (verified via /immutable-releases)"
		return 0
	fi
	# Under GitHub Actions, GITHUB_TOKEN (contents: read) has no Administration
	# scope to read /immutable-releases; verify .immutable == true on the
	# published release for CROWPRIMS_RELEASE_TAG instead.
	if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
		tag="$(release_tag)"
		rel_json="$(release_gh api "repos/$CROWPRIMS_REPOSITORY/releases/tags/$tag" 2>/dev/null)" ||
			die "could not read release $tag on $CROWPRIMS_REPOSITORY to verify immutability"
		jq -e --arg want_tag "$tag" '.tag_name == $want_tag and .draft == false and .immutable == true' >/dev/null <<<"$rel_json" ||
			die "published release $tag is not immutable on $CROWPRIMS_REPOSITORY"
		echo "[ok] GitHub immutable_releases: enabled (verified on published release $tag)"
		return 0
	fi
	die "could not read repos/$CROWPRIMS_REPOSITORY/immutable-releases (authoritative immutable_releases setting required)"
}

check_repository_visibility() {
	local expected repo_json
	expected="$(release_definition_query expected-visibility)" || die "could not read expected_visibility from release-definition.json"
	[[ "$expected" == "public" ]] || return 0
	repo_json="$(release_gh api "repos/$CROWPRIMS_REPOSITORY" 2>/dev/null)" ||
		die "could not read repository metadata for $CROWPRIMS_REPOSITORY"
	jq -e '.private == false and (.visibility == null or .visibility == "public")' >/dev/null <<<"$repo_json" ||
		die "repository $CROWPRIMS_REPOSITORY is not public (immutable release attestations require public visibility)"
	echo "[ok] GitHub repository visibility: public"
}

check_tag_ruleset
check_immutable_releases
check_repository_visibility
