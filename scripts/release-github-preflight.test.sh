#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Synthetic controls for scripts/release-github-preflight.sh.
set -euo pipefail
unset GH_HOST GH_REPO GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN

root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
# shellcheck disable=SC2154 # rc is assigned inside the trap itself.
trap 'rc=$?; rm -rf "$scratch"; exit "$rc"' EXIT

repo="$scratch/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" remote add origin https://github.com/lanytehq/crowprims.git
mkdir -p "$repo/scripts" "$repo/config/release" "$scratch/api" "$scratch/bin"
cp "$root/scripts/"{release-github-preflight.sh,release-common.sh,release-gh.sh,release-tag-common.sh} "$repo/scripts/"
cp "$root/config/release/"{release-definition.json,binary-platforms.txt} "$repo/config/release/"
chmod +x "$repo/scripts/release-github-preflight.sh"
printf '0.1.3\n' >"$repo/VERSION"

write_pristine_api() {
	cat >"$scratch/api/rulesets.json" <<'JSON'
[
  {
    "id": 25798917,
    "name": "Tag Publish Protection",
    "target": "tag",
    "source_type": "Repository",
    "source": "lanytehq/crowprims",
    "enforcement": "active"
  }
]
JSON

	cat >"$scratch/api/ruleset-25798917.json" <<'JSON'
{
  "id": 25798917,
  "name": "Tag Publish Protection",
  "target": "tag",
  "source_type": "Repository",
  "source": "lanytehq/crowprims",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": ["refs/tags/v*"]
    }
  },
  "rules": [
    {"type": "creation"},
    {"type": "update"},
    {"type": "deletion"},
    {"type": "non_fast_forward"}
  ],
  "bypass_actors": [
    {"actor_id": null, "actor_type": "OrganizationAdmin", "bypass_mode": "always"}
  ]
}
JSON

	cat >"$scratch/api/immutable-releases.json" <<'JSON'
{"enabled": true}
JSON

	cat >"$scratch/api/release-v0.1.4.json" <<'JSON'
{"tag_name": "v0.1.4", "draft": false, "immutable": true}
JSON

	cat >"$scratch/api/repo.json" <<'JSON'
{"private": false, "visibility": "public"}
JSON
}

cat >"$scratch/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "api" ]] || exit 1
shift
endpoint=""
for arg in "$@"; do
	case "$arg" in
	--paginate | --slurp | --hostname | github.com) ;;
	repos/*) endpoint="$arg" ;;
	esac
done
case "$endpoint" in
"repos/lanytehq/crowprims/rulesets?per_page=100")
	cat "$FIXTURE_API/rulesets.json"
	;;
repos/lanytehq/crowprims/rulesets/25798917)
	cat "$FIXTURE_API/ruleset-25798917.json"
	;;
repos/lanytehq/crowprims/immutable-releases)
	[[ "${FIXTURE_IMMUTABLE_403:-0}" == "0" ]] || exit 1
	cat "$FIXTURE_API/immutable-releases.json"
	;;
repos/lanytehq/crowprims/releases/tags/v0.1.4)
	cat "$FIXTURE_API/release-v0.1.4.json"
	;;
repos/lanytehq/crowprims)
	cat "$FIXTURE_API/repo.json"
	;;
*)
	echo "unexpected endpoint: $endpoint" >&2
	exit 1
	;;
esac
SH
chmod +x "$scratch/bin/gh"

run_preflight() {
	(cd "$repo" && unset GITHUB_ACTIONS && PATH="$scratch/bin:$PATH" FIXTURE_API="$scratch/api" "$repo/scripts/release-github-preflight.sh" "$@") >"$scratch/out" 2>&1
}

expect_refused() {
	local pattern="$1"
	shift
	if run_preflight "$@"; then
		echo "error: preflight accepted, expected refusal matching '$pattern'" >&2
		cat "$scratch/out" >&2
		exit 1
	fi
	grep -Eq -- "$pattern" "$scratch/out" || {
		echo "error: preflight failed for unexpected reason (want '$pattern')" >&2
		cat "$scratch/out" >&2
		exit 1
	}
}

write_pristine_api
run_preflight
run_preflight --full

# Unreadable /immutable-releases fails closed in all modes (never falls back to historical releases).
FIXTURE_IMMUTABLE_403=1 expect_refused "could not read .*/immutable-releases"
FIXTURE_IMMUTABLE_403=1 expect_refused "could not read .*/immutable-releases" --full

# Tag ruleset negative controls: any include set other than exactly
# refs/tags/v* (missing, widened or replaced), disabled, a rule missing, or no
# bypass actor list.
for include in '[]' '["refs/tags/v*", "refs/tags/spec-v*"]' '["refs/tags/spec-v*"]' '["refs/tags/*"]'; do
	jq --argjson refs "$include" '.conditions.ref_name.include = $refs' "$scratch/api/ruleset-25798917.json" >"$scratch/api/tmp.json"
	mv "$scratch/api/tmp.json" "$scratch/api/ruleset-25798917.json"
	expect_refused "ruleset 'Tag Publish Protection' does not match"
	write_pristine_api
done

jq '.enforcement = "disabled"' "$scratch/api/ruleset-25798917.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/ruleset-25798917.json"
expect_refused "ruleset 'Tag Publish Protection' does not match"
write_pristine_api

jq '.rules = [{"type": "creation"}, {"type": "deletion"}]' "$scratch/api/ruleset-25798917.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/ruleset-25798917.json"
expect_refused "ruleset 'Tag Publish Protection' does not match"
write_pristine_api

jq 'del(.bypass_actors)' "$scratch/api/ruleset-25798917.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/ruleset-25798917.json"
expect_refused "ruleset 'Tag Publish Protection' does not match"
write_pristine_api

# Immutable releases negative controls.
jq '.enabled = false' "$scratch/api/immutable-releases.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/immutable-releases.json"
expect_refused "immutable_releases is not enabled"
write_pristine_api

# Public visibility negative control (attestations require public repo on Free/Pro/Team).
jq '.private = true | .visibility = "private"' "$scratch/api/repo.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/repo.json"
expect_refused "repository lanytehq/crowprims is not public"
write_pristine_api

# Under GITHUB_ACTIONS=true (contents: read GITHUB_TOKEN without Administration
# scope), redacted bypass_actors (null) and HTTP 403 on /immutable-releases fall
# back to verifying .immutable == true on the published release for
# CROWPRIMS_RELEASE_TAG, while still rejecting non-null wrong bypass_actors or
# a mutable/draft release.
jq 'del(.bypass_actors)' "$scratch/api/ruleset-25798917.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/ruleset-25798917.json"
(cd "$repo" && GITHUB_ACTIONS=true CROWPRIMS_RELEASE_TAG=v0.1.4 FIXTURE_IMMUTABLE_403=1 PATH="$scratch/bin:$PATH" FIXTURE_API="$scratch/api" "$repo/scripts/release-github-preflight.sh") >"$scratch/out" 2>&1
jq '.bypass_actors = [{"actor_id": 1, "actor_type": "RepositoryRole", "bypass_mode": "always"}]' "$scratch/api/ruleset-25798917.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/ruleset-25798917.json"
if (cd "$repo" && GITHUB_ACTIONS=true CROWPRIMS_RELEASE_TAG=v0.1.4 FIXTURE_IMMUTABLE_403=1 PATH="$scratch/bin:$PATH" FIXTURE_API="$scratch/api" "$repo/scripts/release-github-preflight.sh") >"$scratch/out" 2>&1; then
	echo "error: GITHUB_ACTIONS preflight accepted non-OrganizationAdmin bypass_actors" >&2
	exit 1
fi
write_pristine_api
jq '.immutable = false' "$scratch/api/release-v0.1.4.json" >"$scratch/api/tmp.json"
mv "$scratch/api/tmp.json" "$scratch/api/release-v0.1.4.json"
if (cd "$repo" && GITHUB_ACTIONS=true CROWPRIMS_RELEASE_TAG=v0.1.4 FIXTURE_IMMUTABLE_403=1 PATH="$scratch/bin:$PATH" FIXTURE_API="$scratch/api" "$repo/scripts/release-github-preflight.sh") >"$scratch/out" 2>&1; then
	echo "error: GITHUB_ACTIONS preflight accepted mutable release" >&2
	exit 1
fi
write_pristine_api

echo '[ok] GitHub tag ruleset and immutable_releases preflight controls'
