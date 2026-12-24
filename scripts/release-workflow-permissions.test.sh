#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Guard the reviewed release workflows' read-only artifact boundary: both
# release.yml and crates-verify.yml pass, and every listed mutation is refused.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
[[ -n "${CROWPRIMS_YAMLPRIMS_BIN:-}" ]] || {
	echo 'error: the workflow permission test needs CROWPRIMS_YAMLPRIMS_BIN (absolute path to the yamlprims CLI)' >&2
	exit 1
}
(cd "$root" && python3 -B -E scripts/release-workflow-pin.py check) >/dev/null
PYTHONDONTWRITEBYTECODE=1 python3 "$root/scripts/release-workflow-permissions.py" mutations "$root/.github/workflows/release.yml"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/scripts/release-workflow-permissions.py" mutations "$root/.github/workflows/crates-verify.yml"
# Only the reviewed release workflows have profiles; ci.yml is refused.
if PYTHONDONTWRITEBYTECODE=1 python3 "$root/scripts/release-workflow-permissions.py" check "$root/.github/workflows/ci.yml" >/dev/null 2>&1; then
	echo 'error: the release workflow checker accepted ci.yml' >&2
	exit 1
fi
# Pin controls, on a scratch repository holding the real workflows and pin.
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
repo="$scratch/repo"
mkdir -p "$repo/.github/workflows" "$repo/config/release"
cp "$root"/.github/workflows/*.yml "$repo/.github/workflows/"
cp "$root/config/release/release-workflow.sha256" "$repo/config/release/"
git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
git -C "$repo" add -A
git -C "$repo" commit -qm base
sed_in_place() {
	local script="$1" file="$2"
	sed "$script" "$file" >"$file.tmp" && mv "$file.tmp" "$file"
}
pin() { (cd "$repo" && PYTHONDONTWRITEBYTECODE=1 python3 -B -E "$root/scripts/release-workflow-pin.py" "$@") >"$scratch/out" 2>&1; }
refused() {
	if pin "${@:2}"; then
		echo "error: workflow pin accepted: $1" >&2
		exit 1
	fi
	grep -q "$1" "$scratch/out" || { cat "$scratch/out" >&2; exit 1; }
}
pin_with() {
	(cd "$repo" && for f in $(find .github -type f | sed 's#^\./##' | LC_ALL=C sort); do
		printf '%s  %s\n' "$(shasum -a 256 "$f" | cut -c1-64)" "$f"
	done) >"$repo/config/release/release-workflow.sha256"
}
pin check
pin verify-commit HEAD
sed_in_place 's/timeout-minutes: 15/timeout-minutes: 16/' "$repo/.github/workflows/release.yml"
refused 'differs from its reviewed digest' check
git -C "$repo" checkout -q -- .github
mkdir -p "$repo/.github/actions/extra"
printf 'name: x\n' >"$repo/.github/actions/extra/action.yml"
refused 'action.yml is not pinned' check
rm -r "$repo/.github/actions"
git -C "$repo" checkout -q -- .github
sed_in_place '1s/^./0/' "$repo/config/release/release-workflow.sha256"
refused 'differs from its reviewed digest' check
git -C "$repo" checkout -q -- config
sed_in_place 's/timeout-minutes: 15/timeout-minutes: 16/' "$repo/.github/workflows/release.yml"
pin_with
pin check
git -C "$repo" checkout -q -- .
for body in 'on: push' 'on: [push]' 'on:\n  push:\n' 'on:\n  push: {}\n' 'on:\n  push:\n    paths: [x]\n' 'on: create' 'on:\n  workflow_dispatch:\n'; do
	printf "$body\npermissions:\n  contents: read\njobs: {}\n" >"$repo/.github/workflows/extra.yml"
	refused 'extra.yml is not pinned' check
done
rm "$repo/.github/workflows/extra.yml"
sed_in_place 's/^  contents: read$/  contents: write/' "$repo/.github/workflows/ci.yml"
pin_with
refused 'ci.yml must declare top-level permissions: contents: read' check
git -C "$repo" checkout -q -- .
sed_in_place 's/^    timeout-minutes: 15$/    timeout-minutes: 15\n    permissions:\n      id-token: write/' "$repo/.github/workflows/release.yml"
pin_with
refused 'grants more than read' check
git -C "$repo" checkout -q -- .
sed_in_place 's/goneat-tools-runner-glibc:v0.5.16@sha256:[0-9a-f]*$/goneat-tools-runner-glibc:v0.5.16/' "$repo/.github/workflows/ci.yml"
pin_with
refused 'ci.yml: job format uses a container image not pinned by @sha256 digest' check
git -C "$repo" checkout -q -- .
sed_in_place 's#ghcr.io/fulmenhq/sbom-tools@sha256:[0-9a-f]*$#ghcr.io/fulmenhq/sbom-tools:latest#' "$repo/.github/workflows/release.yml"
pin_with
refused 'release.yml: job sbom uses a container image not pinned by @sha256 digest' check
git -C "$repo" checkout -q -- .
sed_in_place 's/^      - name: actionlint$/      - uses: docker:\/\/alpine:3.20\n      - name: actionlint/' "$repo/.github/workflows/ci.yml"
pin_with
refused "ci.yml: job format uses a container image not pinned by @sha256 digest: 'alpine:3.20'" check
git -C "$repo" checkout -q -- .
sed_in_place 's/^      options: --user root$/      options: --user root\n    services:\n      cache:\n        image: redis:7/' "$repo/.github/workflows/ci.yml"
pin_with
refused "ci.yml: job format uses a container image not pinned by @sha256 digest: 'redis:7'" check
git -C "$repo" checkout -q -- .
sed_in_place 's/^    timeout-minutes: 15$/    timeout-minutes: 15\n    environment: release\n    permissions:\n      contents: read\n      id-token: write/' "$repo/.github/workflows/release.yml"
pin_with
refused 'grants more than read' check
git -C "$repo" checkout -q -- .
pin check
mkdir -p "$scratch/shadow" "$scratch/config"
cp "$root/scripts/release-workflow-pin.py" "$root/scripts/release-workflow-permissions.py" "$root/scripts/yaml_json.py" "$scratch/shadow/"
cp "$root/config/yamlprims-cli.txt" "$scratch/config/"
mkdir -p "$scratch/config/release"
cp "$root/config/release/binary-platforms.txt" "$scratch/config/release/"
for module in yaml json re subprocess tempfile threading hashlib copy; do
	printf 'raise SystemExit("shadow %s imported")\n' "$module" >"$scratch/shadow/$module.py"
done
(cd "$repo" && python3 -B -E "$scratch/shadow/release-workflow-pin.py" check) >"$scratch/out" 2>&1 || true
if grep -q 'shadow' "$scratch/out"; then
	echo 'error: a yaml.py beside the pin checker was imported' >&2
	exit 1
fi
grep -q 'every workflow matches' "$scratch/out" || { cat "$scratch/out" >&2; exit 1; }
python3 -B -E "$scratch/shadow/release-workflow-permissions.py" check "$root/.github/workflows/release.yml" >"$scratch/out" 2>&1 || true
if grep -q 'shadow' "$scratch/out"; then
	echo 'error: a yaml.py beside the workflow checker was imported' >&2
	exit 1
fi
[[ ! -s "$scratch/out" ]] || { cat "$scratch/out" >&2; exit 1; }
python3 -B -E "$scratch/shadow/release-workflow-permissions.py" check "$root/.github/workflows/crates-verify.yml" >"$scratch/out" 2>&1 || true
[[ ! -s "$scratch/out" ]] || { cat "$scratch/out" >&2; exit 1; }
rm "$scratch/shadow/"{yaml,json,re,subprocess,tempfile,threading,hashlib,copy}.py
perm="$scratch/shadow/release-workflow-permissions.py"
cp "$root/scripts/release-workflow-permissions.py" "$perm"
mutation_guard() {
	local expected="$1"
	if python3 -B -E "$perm" mutations "$root/.github/workflows/release.yml" >"$scratch/out" 2>&1; then
		echo "error: mutation guard did not fire: $expected" >&2
		exit 1
	fi
	grep -q "$expected" "$scratch/out" || { cat "$scratch/out" >&2; exit 1; }
	cp "$root/scripts/release-workflow-permissions.py" "$perm"
}
sed_in_place 's/        cases = mutations(text, name)$/        cases = []/' "$perm"
mutation_guard 'no mutation cases'
sed_in_place 's/        text.replace("decernor-ci-sha256.txt", "x.txt"),$/        text.replace("no-such-anchor", "x.txt"),/' "$perm"
mutation_guard 'does not change the workflow'
sed_in_place 's/    case("malformed step", /    case("not this rule", /' "$perm"
mutation_guard 'refused by another rule'
sed_in_place 's/timeout-minutes: 15/timeout-minutes: 16/' "$repo/.github/workflows/release.yml"
pin verify-commit HEAD
git -C "$repo" add .github/workflows/release.yml
git -C "$repo" commit -qm unreviewed
git -C "$repo" checkout -q HEAD~1 -- .github/workflows/release.yml
refused 'differs from its reviewed digest' verify-commit HEAD
echo '[ok] read-only workflow boundary and mutation controls'
