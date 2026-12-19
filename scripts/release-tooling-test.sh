#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Synthetic release-tooling controls: throwaway keys, local fixtures and mocked
# remote state only, no operator keyring, no credentials and no network.
# Needs gpg, minisign, git, jq, python3 >= 3.11, decernor >= 0.1.8
# (CROWPRIMS_DECERNOR_BIN, or decernor on PATH for tests) and the yamlprims CLI
# (CROWPRIMS_YAMLPRIMS_BIN; no PATH fallback; config/yamlprims-cli.txt).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# Test imports must not leave bytecode in the source tree.
export PYTHONDONTWRITEBYTECODE=1
cd "$root"
# The suites use synthetic fixtures only, so the operator's release
# environment (signing identity, tag, commit, anchor, message directory,
# limensafe catalog) must not reach them. Keep only the explicit tool binary
# overrides documented above.
for name in $(compgen -e -X '!CROWPRIMS_*') $(compgen -e -X '!LIMENSAFE_*'); do
	case "$name" in
	CROWPRIMS_YAMLPRIMS_BIN | CROWPRIMS_DECERNOR_BIN | CROWPRIMS_LIMENSAFE_BIN | CROWPRIMS_LICVET_BIN) ;;
	*) unset "$name" ;;
	esac
done
leaked="$( { compgen -e -X '!CROWPRIMS_*' || true; compgen -e -X '!LIMENSAFE_*' || true; } | grep -Evx 'CROWPRIMS_(YAMLPRIMS|DECERNOR|LIMENSAFE|LICVET)_BIN' || true)"
[[ -z "$leaked" ]] || {
	echo "error: release environment still set for the tooling suites: $leaked" >&2
	exit 1
}
suite_tmp="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-tooling-suites.XXXXXX")"
trap 'rm -rf "$suite_tmp"' EXIT
export TMPDIR="$suite_tmp"
# Every *.test.sh in scripts/ runs, and the set must equal
# config/release/tooling-suites.txt: adding or deleting a suite is a reviewed
# change to that list.
suites=()
while IFS= read -r -d '' file; do suites+=("$file"); done < <(find "$root/scripts" -maxdepth 1 -name '*.test.sh' -print0 | LC_ALL=C sort -z)
found="$(for file in ${suites[@]+"${suites[@]}"}; do basename "$file" .test.sh; done | LC_ALL=C sort)"
[[ "$found" == "$(cat "$root/config/release/tooling-suites.txt")" ]] || {
	echo 'error: release tooling suites differ from config/release/tooling-suites.txt' >&2
	diff <(cat "$root/config/release/tooling-suites.txt") <(printf '%s\n' "$found") >&2 || true
	exit 1
}
for suite in ${suites[@]+"${suites[@]}"}; do
	echo "== $(basename "$suite" .test.sh)"
	status=0
	"$suite" || status=$?
	[[ "$status" -eq 0 ]] || {
		echo "error: release tooling suite $(basename "$suite" .test.sh) failed (exit $status)" >&2
		exit 1
	}
done
stray="$(find "$root/scripts" -name __pycache__ -o -name '*.pyc')"
[[ -z "$stray" ]] || {
	echo "error: Python bytecode written into the source tree: $stray" >&2
	exit 1
}
echo '[ok] release tooling controls passed'
