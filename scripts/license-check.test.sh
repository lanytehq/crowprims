#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for scripts/license-check.sh: required file presence, symlink refusal,
# NOTICE North Carolina LLC wording (rejecting retired Florida/South Carolina
# text), per-crate NOTICE parity for publishable crates, optional skip vs
# CROWPRIMS_LICENSE_CHECK_REQUIRED=1, and licvet checks.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

repo="$scratch/repo"
mkdir -p "$repo/scripts" "$repo/config/release" "$repo/crates/crowprims-store" "$repo/vendor/crucible-agent-interface-v0.2.7"
cp "$root/scripts/license-check.sh" "$repo/scripts/"
chmod +x "$repo/scripts/license-check.sh"
cp "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$root/NOTICE" "$repo/"
cp "$root/NOTICE" "$repo/crates/crowprims-store/NOTICE"
printf 'crowprims-store\n' >"$repo/config/release/publishable-crates.txt"
cp "$root/vendor/crucible-agent-interface-v0.2.7/LICENSE" \
	"$root/vendor/crucible-agent-interface-v0.2.7/LICENSE-CC0" \
	"$repo/vendor/crucible-agent-interface-v0.2.7/"

mkdir -p "$scratch/empty-bin" "$scratch/stub-bin"
for cmd in bash cmp dirname pwd grep; do
	real_cmd="$(command -v "$cmd" || true)"
	if [[ -n "$real_cmd" ]]; then
		ln -s "$real_cmd" "$scratch/empty-bin/$cmd"
	fi
done

cat >"$scratch/stub-bin/licvet" <<'SH'
#!/bin/sh
if [ "${STUB_FAIL:-0}" = "1" ]; then
	echo "LICENSE-MIT: below coverage floor" >&2
	exit 1
fi
exit 0
SH
chmod +x "$scratch/stub-bin/licvet"

run_check() {
	(cd "$repo" && env "$@" ./scripts/license-check.sh) >"$scratch/out" 2>&1
}

expect_ok() {
	run_check "$@" || {
		echo "error: expected pass: $*" >&2
		cat "$scratch/out" >&2
		exit 1
	}
}

expect_refused() {
	local reason="$1"
	shift
	if run_check "$@"; then
		echo "error: accepted, expected refusal: $reason" >&2
		cat "$scratch/out" >&2
		exit 1
	fi
	grep -qF -- "$reason" "$scratch/out" || {
		echo "error: refusal did not mention '$reason'" >&2
		cat "$scratch/out" >&2
		exit 1
	}
}

# Passes with stubbed licvet (and real licvet if installed on host).
expect_ok CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet" CROWPRIMS_LICENSE_CHECK_REQUIRED=1
grep -q '^\[ok\] license files and NOTICE verified$' "$scratch/out"
if real_licvet="$(command -v licvet || true)" && [[ -n "$real_licvet" ]]; then
	expect_ok CROWPRIMS_LICVET_BIN="$real_licvet" CROWPRIMS_LICENSE_CHECK_REQUIRED=1
fi

# Failing licvet fails closed.
expect_refused 'below coverage floor' STUB_FAIL=1 CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
expect_refused 'CROWPRIMS_LICVET_BIN must be an absolute path' CROWPRIMS_LICVET_BIN=licvet

# Missing licvet skips when optional, fails when required.
expect_ok -u CROWPRIMS_LICVET_BIN PATH="$scratch/empty-bin"
grep -q '^\[skip\] license-check:' "$scratch/out"
expect_refused 'licvet is required for this gate' -u CROWPRIMS_LICVET_BIN PATH="$scratch/empty-bin" CROWPRIMS_LICENSE_CHECK_REQUIRED=1

# NOTICE jurisdiction checks.
cp "$repo/NOTICE" "$scratch/NOTICE.good"
printf 'crowprims\nCopyright 3 Leaps, LLC, a Florida LLC.\n' >"$repo/NOTICE"
expect_refused 'must identify 3 Leaps, LLC, a North Carolina LLC' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
printf 'crowprims\n3 Leaps, LLC, a North Carolina LLC with offices in South Carolina.\n' >"$repo/NOTICE"
expect_refused 'retired state/office wording' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
cp "$scratch/NOTICE.good" "$repo/NOTICE"

# Per-crate NOTICE parity checks for publishable crates.
printf 'drifted\n' >>"$repo/crates/crowprims-store/NOTICE"
expect_refused 'crate notice file differs from root NOTICE: crates/crowprims-store/NOTICE' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
rm "$repo/crates/crowprims-store/NOTICE"
expect_refused 'missing, empty, or symlinked crate notice file: crates/crowprims-store/NOTICE' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
ln -s "$repo/NOTICE" "$repo/crates/crowprims-store/NOTICE"
expect_refused 'missing, empty, or symlinked crate notice file: crates/crowprims-store/NOTICE' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
rm "$repo/crates/crowprims-store/NOTICE"
cp "$scratch/NOTICE.good" "$repo/crates/crowprims-store/NOTICE"

# Symlink or missing required license file is refused.
mv "$repo/LICENSE-MIT" "$scratch/LICENSE-MIT.good"
expect_refused 'missing, empty, or symlinked license/notice file: LICENSE-MIT' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
ln -s "$scratch/LICENSE-MIT.good" "$repo/LICENSE-MIT"
expect_refused 'missing, empty, or symlinked license/notice file: LICENSE-MIT' CROWPRIMS_LICVET_BIN="$scratch/stub-bin/licvet"
rm "$repo/LICENSE-MIT"
mv "$scratch/LICENSE-MIT.good" "$repo/LICENSE-MIT"

echo '[ok] license-check: required files, NOTICE wording, crate parity, optional skip and licvet gate'
