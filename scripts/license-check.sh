#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Verify repository license files, vendored schema license files, per-crate
# NOTICE parity for publishable crates, and NOTICE corporate jurisdiction
# wording. When licvet is available (required during release preflight via
# CROWPRIMS_LICENSE_CHECK_REQUIRED=1), validate standard SPDX license text
# coverage across both root and vendored license files.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"

die() {
	echo "error: $*" >&2
	exit 1
}

required_files=(
	LICENSE-MIT
	LICENSE-APACHE
	NOTICE
	vendor/crucible-agent-interface-v0.2.7/LICENSE
	vendor/crucible-agent-interface-v0.2.7/LICENSE-CC0
)

for rel in ${required_files[@]+"${required_files[@]}"}; do
	[[ -f "$rel" && ! -L "$rel" && -s "$rel" ]] || die "missing, empty, or symlinked license/notice file: $rel"
done

grep -qF '3 Leaps, LLC, a North Carolina LLC' NOTICE ||
	die 'NOTICE must identify 3 Leaps, LLC, a North Carolina LLC'
if grep -qiE 'Florida|South Carolina' NOTICE; then
	die 'NOTICE contains retired state/office wording (Florida or South Carolina)'
fi

if [[ -f config/release/publishable-crates.txt ]]; then
	[[ ! -L config/release/publishable-crates.txt ]] ||
		die 'config/release/publishable-crates.txt may not be a symlink'
	while IFS= read -r crate; do
		[[ -n "$crate" ]] || continue
		crate_notice="crates/$crate/NOTICE"
		[[ -f "$crate_notice" && ! -L "$crate_notice" && -s "$crate_notice" ]] ||
			die "missing, empty, or symlinked crate notice file: $crate_notice"
		cmp -s NOTICE "$crate_notice" ||
			die "crate notice file differs from root NOTICE: $crate_notice"
	done <config/release/publishable-crates.txt
fi

bin="${CROWPRIMS_LICVET_BIN:-}"
if [[ -n "$bin" ]]; then
	[[ "$bin" == /* && -x "$bin" ]] || die 'CROWPRIMS_LICVET_BIN must be an absolute path to an executable'
else
	bin="$(command -v licvet || true)"
fi

if [[ -z "$bin" ]]; then
	[[ "${CROWPRIMS_LICENSE_CHECK_REQUIRED:-0}" != 1 ]] || die 'licvet is required for this gate (install licvet >= 0.1.0 or set CROWPRIMS_LICVET_BIN)'
	echo '[skip] license-check: licvet is not installed (file presence and NOTICE wording verified)'
	exit 0
fi

"$bin" --quiet LICENSE-MIT LICENSE-APACHE vendor/crucible-agent-interface-v0.2.7
echo '[ok] license files and NOTICE verified'
