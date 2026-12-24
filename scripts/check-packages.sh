#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Verify publishable crate archives without publishing.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
VERSION_FILE="$PROJECT_ROOT/VERSION"

python3 -I -B "$SCRIPT_DIR/check-registry-config.py"
version=$(tr -d '[:space:]' <"$VERSION_FILE")
python3 -I -B "$SCRIPT_DIR/release-crates.py" check
crates_out="$(python3 -I -B "$SCRIPT_DIR/release-crates.py" list)"
crates=()
while IFS= read -r crate; do
	[[ -n "$crate" ]] || continue
	crates+=("$crate")
done <<<"$crates_out"
[[ "${#crates[@]}" -gt 0 ]] || {
	echo 'error: no publishable crates declared' >&2
	exit 1
}
temp_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
package_target=$(mktemp -d "$temp_root/crowprims-package.XXXXXX")
trap 'rc=$?; rm -rf "$package_target"; exit "$rc"' EXIT

export CARGO_TARGET_DIR="$package_target"

cd "$PROJECT_ROOT"
msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$PROJECT_ROOT/Cargo.toml")"
[[ "$msrv" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
	echo 'error: workspace rust-version is required' >&2
	exit 1
}
needed_patches=()
for crate in ${crates[@]+"${crates[@]}"}; do
	preds_out="$(python3 -I -B "$SCRIPT_DIR/release-crates.py" predecessors "$crate")"
	while IFS= read -r pred; do
		[[ -n "$pred" ]] || continue
		needed_patches+=("$pred")
	done <<<"$preds_out"
done
unique_patches=()
if [[ "${#needed_patches[@]}" -gt 0 ]]; then
	while IFS= read -r pred; do
		[[ -n "$pred" ]] || continue
		unique_patches+=("$pred")
	done < <(printf '%s\n' ${needed_patches[@]+"${needed_patches[@]}"} | LC_ALL=C sort -u)
fi
package_args=()
patch_args=()
expected=()
for crate in ${crates[@]+"${crates[@]}"}; do
	package_args+=(-p "$crate")
	expected+=("$crate-$version.crate")
done
for pred in ${unique_patches[@]+"${unique_patches[@]}"}; do
	patch_args+=(--config "patch.crates-io.${pred}.path=\"crates/${pred}\"")
done
# CI verifies the packages (which builds them). Elsewhere (the pre-tag gate)
# packaging does not compile and runs in an empty Cargo home, so no build code
# runs where a registry credential could be read.
verify_args=()
if [[ "${CI:-}" != true ]]; then
	verify_args=(--no-verify)
	cargo_home=$(mktemp -d "$temp_root/crowprims-cargo-home.XXXXXX")
	trap 'rc=$?; rm -rf "$package_target" "$cargo_home"; exit "$rc"' EXIT
	export CARGO_HOME="$cargo_home"
fi
cargo "+$msrv" package ${package_args[@]+"${package_args[@]}"} ${verify_args[@]+"${verify_args[@]}"} --locked ${patch_args[@]+"${patch_args[@]}"}

package_dir="$CARGO_TARGET_DIR/package"
actual=()
while IFS= read -r archive; do
	actual+=("$(basename "$archive")")
done < <(find "$package_dir" -maxdepth 1 -type f -name '*.crate' | LC_ALL=C sort)

sorted_expected=()
while IFS= read -r archive; do
	sorted_expected+=("$archive")
done < <(printf '%s\n' ${expected[@]+"${expected[@]}"} | LC_ALL=C sort)
if [[ "${actual[*]+"${actual[*]}"}" != "${sorted_expected[*]+"${sorted_expected[*]}"}" ]]; then
	printf '[ERROR] package artifacts differ from the expected publishable crates\n' >&2
	printf 'expected: %s\n' "${sorted_expected[*]+"${sorted_expected[*]}"}" >&2
	printf 'actual:   %s\n' "${actual[*]+"${actual[*]}"}" >&2
	exit 1
fi

for crate in ${crates[@]+"${crates[@]}"}; do
	archive="$package_dir/$crate-$version.crate"
	python3 -I -B - "$archive" "$crate" "$version" <<'PY'
import sys
import tarfile
if sys.version_info < (3, 11):
    sys.exit("error: package inspection requires Python 3.11 or newer")
import tomllib

archive, crate, version = sys.argv[1:]
prefix = f"{crate}-{version}/"
manifest_path = f"{prefix}Cargo.toml"
unpublished = {"crowprims-cli", "crowprims-testkit"}

with tarfile.open(archive, "r:gz") as packaged:
    members = packaged.getmembers()
    names = {m.name for m in members}
    for m in members:
        assert not m.issym() and not m.islnk(), f"symlink or hardlink in {archive}: {m.name}"
        for forbidden_dir in ("tests/", "docs/", "examples/", "benches/"):
            assert not m.name.startswith(f"{prefix}{forbidden_dir}"), f"{forbidden_dir} leaked into {archive}: {m.name}"
    for required in ("README.md", "NOTICE", ".cargo_vcs_info.json", "Cargo.toml"):
        assert f"{prefix}{required}" in names, f"missing {required} in {archive}"
    manifest = tomllib.loads(packaged.extractfile(manifest_path).read().decode("utf-8"))

assert "patch" not in manifest, "local patches leaked into archive"
expected_license = "(MIT OR Apache-2.0) AND Unicode-3.0" if crate == "crowprims-transcripts" else "MIT OR Apache-2.0"
assert manifest.get("package", {}).get("license") == expected_license, (
    crate,
    manifest.get("package", {}).get("license"),
    expected_license,
)

def check_dependencies(sections):
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in sections.get(section, {}).items():
            pkg_name = spec.get("package", name) if isinstance(spec, dict) else name
            assert pkg_name not in unpublished, f"unpublished workspace dependency {pkg_name} leaked into {archive}"
            if pkg_name == "crowprims" or pkg_name.startswith("crowprims-"):
                expected_req = f"={version}" if pkg_name == "crowprims-store" else version
                assert (
                    isinstance(spec, dict)
                    and spec.get("version") == expected_req
                    and not any(key in spec for key in ("path", "git", "registry", "registry-index"))
                ), (crate, section, name, spec)

check_dependencies(manifest)
for target in manifest.get("target", {}).values():
    check_dependencies(target)
PY
done

printf '[ok] Verified package archives: %s\n' "${expected[*]+"${expected[*]}"}"
