#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Credential-free package verification of one crate, for CI: build and verify
# the crate's package (cargo package, which compiles it) against the registry
# exactly as it will be published, with every internal workspace predecessor
# already on the index, then record the SHA-256 of the archive that was
# verified.
#
# Usage: ci-crate-verify.sh CRATE OUT_DIR
# Creates OUT_DIR (absent, outside the checkout) holding exactly
# CRATE-VERSION.crate and CRATE.identity.json. Runs in a checkout of the
# verified release commit with the release tag restored.
set -euo pipefail
crate="${1:?crate required}"
out="${2:?output directory required}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# The output is the artifact: a new directory outside the checkout, so nothing
# else is uploaded with the package and its record.
[[ "$out" == /* && ! -e "$out" && ! -L "$out" ]] || { echo 'error: OUT_DIR must be an absolute path that does not exist' >&2; exit 1; }
out_parent="$(cd "$(dirname "$out")" && pwd -P)" || { echo 'error: OUT_DIR parent must exist' >&2; exit 1; }
case "$out_parent" in "$root" | "$root"/*)
	echo 'error: OUT_DIR must be outside the checkout' >&2
	exit 1
	;;
esac
out="$out_parent/$(basename "$out")"
cd "$root"
tag="${CROWPRIMS_RELEASE_TAG:?CROWPRIMS_RELEASE_TAG required}"
version="$(tr -d '\r\n' <VERSION)"
[[ "$tag" == "v$version" ]] || { echo "error: $tag does not match VERSION $version" >&2; exit 1; }
[[ "$crate" =~ ^crowprims(-[a-z0-9]+)*$ ]] || { echo "error: $crate is not a published crate" >&2; exit 1; }
grep -Fxq "$crate" config/release/publishable-crates.txt || { echo "error: $crate is not a published crate" >&2; exit 1; }
commit="$(git rev-parse --verify "refs/tags/$tag^{commit}")"
[[ "$(git rev-parse HEAD)" == "$commit" ]] || { echo 'error: HEAD is not the release commit' >&2; exit 1; }
[[ -z "$(git status --porcelain --untracked-files=all)" ]] || { echo 'error: clean checkout required' >&2; exit 1; }
# The release source is inert for Cargo before anything compiles it.
python3 -I -B scripts/release-source-check.py "$commit"
msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"
# Every internal workspace dependency of this crate must already be on the
# sparse index, so the package resolves exactly as it will for consumers.
registry="${CROWPRIMS_CRATES_REGISTRY:-crates-io}"
sparse_index="${CROWPRIMS_CRATES_INDEX:-https://index.crates.io/}"
python3 -I -B scripts/release-crates.py check
preds_out="$(python3 -I -B scripts/release-crates.py predecessors "$crate")"
while IFS= read -r predecessor; do
	[[ -n "$predecessor" ]] || continue
	python3 -I -B scripts/release-index-entry.py "$sparse_index" "$predecessor" "$version" >/dev/null || {
		echo "error: $predecessor@$version is not on the $registry index yet" >&2
		exit 1
	}
done <<<"$preds_out"
pkg_target="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/crowprims-ci-pkg.XXXXXX")"
trap 'rc=$?; rm -rf "$pkg_target"; exit "$rc"' EXIT
CARGO_TARGET_DIR="$pkg_target" cargo "+$msrv" package --locked -p "$crate"
archive="$pkg_target/package/$crate-$version.crate"
digest="$(sha256sum "$archive" 2>/dev/null | cut -c1-64 || shasum -a 256 "$archive" | cut -c1-64)"
tag_object="$(git rev-parse "refs/tags/$tag")"
cargo_ver="$(cargo "+$msrv" --version)"
mkdir "$out"
cp "$archive" "$out/"
python3 -I -B - "$out/$crate.identity.json" "$tag" "$tag_object" "$commit" "$crate" "$version" "$cargo_ver" "$registry" "$digest" "${GITHUB_RUN_ID:-local}" "${GITHUB_RUN_ATTEMPT:-local}" <<'PY'
import json, sys
out_path, tag, tag_object, commit, crate, version, cargo_ver, registry, digest, run_id, run_attempt = sys.argv[1:]
with open(out_path, "w", encoding="utf-8") as handle:
    json.dump({
        "format": "crowprims-crate-verification/v0",
        "repository": "lanytehq/crowprims",
        "tag": tag,
        "object": tag_object,
        "commit": commit,
        "crate": crate,
        "version": version,
        "cargo": cargo_ver,
        "registry": registry,
        "sha256": digest,
        "run_id": run_id,
        "run_attempt": run_attempt,
    }, handle, indent=2, sort_keys=True)
PY
echo "[ok] verified $crate $version package: sha256 $digest"
