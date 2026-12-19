#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Exact inventories and manifests; synthetic bytes only.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
export CROWPRIMS_RELEASE_TAG=v1.2.3
source "$root/scripts/release-common.sh"
# The declared set: licenses and NOTICE, the SBOM, the source archive and one
# command-line archive per row of config/release/binary-platforms.txt.
expected="$(printf '%s\n' LICENSE-APACHE LICENSE-MIT NOTICE sbom-1.2.3.cdx.json crowprims-1.2.3-src.tar.gz \
	crowprims-1.2.3-linux-amd64.tar.gz crowprims-1.2.3-linux-arm64.tar.gz crowprims-1.2.3-darwin-arm64.tar.gz \
	crowprims-1.2.3-windows-amd64.zip crowprims-1.2.3-windows-arm64.zip)"
if [[ "$(release_base_assets)" != "$expected" ]]; then
    echo 'error: the declared base asset set differs' >&2
    release_base_assets >&2
    exit 1
fi
# A malformed platform list declares nothing: the producer fails.
platforms="$root/config/release/binary-platforms.txt"
for bad in 'linux-amd64 x86_64-unknown-linux-gnu zip' 'windows-amd64 x86_64-pc-windows-msvc tar.gz' \
    'linux-amd64 x86_64-unknown-linux-gnu tar.gz extra' 'linux-amd64 ../x tar.gz' '# only a comment'; do
    mkdir -p "$scratch/declared/scripts" "$scratch/declared/config/release"
    cp "$root/scripts/release-common.sh" "$root/scripts/release-gh.sh" "$scratch/declared/scripts/"
    cp "$root/config/release/release-definition.json" "$scratch/declared/config/release/"
    printf '%s\n' "$bad" >"$scratch/declared/config/release/binary-platforms.txt"
    if bash -c 'source "$1/scripts/release-common.sh"; release_base_assets' _ "$scratch/declared" >"$scratch/output" 2>&1; then
        echo "error: a malformed platform line was accepted: $bad" >&2
        exit 1
    fi
    grep -q 'binary-platforms.txt' "$scratch/output" || { cat "$scratch/output" >&2; exit 1; }
done
# A malformed release-definition.json fails closed too.
cp "$root/config/release/binary-platforms.txt" "$scratch/declared/config/release/"
printf '{"schema_version": 99}\n' >"$scratch/declared/config/release/release-definition.json"
if bash -c 'source "$1/scripts/release-common.sh"; release_base_assets' _ "$scratch/declared" >"$scratch/output" 2>&1; then
    echo 'error: malformed release-definition.json was accepted' >&2
    exit 1
fi
grep -q 'release-definition.json' "$scratch/output" || { cat "$scratch/output" >&2; exit 1; }
[[ -f "$platforms" ]]
directory="$scratch/assets"
mkdir "$directory"
while IFS= read -r name; do printf 'synthetic %s\n' "$name" >"$directory/$name"; done < <(release_signable_assets)
files=()
while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
(
    cd "$directory"
    shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
    shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
)
"$root/scripts/validate-release-assets.sh" "$directory" checksummed
"$root/scripts/verify-checksums.sh" "$directory"
fail() { if "$@" >"$scratch/output" 2>&1; then
    echo 'error: expected asset rejection' >&2
    exit 1
fi; }
cp "$directory/SHA256SUMS" "$scratch/good256"
cp "$directory/SHA512SUMS" "$scratch/good512"
printf extra >"$directory/.hidden"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
rm "$directory/.hidden"
mv "$directory/crowprims-1.2.3-windows-arm64.zip" "$scratch/asset"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
fail "$root/scripts/verify-checksums.sh" "$directory"
mv "$scratch/asset" "$directory/crowprims-1.2.3-windows-arm64.zip"
cp "$directory/crowprims-1.2.3-windows-arm64.zip" "$directory/crowprims-1.2.4-windows-arm64.zip"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
rm "$directory/crowprims-1.2.4-windows-arm64.zip"
printf changed >>"$directory/expected-fingerprints.ndjson"
fail "$root/scripts/verify-checksums.sh" "$directory"
printf 'synthetic expected-fingerprints.ndjson\n' >"$directory/expected-fingerprints.ndjson"
cat "$scratch/good256" >>"$directory/SHA256SUMS"
fail "$root/scripts/verify-checksums.sh" "$directory"
cp "$scratch/good256" "$directory/SHA256SUMS"
rm "$directory/SHA512SUMS"
fail "$root/scripts/verify-checksums.sh" "$directory"
cp "$scratch/good512" "$directory/SHA512SUMS"
mv "$directory/LICENSE-MIT" "$scratch/license"
ln -s "$scratch/license" "$directory/LICENSE-MIT"
fail "$root/scripts/validate-release-assets.sh" "$directory" checksummed
fail "$root/scripts/verify-checksums.sh" "$directory"
rm "$directory/LICENSE-MIT"
mv "$scratch/license" "$directory/LICENSE-MIT"
# Absent manifests cannot produce a vacuous signature pass.
mkdir "$scratch/empty"
fail "$root/scripts/verify-signatures.sh" "$scratch/empty"
echo '[ok] exact release inventory and checksum negative controls'
