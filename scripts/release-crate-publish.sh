#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Publish one crate to crates.io without compiling release code on this
# machine.
#
#   1. Bind: the recorded ceremony anchor, the published tag, the inert
#      release source, and a scratch worktree of the tagged commit whose files
#      equal the tagged blobs. The CI verification record for the crate
#      (credential-free CI compiled and verified the package) must name the
#      same tag object, commit, crate, version and registry.
#   2. Package without compiling: `cargo package --no-verify` in a fresh,
#      empty Cargo home must reproduce the CI-verified archive byte for byte.
#   3. Upload (with --publish): after verifying completed immutable GitHub
#      release publication, `cargo publish --no-verify` in another fresh Cargo
#      home whose only credential provider is release-cargo-provider.py.
#      It releases the token only for this crate, version and the verified
#      checksum, which Cargo computes from the exact archive it sends; any
#      other archive gets no token and nothing is transmitted. Afterwards the
#      published archive is downloaded and must have the same digest.
#
# Usage: release-crate-publish.sh [--publish] CRATE
# Inputs: CROWPRIMS_RELEASE_TAG, CROWPRIMS_RELEASE_ANCHOR_FILE,
#   CROWPRIMS_CRATE_RECORDS (directory from release-crates-fetch.sh), and for
#   --publish CROWPRIMS_RELEASE_RECORD_FILE (or CROWPRIMS_RELEASE_EVIDENCE_ROOT)
#   and CROWPRIMS_CARGO_TOKEN_FILE (a file holding the crates.io token;
#   CARGO_REGISTRY_TOKEN and CARGO_REGISTRIES_*_TOKEN must not be set, and
#   --token is refused).
# Test-only: --registry-index URL --registry-dl URL select a local registry;
# a release run never passes them.
set -euo pipefail
die() {
	builtin printf 'error: %s\n' "$*" >&2
	exit 1
}
# Resolve repository root and sanitize PATH using pure Bash builtins before
# invoking any external utility or sourcing helpers: an empty, dot, relative,
# or checkout-local PATH entry must never execute during bootstrap or after
# changing into the tagged worktree.
case "$0" in
*/*) script_dir="${0%/*}" ;;
*) script_dir="." ;;
esac
root="$(builtin cd "$script_dir/.." && builtin pwd -P)" || die 'cannot resolve repository root'
builtin cd "$root"
trusted_path=
IFS=: builtin read -r -a path_entries <<<"${PATH:-}"
for entry in ${path_entries[@]+"${path_entries[@]}"}; do
	[[ "$entry" == /* && -d "$entry" ]] || continue
	resolved="$(builtin cd "$entry" && builtin pwd -P)" || continue
	case "$resolved" in "$root" | "$root"/*) continue ;; esac
	trusted_path="${trusted_path:+$trusted_path:}$resolved"
done
[[ -n "$trusted_path" ]] || die 'no absolute PATH entry'
PATH="$trusted_path"
export PATH
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
publish=0
index_url="https://github.com/rust-lang/crates.io-index"
crates_io_index="$index_url"
registry_name=crates-io
download="https://static.crates.io/crates"
while [[ $# -gt 1 ]]; do
	case "$1" in
	--publish) publish=1 ;;
	--registry-index) index_url="$2"; registry_name=testreg; shift ;;
	--registry-dl) download="$2"; shift ;;
	--token | --token=*) die '--token is forbidden: the token reaches Cargo only through the release provider' ;;
	*) die "unknown option $1" ;;
	esac
	shift
done
crate="${1:-}"
case "$crate" in
--token | --token=*) die '--token is forbidden: the token reaches Cargo only through the release provider' ;;
esac
for tool in cargo python3 curl git shasum; do
	command -v "$tool" >/dev/null || die "$tool not found on the trusted PATH"
done
python_bin="$(command -v python3)"
[[ "$python_bin" == /* ]] || die 'python3 must resolve to an absolute path'
[[ "$crate" =~ ^crowprims(-[a-z0-9]+)*$ ]] || die 'one published crate required'
grep -Fxq "$crate" "$root/config/release/publishable-crates.txt" || die 'one published crate required'
leaked_tokens="$(compgen -e -X '!CARGO_REGISTRIES_*_TOKEN' || true)"
[[ -z "${CARGO_REGISTRY_TOKEN+x}$leaked_tokens" ]] ||
	die 'unset CARGO_REGISTRY_TOKEN / CARGO_REGISTRIES_*_TOKEN: the token reaches Cargo only through the release provider'
[[ -z "$(git status --porcelain --untracked-files=all)" ]] || die 'clean trusted operator checkout required'
msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$root/Cargo.toml")"
[[ "$msrv" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'workspace rust-version is required'

# 1. Bind.
load_ceremony_anchor
commit="$CROWPRIMS_EXPECTED_COMMIT"
"$python_bin" -I -B "$root/scripts/check-registry-config.py" --forbid-tokens
"$root/scripts/release-verify-published-tag.sh"
records="${CROWPRIMS_CRATE_RECORDS:-}"
[[ "$records" == /* && -d "$records" && ! -L "$records" ]] || die 'CROWPRIMS_CRATE_RECORDS must name the fetched verification records'
scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-publish.XXXXXX")"
source_tree="$scratch/source"
isolated="$scratch/isolated"
mkdir -p "$isolated"
cleanup() {
	git -C "$root" worktree remove --force "$source_tree" >/dev/null 2>&1 || true
	rm -rf "$scratch"
}
trap cleanup EXIT
"$python_bin" -I -B "$root/scripts/release-source-check.py" "$commit" --repo "$root"
git -C "$root" worktree add --quiet --detach "$source_tree" "$commit"
"$python_bin" -I -B "$root/scripts/release-source-check.py" "$commit" --repo "$root" --worktree "$source_tree"
"$python_bin" -I -B "$root/scripts/check-registry-config.py" --forbid-tokens --source-root "$source_tree"
version="$(tr -d '\r\n' <"$source_tree/VERSION")"
[[ "$(release_tag)" == "v$version" ]] || die 'verified source version differs from the ceremony tag'

fresh_home() {
	mktemp -d "$scratch/cargo-home.XXXXXX"
}
registry_args=()
if [[ "$index_url" != "$crates_io_index" ]]; then
	registry_args=(--registry testreg)
	registry_config() { printf '[registries.testreg]\nindex = "%s"\n' "$index_url"; }
	sparse_index="$index_url"
else
	registry_config() { :; }
	sparse_index="https://index.crates.io/"
fi
index_cksum() {
	"$python_bin" -I -B "$root/scripts/release-index-entry.py" "$sparse_index" "$1" "$version"
}
indexed() {
	local rc=0
	index_cksum "$1" >/dev/null 2>&1 || rc=$?
	[[ "$rc" != 3 ]] || die "$1@$version is yanked on the index"
	[[ "$rc" -le 1 ]] || die "could not read the index entry for $1"
	return "$rc"
}
CROWPRIMS_RELEASE_TOOLCHAIN="$msrv" CROWPRIMS_RELEASE_CARGO_ISOLATED="$isolated" \
	"$python_bin" -I -B "$root/scripts/release-crates.py" --source-root "$source_tree" check
preds_out="$(CROWPRIMS_RELEASE_TOOLCHAIN="$msrv" CROWPRIMS_RELEASE_CARGO_ISOLATED="$isolated" \
	"$python_bin" -I -B "$root/scripts/release-crates.py" --source-root "$source_tree" predecessors "$crate")"
while IFS= read -r predecessor; do
	[[ -n "$predecessor" ]] || continue
	indexed "$predecessor" || die "$predecessor@$version is not on the index; publish it first"
done <<<"$preds_out"
if indexed "$crate"; then
	die "$crate@$version is already on the index"
fi
verified="$("$python_bin" -I -B "$root/scripts/release-crate-record.py" check "$records/$crate.identity.json" "$records/$crate-$version.crate" \
	--tag "$(release_tag)" --object "$CROWPRIMS_EXPECTED_TAG_OBJECT" \
	--commit "$commit" \
	--crate "$crate" --version "$version" --registry "$registry_name")" || die "the CI verification record for $crate does not match this release"

# 2. Package without compiling; it must be the CI-verified archive.
home="$(fresh_home)"
registry_config >"$home/config.toml"
(cd "$source_tree" && env -i PATH="$PATH" HOME="$home" CARGO_HOME="$home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	RUSTUP_TOOLCHAIN="$msrv" cargo package --no-verify --locked -p "$crate" >/dev/null)
archive="$source_tree/target/package/$crate-$version.crate"
[[ "$(shasum -a 256 "$archive" | cut -c1-64)" == "$verified" ]] ||
	die "$crate package differs from the CI-verified archive"
[[ -z "$(git -C "$source_tree" status --porcelain --untracked-files=all)" ]] || die 'packaging changed the release source'
if [[ "$publish" == 0 ]]; then
	echo "[ok] $crate $version packages to the CI-verified archive ($verified); nothing uploaded"
	exit 0
fi

# 3. Verify completed immutable GitHub release publication, then upload through the release provider only.
record="$(release_record_path)" ||
	die 'external pre-publication record (CROWPRIMS_RELEASE_RECORD_FILE or CROWPRIMS_RELEASE_EVIDENCE_ROOT) is required before crate publication'
[[ -f "$record" && ! -L "$record" ]] ||
	die "pre-publication record $record is required; complete make release-publish first"
[[ "$(release_record_field "$record" tag 2>/dev/null || true)" == "$(release_tag)" &&
	"$(release_record_field "$record" object 2>/dev/null || true)" == "$CROWPRIMS_EXPECTED_TAG_OBJECT" &&
	"$(release_record_field "$record" commit 2>/dev/null || true)" == "$commit" &&
	"$(release_record_field "$record" signatures 2>/dev/null || true)" == "verified" ]] ||
	die 'pre-publication record does not match the anchored tag object, commit, and verified signatures'
"$root/scripts/release-verify-publication.sh" >/dev/null ||
	die 'immutable GitHub release verification failed; crates.io publication requires completed make release-publish'

token_file="${CROWPRIMS_CARGO_TOKEN_FILE:-}"
[[ "$token_file" == /* && -f "$token_file" && -s "$token_file" && ! -L "$token_file" ]] ||
	die 'CROWPRIMS_CARGO_TOKEN_FILE must name a file holding the registry token'
if [[ -t 0 ]]; then
	printf 'Publish %s %s (sha256 %s)? Type the crate name to continue: ' "$crate" "$version" "$verified"
	read -r answer
	[[ "$answer" == "$crate" ]] || die "publication of $crate not confirmed"
else
	[[ "${CROWPRIMS_CRATE_PUBLISH_CONFIRM:-}" == "$crate@$version:$verified" ]] ||
		die "publication of $crate not confirmed: no terminal, and CROWPRIMS_CRATE_PUBLISH_CONFIRM is not $crate@$version:<verified sha256>"
fi
upload_home="$(fresh_home)"
printf '#!/bin/bash\nexec %q -I -B %q "$@"\n' "$python_bin" "$root/scripts/release-cargo-provider.py" >"$upload_home/provider"
chmod 0700 "$upload_home/provider"
"$python_bin" -I -B - "$upload_home/approval.json" "$index_url" "$crate" "$version" "$verified" <<'PY'
import json, sys
json.dump({"index-url": sys.argv[2], "name": sys.argv[3], "vers": sys.argv[4], "cksum": sys.argv[5]}, open(sys.argv[1], "w", encoding="utf-8"))
PY
{
	registry_config
	printf '[registry]\nglobal-credential-providers = ["%s"]\n' "$upload_home/provider"
} >"$upload_home/config.toml"
"$python_bin" -I -B "$root/scripts/check-registry-config.py" --forbid-tokens --source-root "$source_tree"
(cd "$source_tree" && env -i PATH="$PATH" HOME="$upload_home" CARGO_HOME="$upload_home" \
	RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" RUSTUP_TOOLCHAIN="$msrv" \
	CARGO_REGISTRY_CREDENTIAL_PROVIDER="$upload_home/provider" \
	CARGO_REGISTRIES_CRATES_IO_CREDENTIAL_PROVIDER="$upload_home/provider" \
	CARGO_REGISTRIES_TESTREG_CREDENTIAL_PROVIDER="$upload_home/provider" \
	CROWPRIMS_CARGO_APPROVAL="$upload_home/approval.json" CROWPRIMS_CARGO_TOKEN_FILE="$token_file" \
	CROWPRIMS_CARGO_PROVIDER_LOG="${CROWPRIMS_CARGO_PROVIDER_LOG:-$upload_home/provider.log}" \
	cargo publish --no-verify --locked ${registry_args[@]+"${registry_args[@]}"} -p "$crate")
for _ in $(seq 1 "${CROWPRIMS_INDEX_WAIT_TRIES:-60}"); do
	indexed "$crate" && break
	sleep "${CROWPRIMS_INDEX_WAIT_SECONDS:-10}"
done
indexed "$crate" || die "$crate@$version did not appear on the index; stop and investigate"
[[ "$(index_cksum "$crate")" == "$verified" ]] || die "the index checksum for $crate differs from the verified archive"
curl --fail --silent --show-error --location --retry 3 --output "$scratch/published.crate" \
	"$download/$crate/$crate-$version.crate" || die "could not download the published $crate archive"
[[ "$(shasum -a 256 "$scratch/published.crate" | cut -c1-64)" == "$verified" ]] ||
	die "the published $crate archive differs from the verified one"
echo "[ok] $crate $version published and verified ($verified)"
