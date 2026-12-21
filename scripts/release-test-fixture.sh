#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Shared synthetic fixtures for the release-tooling tests. Every key is
# generated here, in a temporary GPG home, for the test only; no operator
# keyring, signing key or estate material is read.
# Source this file; it sets fixture_* variables and helpers.

fixture_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
fixture_dir="$(cd "$(mktemp -d)" && pwd -P)"
# Isolate direct *.test.sh invocations from any sourced operator release env.
for _fixture_var in $(compgen -e -X '!CROWPRIMS_*'); do
	case "$_fixture_var" in
	CROWPRIMS_YAMLPRIMS_BIN | CROWPRIMS_DECERNOR_BIN | CROWPRIMS_LIMENSAFE_BIN | CROWPRIMS_LICVET_BIN) ;;
	*) unset "$_fixture_var" ;;
	esac
done
unset _fixture_var
fixture_cleanup() {
	gpgconf --homedir "$fixture_dir/gpg" --kill all >/dev/null 2>&1 || true
	gpgconf --homedir "$fixture_dir/gpg-other" --kill all >/dev/null 2>&1 || true
	rm -rf "$fixture_dir"
}
trap fixture_cleanup EXIT

fixture_decernor() {
	local bin="${CROWPRIMS_DECERNOR_BIN:-}"
	if [[ -z "$bin" ]]; then
		# Tests may locate a checker; the release scripts themselves never do.
		bin="$(command -v decernor || true)"
	fi
	[[ "$bin" == /* && -x "$bin" ]] || {
		echo 'error: release tooling tests need decernor >= 0.1.8 (set CROWPRIMS_DECERNOR_BIN)' >&2
		exit 1
	}
	# Resolve symlinks so the ceremony resolver accepts the path.
	python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$bin"
}

expect_fail() {
	if "$@" >"$fixture_dir/last.out" 2>&1; then
		echo "error: expected rejection: $*" >&2
		cat "$fixture_dir/last.out" >&2
		exit 1
	fi
}

expect_fail_with() {
	local pattern="$1"
	shift
	expect_fail "$@"
	grep -Eq -- "$pattern" "$fixture_dir/last.out" || {
		echo "error: rejection for '$*' did not mention: $pattern" >&2
		cat "$fixture_dir/last.out" >&2
		exit 1
	}
}

# fixture_keys <home>: primary (certify only) plus one signing subkey.
# Prints "<primary> <subkey>".
fixture_keys() {
	local home="$1" primary subkey
	mkdir -m 700 "$home"
	gpg --homedir "$home" --batch --pinentry-mode loopback --passphrase '' \
		--quick-gen-key 'Synthetic release <synthetic@example.invalid>' ed25519 cert 1d >/dev/null 2>&1
	primary="$(gpg --homedir "$home" --batch --with-colons --list-keys | awk -F: '$1=="fpr" {print $10; exit}')"
	gpg --homedir "$home" --batch --pinentry-mode loopback --passphrase '' \
		--quick-add-key "$primary" ed25519 sign 1d >/dev/null 2>&1
	subkey="$(gpg --homedir "$home" --batch --with-colons --with-subkey-fingerprint --list-keys |
		awk -F: '$1=="sub" {s=1; next} s && $1=="fpr" {print $10; exit}')"
	printf '%s %s\n' "$primary" "$subkey"
}

# fixture_minisign_pub <path> <byte>: a structurally valid synthetic public key.
fixture_minisign_pub() {
	python3 - "$1" "$2" <<'PY'
import base64
import pathlib
import sys
path, byte = sys.argv[1], int(sys.argv[2])
blob = b'Ed' + bytes([byte]) * 8 + bytes([byte]) * 32
pathlib.Path(path).write_text('untrusted comment: synthetic public key\n' + base64.b64encode(blob).decode() + '\n')
PY
}

# fixture_repo <dir> <version>
# A git repo carrying the release scripts, VERSION and tag config,
# with a fake origin so the scripts' origin checks pass.
fixture_repo() {
	local repo="$1" version="$2"
	mkdir -p "$repo/scripts" "$repo/config/release" "$repo/docs/security" "$repo/keys"
	cp "$fixture_root"/scripts/{release-workflow-pin.py,yaml_json.py,release-yamlprims.sh,release-tag-common.sh,release-decernor.sh,release-prepare-tag-message.py,release-tag-body.sh,verify-pinned-tag.sh,validate-release-anchors.sh,release-insert-anchors.sh,install-release-anchors.sh,release-validate-pin.sh,verify-public-keys.sh} "$repo/scripts/"
	cp "$fixture_root"/config/release/tagger-identity.txt "$repo/config/release/"
	cp "$fixture_root"/config/yamlprims-cli.txt "$repo/config/"
	printf '%s\n' "$version" >"$repo/VERSION"
	fixture_workflow_pin "$repo"
	git -C "$repo" init -q -b main
	git -C "$repo" config user.name fixture
	git -C "$repo" config user.email fixture@example.invalid
	git -C "$repo" config commit.gpgsign false
	git -C "$repo" config tag.gpgsign false
	git -C "$repo" remote add origin https://github.com/lanytehq/crowprims.git
}

# fixture_workflow_pin <repo>: a minimal tag-triggered workflow and its pin.
fixture_workflow_pin() {
	mkdir -p "$1/.github/workflows" "$1/config/release"
	printf 'on:\n  push:\n    tags: [v*]\npermissions:\n  contents: read\njobs: {}\n' >"$1/.github/workflows/release.yml"
	printf '%s  .github/workflows/release.yml\n' "$(shasum -a 256 "$1/.github/workflows/release.yml" | cut -c1-64)" \
		>"$1/config/release/release-workflow.sha256"
}

fixture_commit() {
	git -C "$1" add -A
	git -C "$1" commit -qm "${2:-fixture}"
}

# fixture_messages <dir> <version> <tags...>: complete, valid tag messages.
fixture_messages() {
	local dir="$1" version="$2" tag subject
	shift 2
	mkdir -p "$dir"
	for tag in "$@"; do
		subject="$tag"
		[[ "$tag" == "v$version" ]] && subject="Release $version"
		printf '%s\n\nSynthetic release text.\n\nRole: devlead\nCo-authored-by: Model <noreply@3leaps.net>\nCommitter-of-Record: @3leapsdave\n' \
			"$subject" >"$dir/${tag//\//__}.txt"
	done
}

# fixture_release_gh <bin dir>: a stateful fake gh for the draft, upload and
# publication controls. Remote assets live in FIXTURE_REMOTE, release state in
# FIXTURE_STATE (a "published" marker), and every call is logged to
# FIXTURE_CALLS. Variables shape the remote answers:
#   BAD_TARGET       draft targetCommitish before publication
#   PUBLIC=1         the draft view reports a published release
#   PUBLISH_FAIL=1   the publication request fails and publishes nothing
#   PUBLISH_NOOP=1   the publication request succeeds and publishes nothing
#   SWAP_ON_PUBLISH  a script run when the release is published (replaces
#                    remote assets after the pre-publication check)
#   API_DOWN=1       the release object cannot be read after publication
#   API_DOWN=always  the release object cannot be read at all
#   IMMUTABLE        true (default), false or absent
#   AFTER_TARGET     target_commitish after publication
#   PRERELEASE       false (default) or true, once published
#   DRAFT_PRERELEASE false (default) or true, while a draft
#   DRAFT_BODY       the draft notes (default: the uploaded release notes)
#   LATEST           the latest release tag (default v1.2.3)
#   ATTEST_FAIL=1    the release attestation check fails
#   ASSET_ATTEST_FAIL=<name>  the asset attestation check fails for that asset
fixture_release_gh() {
	mkdir -p "$1"
	cat >"$1/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$FIXTURE_CALLS"
published=false
[[ -e "$FIXTURE_STATE/published" ]] && published=true
filter= prev=
for arg in "$@"; do
	[[ "$prev" != --jq ]] || filter="$arg"
	prev="$arg"
done
emit() { if [[ -n "$filter" ]]; then jq -r "$filter"; else cat; fi; }
case "$1 $2" in
'repo view') echo lanytehq/crowprims ;;
'release view')
	# Like GitHub: a draft is found by its tag here, unlike the
	# get-release-by-tag endpoint below.
	[[ "${API_DOWN:-0}" != always ]] || { echo 'HTTP 503' >&2; exit 1; }
	[[ "${API_DOWN:-0}" != 1 || "$published" == false ]] || { echo 'HTTP 503' >&2; exit 1; }
	draft=true
	[[ "$published" == false && "${PUBLIC:-0}" != 1 ]] || draft=false
	prerelease="${PRERELEASE:-false}"
	[[ "$published" == true ]] || prerelease="${DRAFT_PRERELEASE:-false}"
	python3 - "$FIXTURE_REMOTE" "${BAD_TARGET:-$FIXTURE_COMMIT}" "$draft" "$prerelease" <<'PY' | emit
import json, os, pathlib, sys
remote, target, draft, prerelease = sys.argv[1:]
notes = pathlib.Path(remote) / "release-notes-v1.2.3.md"
body = os.environ.get("DRAFT_BODY", notes.read_text() if notes.is_file() else "")
print(json.dumps({"tagName": "v1.2.3", "targetCommitish": target, "isDraft": draft == "true",
                  "isPrerelease": prerelease == "true", "body": body,
                  "assets": [{"name": p.name} for p in sorted(pathlib.Path(remote).iterdir())]}))
PY
	;;
'release download')
	while [[ $# -gt 0 ]]; do [[ "$1" != --dir ]] || { destination="$2"; break; }; shift; done
	cp "$FIXTURE_REMOTE/"* "$destination/" ;;
'release upload')
	shift 2
	clobber=false repo="" tag_arg=""
	upload_files=()
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--clobber) clobber=true; shift ;;
		--repo)
			[[ $# -ge 2 ]] || exit 1
			repo="$2"; shift 2 ;;
		--repo=*) repo="${1#--repo=}"; shift ;;
		-*) exit 1 ;;
		*)
			if [[ -z "$tag_arg" ]]; then
				tag_arg="$1"
			else
				upload_files+=("$1")
			fi
			shift ;;
		esac
	done
	[[ "$tag_arg" == v1.2.3 && "$repo" == lanytehq/crowprims && ${#upload_files[@]} -gt 0 ]] || exit 1
	for file in ${upload_files[@]+"${upload_files[@]}"}; do
		[[ -f "$file" ]] || { printf 'no such file or directory: %s\n' "$file" >&2; exit 1; }
	done
	if [[ "$clobber" != true ]]; then
		collisions=()
		for file in ${upload_files[@]+"${upload_files[@]}"}; do
			[[ ! -e "$FIXTURE_REMOTE/$(basename "$file")" ]] || collisions+=("$(basename "$file")")
		done
		if ((${#collisions[@]} > 0)); then
			printf 'asset under the same name already exists: [%s]\n' ${collisions[*]+"${collisions[*]}"} >&2
			exit 1
		fi
	fi
	for file in ${upload_files[@]+"${upload_files[@]}"}; do
		cp "$file" "$FIXTURE_REMOTE/"
	done ;;
'release edit')
	if [[ " $* " == *' --draft=false '* ]]; then
		[[ "${PUBLISH_FAIL:-0}" != 1 ]] || { echo 'HTTP 502' >&2; exit 1; }
		if [[ "${PUBLISH_NOOP:-0}" != 1 ]]; then
			touch "$FIXTURE_STATE/published"
			[[ -z "${SWAP_ON_PUBLISH:-}" ]] || "$SWAP_ON_PUBLISH"
		fi
	fi
	echo edited ;;
'api repos/lanytehq/crowprims/releases/tags/v1.2.3')
	[[ "${API_DOWN:-0}" != always ]] || { echo 'HTTP 503' >&2; exit 1; }
	[[ "${API_DOWN:-0}" != 1 || "$published" == false ]] || { echo 'HTTP 503' >&2; exit 1; }
	# Like GitHub: this endpoint does not return a draft.
	[[ "$published" == true ]] || { echo 'gh: Not Found (HTTP 404)' >&2; exit 1; }
	draft=true
	target="${BAD_TARGET:-$FIXTURE_COMMIT}"
	if [[ "$published" == true ]]; then draft=false; target="${AFTER_TARGET:-$FIXTURE_COMMIT}"; fi
	prerelease="${PRERELEASE:-false}"
	[[ "$published" == true ]] || prerelease="${DRAFT_PRERELEASE:-false}"
	python3 - "$FIXTURE_REMOTE" "$target" "$draft" "${IMMUTABLE:-true}" "$prerelease" <<'PY' | emit
import json, os, pathlib, sys
remote, target, draft, immutable, prerelease = sys.argv[1:]
notes = pathlib.Path(remote) / "release-notes-v1.2.3.md"
default_body = os.environ.get("DRAFT_BODY", notes.read_text() if notes.is_file() else "")
body = os.environ.get("PUBLISHED_BODY", default_body) if draft == "false" else default_body
release = {"tag_name": "v1.2.3", "target_commitish": target, "draft": draft == "true",
           "prerelease": prerelease == "true", "body": body,
           "assets": [{"name": p.name} for p in sorted(pathlib.Path(remote).iterdir())]}
if draft == "false" and immutable != "absent":
    release["immutable"] = immutable == "true"
print(json.dumps(release))
PY
	;;
'api repos/lanytehq/crowprims')
	if [[ "${REPO_PRIVATE:-0}" == 1 ]]; then
		printf '{"private": true, "visibility": "private", "permissions": {"push": true}}\n' | emit
	else
		printf '{"private": false, "visibility": "public", "permissions": {"push": true}}\n' | emit
	fi ;;
'api repos/lanytehq/crowprims/releases/latest')
	if [[ "${LATEST_DOWN:-0}" == 1 ]]; then
		echo 'HTTP 503' >&2
		exit 1
	fi
	if [[ "${LATEST_404:-0}" == 1 ]]; then
		echo 'gh: Not Found (HTTP 404)' >&2
		exit 1
	fi
	printf '{"tag_name": "%s"}\n' "${LATEST:-v1.2.3}" | emit ;;
'release verify')
	[[ "$3" == v1.2.3 && "$4 $5" == '--repo lanytehq/crowprims' && $# == 5 ]] || exit 1
	[[ "${ATTEST_FAIL:-0}" != 1 ]] || { echo 'attestation not found' >&2; exit 1; }
	echo verified ;;
'release verify-asset')
	[[ "$3" == v1.2.3 && -f "$4" && "$5 $6" == '--repo lanytehq/crowprims' && $# == 6 ]] || exit 1
	[[ "$(basename "$4")" != "${ASSET_ATTEST_FAIL:-}" ]] || { echo 'asset attestation mismatch' >&2; exit 1; }
	echo verified ;;
*) exit 1 ;;
esac
SH
	chmod +x "$1/gh"
}
