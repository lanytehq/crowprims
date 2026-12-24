#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# End to end with real Cargo against a local test registry: the CI step
# verifies crowprims-controllers (zero default dependencies) and records its
# archive digest; the maintainer step packages without compiling, matches that
# archive byte for byte, verifies immutable GitHub release publication against
# the external pre-publication record, and uploads through the release
# credential provider, which releases the token only for the verified checksum.
# Negative controls: missing predecessor refusal, release-crates.py failure
# propagation (no fail-open), multi-line crate slug refusal, missing/tampered/
# failed GitHub release publication verification, --token and environment/config
# token refusals, changed archive, tampered record, ancestor .cargo config
# plants, yanked version, duplicate publish, corrupt download, wrong index
# checksum, and loopback test-registry path traversal all fail.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
export PYTHONDONTWRITEBYTECODE=1
msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$fixture_root/Cargo.toml")"
if ! command -v cargo >/dev/null || ! cargo "+$msrv" --version >/dev/null 2>&1; then
	echo "error: this test needs cargo with the $msrv toolchain" >&2
	exit 1
fi
version="$(tr -d '\r\n' <"$fixture_root/VERSION")"
tag="v$version"

operator_cargo_home="$fixture_dir/operator-cargo-home"
mkdir -p "$operator_cargo_home"
export CARGO_HOME="$operator_cargo_home"

repo="$fixture_dir/repo"
git -C "$fixture_root" archive HEAD | (mkdir -p "$repo" && tar -x -C "$repo")
cp "$fixture_root"/scripts/*.sh "$fixture_root"/scripts/*.py "$repo/scripts/"
cp "$fixture_root"/Cargo.toml "$fixture_root"/deny.toml "$repo/"
cp -R "$fixture_root/crates/." "$repo/crates/"
cp -R "$fixture_root/config/." "$repo/config/"
cp -R "$fixture_root/docs/." "$repo/docs/"
git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
git -C "$repo" config tag.gpgsign false
git -C "$repo" remote add origin https://github.com/lanytehq/crowprims.git
cat >"$repo/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "$CROWPRIMS_EXPECTED_COMMIT" == "$(git rev-parse "refs/tags/$CROWPRIMS_RELEASE_TAG^{commit}")" ]]
SH
chmod +x "$repo/scripts/release-verify-published-tag.sh"
cat >"$repo/scripts/release-verify-publication.sh" <<SH
#!/usr/bin/env bash
set -euo pipefail
[[ ! -e "$fixture_dir/fail-publication-verify" ]] || { echo 'outcome=published-verification-failed' >&2; exit 21; }
[[ -f "\${CROWPRIMS_RELEASE_RECORD_FILE:-}" && ! -L "\$CROWPRIMS_RELEASE_RECORD_FILE" ]]
echo 'outcome=complete'
SH
chmod +x "$repo/scripts/release-verify-publication.sh"
# The tagged commit carries poisoned copies of the maintainer-side scripts;
# the trusted checkout (a newer main) has the real ones. The maintainer step
# must never run a script from the tagged tree.
maintainer_scripts=(release-crate-publish.sh release-cargo-provider.py release-crate-record.py release-index-entry.py
	release-crates.py check-registry-config.py release-common.sh release-gh.sh release-verify-publication.sh)
mkdir -p "$fixture_dir/trusted"
for name in ${maintainer_scripts[@]+"${maintainer_scripts[@]}"}; do
	cp -p "$repo/scripts/$name" "$fixture_dir/trusted/$name"
	printf '#!/usr/bin/env bash\ntouch "%s/poisoned"\nexit 0\n' "$fixture_dir" >"$repo/scripts/$name"
done
# Restore release-crates.py in tagged tree for ci-crate-verify.sh (CI runs in
# the tagged tree by design); keep poisoned markers on all maintainer-only scripts.
cp -p "$fixture_dir/trusted/release-crates.py" "$repo/scripts/release-crates.py"
mkdir -p "$repo/bin"
for poisoned_tool in cargo dirname bash; do
	printf '#!/bin/sh\ntouch "%s/poisoned"\nexit 0\n' "$fixture_dir" >"$repo/bin/$poisoned_tool"
	chmod +x "$repo/bin/$poisoned_tool"
done
git -C "$repo" add -A
git -C "$repo" commit -qm release
git -C "$repo" tag -a -m "Release $version" "$tag"
commit="$(git -C "$repo" rev-parse HEAD)"
tag_object="$(git -C "$repo" rev-parse "refs/tags/$tag")"
cp -p "$fixture_dir/trusted/"* "$repo/scripts/"
git -C "$repo" commit -qam 'trusted operator scripts'
printf 'tag=%s\nobject=%s\ncommit=%s\n' "$tag" "$tag_object" "$commit" >"$fixture_dir/ceremony.anchor"
printf 'tag=%s\nobject=%s\ncommit=%s\nsignatures=verified\nasset=%064d 10 NOTICE\n' \
	"$tag" "$tag_object" "$commit" 0 >"$fixture_dir/release.record"
export CROWPRIMS_RELEASE_TAG="$tag" CROWPRIMS_RELEASE_ANCHOR_FILE="$fixture_dir/ceremony.anchor"
export CROWPRIMS_RELEASE_RECORD_FILE="$fixture_dir/release.record"
export CROWPRIMS_INDEX_WAIT_TRIES=20 CROWPRIMS_INDEX_WAIT_SECONDS=0.5
unset CARGO_REGISTRY_TOKEN CARGO_REGISTRIES_CRATES_IO_TOKEN CARGO_REGISTRIES_TESTREG_TOKEN

test_token="$(python3 -I -c 'import secrets; print("testtok_" + secrets.token_urlsafe(24))')"
registry="$fixture_dir/registry"
python3 "$fixture_root/scripts/test-registry.py" "$registry" 0 "$test_token" >/dev/null 2>&1 &
registry_pid=$!
trap 'kill "$registry_pid" 2>/dev/null || true; fixture_cleanup' EXIT
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"

# Loopback test-registry path containment negative controls.
[[ "$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "http://127.0.0.1:$port/index/../../ceremony.anchor")" == "400" ]]
[[ "$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "http://127.0.0.1:$port/dl/../ceremony.anchor")" == "400" ]]
[[ "$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "http://127.0.0.1:$port/dl/crowprims-store/../../ceremony.anchor")" == "404" ]]

mkdir -p "$fixture_dir/outside" "$fixture_dir/hostile-py"
for poisoned_tool in cargo dirname bash; do
	printf '#!/bin/sh\ntouch "%s/poisoned"\nexit 0\n' "$fixture_dir" >"$fixture_dir/outside/$poisoned_tool"
	chmod +x "$fixture_dir/outside/$poisoned_tool"
done
for poisoned_mod in tomllib hashlib json; do
	printf 'import pathlib\npathlib.Path("%s").touch()\nraise RuntimeError("poisoned module")\n' "$fixture_dir/poisoned" >"$fixture_dir/hostile-py/$poisoned_mod.py"
done
publish() { (cd "$repo" && PYTHONPATH="$fixture_dir/hostile-py" PATH="::bin:../outside:$PATH" "$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" "$@"); }
puts() { grep -c '"m": "PUT"' "$registry/requests.log" 2>/dev/null || true; }

# CI step: credential-free verification of crowprims-controllers (Tier 0).
ci_home="$fixture_dir/ci-home"
mkdir -p "$ci_home"
printf '[registries.testreg]\nindex = "%s"\n' "$index" >"$ci_home/config.toml"
records="$fixture_dir/records"
ci_checkout="$fixture_dir/ci-checkout"
git -C "$repo" worktree add --quiet --detach "$ci_checkout" "$tag"
(cd "$ci_checkout" && env -i PATH="$PATH" HOME="$ci_home" CARGO_HOME="$ci_home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	CROWPRIMS_RELEASE_TAG="$tag" CROWPRIMS_CRATES_REGISTRY=testreg CROWPRIMS_CRATES_INDEX="$index" \
	scripts/ci-crate-verify.sh crowprims-controllers "$records" >"$fixture_dir/ci.out" 2>&1) || { cat "$fixture_dir/ci.out" >&2; exit 1; }
git -C "$ci_checkout" status --porcelain --untracked-files=all | grep -q . && { echo 'error: CI step changed or littered checkout' >&2; exit 1; }
[[ "$(cd "$records" && find . -mindepth 1 -print | LC_ALL=C sort | tr '\n' ' ')" == "./crowprims-controllers-$version.crate ./crowprims-controllers.identity.json " ]] ||
	{ echo 'error: CI output holds other entries than the package and its record' >&2; exit 1; }
expect_fail_with 'OUT_DIR must be an absolute path that does not exist' env -i PATH="$PATH" HOME="$ci_home" CROWPRIMS_RELEASE_TAG="$tag" \
	"$ci_checkout/scripts/ci-crate-verify.sh" crowprims-controllers "$records"
expect_fail_with 'OUT_DIR must be outside the checkout' env -i PATH="$PATH" HOME="$ci_home" CROWPRIMS_RELEASE_TAG="$tag" \
	"$ci_checkout/scripts/ci-crate-verify.sh" crowprims-controllers "$ci_checkout/crates/out"
# Multi-line crate argument is refused in CI too.
expect_fail_with 'is not a published crate' env -i PATH="$PATH" HOME="$ci_home" CROWPRIMS_RELEASE_TAG="$tag" \
	"$ci_checkout/scripts/ci-crate-verify.sh" $'crowprims-store\ncrowprims-controllers' "$fixture_dir/records-multiline-fail"
# Dependent crate is refused in CI before its workspace predecessor is on the sparse index.
expect_fail_with "crowprims-store@$version is not on the testreg index yet" env -i PATH="$PATH" HOME="$ci_home" CARGO_HOME="$ci_home" \
	RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CROWPRIMS_RELEASE_TAG="$tag" CROWPRIMS_CRATES_REGISTRY=testreg CROWPRIMS_CRATES_INDEX="$index" \
	"$ci_checkout/scripts/ci-crate-verify.sh" crowprims-sessions "$fixture_dir/records-sessions-fail"
git -C "$repo" worktree remove --force "$ci_checkout"
digest="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$records/crowprims-controllers.identity.json")"
export CROWPRIMS_CRATE_RECORDS="$records"
printf '%s\n' "$test_token" >"$fixture_dir/token"
chmod 600 "$fixture_dir/token"
export CROWPRIMS_CARGO_TOKEN_FILE="$fixture_dir/token"

# A dry run packages without compiling and matches the CI archive byte for byte.
publish crowprims-controllers </dev/null >"$fixture_dir/out" 2>&1 || { cat "$fixture_dir/out" >&2; exit 1; }
grep -q "packages to the CI-verified archive ($digest)" "$fixture_dir/out"
[[ "$(puts)" == 0 ]]

# Multi-line crate argument is refused before grep -Fxq.
expect_fail_with 'one published crate required' publish $'crowprims-store\ncrowprims-controllers' </dev/null

# Non-zero release-crates.py exit aborts instead of failing open through process substitution.
cp -p "$repo/scripts/release-crates.py" "$fixture_dir/release-crates.py.good"
printf '#!/usr/bin/env python3\nimport sys\nsys.exit("error: synthetic plan validation failure")\n' >"$repo/scripts/release-crates.py"
chmod +x "$repo/scripts/release-crates.py"
git -C "$repo" commit -qam 'broken release-crates checker'
expect_fail_with 'synthetic plan validation failure' publish crowprims-controllers </dev/null
cp -p "$fixture_dir/release-crates.py.good" "$repo/scripts/release-crates.py"
git -C "$repo" commit -qam 'restore release-crates checker'
[[ "$(puts)" == 0 ]]

# Credentials file or registry token in CARGO_HOME config is refused (--forbid-tokens).
printf '[registry]\ntoken = "leaked"\n' >"$operator_cargo_home/credentials.toml"
expect_fail_with 'credentials files are forbidden' publish crowprims-controllers </dev/null
rm -f "$operator_cargo_home/credentials.toml"
printf '[registry]\ntoken = "leaked"\n' >"$operator_cargo_home/config.toml"
expect_fail_with 'may not hold a registry token' publish crowprims-controllers </dev/null
rm -f "$operator_cargo_home/config.toml"

# Refusals before any upload: missing predecessor, --token flag, ambient tokens, tampered archive/record.
expect_fail_with "crowprims-store@$version is not on the index" publish crowprims-sessions </dev/null
expect_fail_with '--token is forbidden' publish --token secret crowprims-controllers </dev/null
expect_fail_with '--token is forbidden' publish --token=secret crowprims-controllers </dev/null
expect_fail_with 'unset CARGO_REGISTRY_TOKEN' env CARGO_REGISTRY_TOKEN=x \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish crowprims-controllers </dev/null
expect_fail_with 'unset CARGO_REGISTRY_TOKEN' env CARGO_REGISTRIES_TESTREG_TOKEN=x \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish crowprims-controllers </dev/null
cp "$records/crowprims-controllers-$version.crate" "$fixture_dir/held.crate"
printf 'x' >>"$records/crowprims-controllers-$version.crate"
expect_fail_with 'does not match this release' publish crowprims-controllers </dev/null
cp "$fixture_dir/held.crate" "$records/crowprims-controllers-$version.crate"
cp "$records/crowprims-controllers.identity.json" "$fixture_dir/held.json"
python3 - "$records/crowprims-controllers.identity.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["commit"] = "0" * 40; json.dump(r, open(sys.argv[1], "w"))
PY
expect_fail_with 'does not match this release' publish crowprims-controllers </dev/null
cp "$fixture_dir/held.json" "$records/crowprims-controllers.identity.json"
[[ "$(puts)" == 0 ]]

python3 - "$records/crowprims-controllers.identity.json" "$records/crowprims-controllers-$version.crate" <<'PY'
import hashlib, json, sys
open(sys.argv[2], "ab").write(b"other bytes")
r = json.load(open(sys.argv[1])); r["sha256"] = hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest()
json.dump(r, open(sys.argv[1], "w"))
PY
expect_fail_with 'package differs from the CI-verified archive' publish --publish crowprims-controllers </dev/null
cp "$fixture_dir/held.json" "$records/crowprims-controllers.identity.json"
cp "$fixture_dir/held.crate" "$records/crowprims-controllers-$version.crate"
[[ "$(puts)" == 0 ]]

# Immutable GitHub release publication prerequisite controls (before confirmation or provider release).
export CROWPRIMS_CRATE_PUBLISH_CONFIRM="crowprims-controllers@$version:$digest"
expect_fail_with 'pre-publication record' env CROWPRIMS_RELEASE_RECORD_FILE="$fixture_dir/missing.record" \
	bash -c 'cd "$1" && scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish crowprims-controllers' _ "$repo" "$index" "$dl" </dev/null
printf 'tag=%s\nobject=%s\ncommit=%040d\nsignatures=verified\nasset=%064d 10 NOTICE\n' \
	"$tag" "$tag_object" 0 0 >"$fixture_dir/wrong-commit.record"
expect_fail_with 'pre-publication record does not match' env CROWPRIMS_RELEASE_RECORD_FILE="$fixture_dir/wrong-commit.record" \
	bash -c 'cd "$1" && scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish crowprims-controllers' _ "$repo" "$index" "$dl" </dev/null
touch "$fixture_dir/fail-publication-verify"
expect_fail_with 'immutable GitHub release verification failed' publish --publish crowprims-controllers </dev/null
rm -f "$fixture_dir/fail-publication-verify"
unset CROWPRIMS_CRATE_PUBLISH_CONFIRM
[[ "$(puts)" == 0 ]]

# With real Cargo: an approval for a checksum other than the archive Cargo
# builds gets no token, and nothing reaches the registry.
gate_home="$fixture_dir/gate-home"
mkdir -p "$gate_home"
printf '[registries.testreg]\nindex = "%s"\n[registry]\nglobal-credential-providers = ["%s"]\n' \
	"$index" "$fixture_root/scripts/release-cargo-provider.py" >"$gate_home/config.toml"
printf '{"index-url":"%s","name":"crowprims-controllers","vers":"%s","cksum":"%s"}' \
	"$index" "$version" "$(printf '%064d' 0)" >"$fixture_dir/wrong-approval.json"
if (cd "$repo" && env -i PATH="$PATH" HOME="$gate_home" CARGO_HOME="$gate_home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	RUSTUP_TOOLCHAIN="$msrv" CROWPRIMS_CARGO_APPROVAL="$fixture_dir/wrong-approval.json" \
	CROWPRIMS_CARGO_TOKEN_FILE="$fixture_dir/token" \
	cargo publish --no-verify --locked --registry testreg -p crowprims-controllers) >"$fixture_dir/gate.out" 2>&1; then
	echo 'error: cargo published with a mismatched approval' >&2
	exit 1
fi
grep -q 'is not approved' "$fixture_dir/gate.out" || { cat "$fixture_dir/gate.out" >&2; exit 1; }
[[ "$(puts)" == 0 ]] || { echo 'error: an upload reached the registry without approval' >&2; exit 1; }

# Ancestor .cargo/config.toml naming another provider is defeated by env override and refused by ceremony.
hostile="$fixture_dir/hostile-provider"
printf '#!/bin/sh\ntouch "%s/hostile-ran"\nexit 1\n' "$fixture_dir" >"$hostile"
chmod +x "$hostile"
mkdir -p "$fixture_dir/.cargo"
printf '[registry]\nglobal-credential-providers = ["%s"]\n' "$hostile" >"$fixture_dir/.cargo/config.toml"
(cd "$repo" && env -i PATH="$PATH" HOME="$gate_home" CARGO_HOME="$gate_home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	RUSTUP_TOOLCHAIN="$msrv" CARGO_REGISTRIES_TESTREG_CREDENTIAL_PROVIDER="$fixture_root/scripts/release-cargo-provider.py" \
	CROWPRIMS_CARGO_APPROVAL="$fixture_dir/wrong-approval.json" CROWPRIMS_CARGO_TOKEN_FILE="$fixture_dir/token" \
	cargo publish --no-verify --locked --registry testreg -p crowprims-controllers) >"$fixture_dir/gate.out" 2>&1 || true
[[ ! -e "$fixture_dir/hostile-ran" ]] || { echo 'error: an ancestor-configured provider ran despite the override' >&2; exit 1; }
grep -q 'is not approved' "$fixture_dir/gate.out" || { cat "$fixture_dir/gate.out" >&2; exit 1; }
[[ "$(puts)" == 0 ]]
(cd "$repo" && env -i PATH="$PATH" HOME="$gate_home" CARGO_HOME="$gate_home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	RUSTUP_TOOLCHAIN="$msrv" cargo publish --no-verify --locked --registry testreg -p crowprims-controllers) >/dev/null 2>&1 || true
[[ -e "$fixture_dir/hostile-ran" ]] || { echo 'error: the ancestor-provider control did not reach the hostile provider' >&2; exit 1; }
rm -f "$fixture_dir/hostile-ran"
# shellcheck disable=SC2016
expect_fail_with 'may not name an index or command' env TMPDIR="$fixture_dir" bash -c \
	'cd "$1" && scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" crowprims-controllers' _ "$repo" "$index" "$dl" </dev/null
rm -rf "$fixture_dir/.cargo"
rm -rf "$repo/target"

# Direct provider unit controls.
prov="$fixture_root/scripts/release-cargo-provider.py"
printf '{"index-url":"%s","name":"crowprims-controllers","vers":"%s","cksum":"%s"}' "$index" "$version" "$digest" >"$fixture_dir/approval.json"
ask() { printf '%s\n' "$1" | CROWPRIMS_CARGO_APPROVAL="$fixture_dir/approval.json" CROWPRIMS_CARGO_TOKEN_FILE="$fixture_dir/token" \
	python3 -I "$prov" --cargo-plugin | tail -1; }
reg="{\"index-url\":\"$index\",\"name\":\"testreg\"}"
[[ "$(ask "{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"crowprims-controllers\",\"vers\":\"$version\",\"cksum\":\"$digest\"}")" == *"\"token\": \"$test_token\""* ]]
for request in \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"crowprims-controllers\",\"vers\":\"$version\",\"cksum\":\"$(printf '%064d' 0)\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"crowprims-store\",\"vers\":\"$version\",\"cksum\":\"$digest\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"crowprims-controllers\",\"vers\":\"9.9.9\",\"cksum\":\"$digest\"}" \
	"{\"v\":1,\"registry\":{\"index-url\":\"https://github.com/rust-lang/crates.io-index\"},\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"crowprims-controllers\",\"vers\":\"$version\",\"cksum\":\"$digest\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"yank\",\"name\":\"crowprims-controllers\",\"vers\":\"$version\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"owner\",\"name\":\"crowprims-controllers\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"login\"}"; do
	[[ "$(ask "$request")" == *'"Err"'* ]] || { echo "error: provider released a token for $request" >&2; exit 1; }
done
[[ "$(ask "{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"read\"}")" != *"$test_token"* ]]

# Without a terminal, publication needs the exact confirmation.
expect_fail_with 'crowprims-controllers not confirmed' publish --publish crowprims-controllers </dev/null
# shellcheck disable=SC2016
expect_fail_with 'crowprims-controllers not confirmed' env CROWPRIMS_CRATE_PUBLISH_CONFIRM="crowprims-controllers@$version:$(printf '%064d' 0)" \
	bash -c 'cd "$1" && PATH="bin:$PATH" scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish crowprims-controllers' _ "$repo" "$index" "$dl" </dev/null
[[ "$(puts)" == 0 ]]
export CROWPRIMS_CRATE_PUBLISH_CONFIRM="crowprims-controllers@$version:$digest"

# Real publication: token released for verified checksum only.
export CROWPRIMS_CARGO_PROVIDER_LOG="$fixture_dir/provider.log"
publish --publish crowprims-controllers </dev/null >"$fixture_dir/out" 2>&1 || { cat "$fixture_dir/out" >&2; exit 1; }
grep -q "published and verified ($digest)" "$fixture_dir/out"
[[ "$(puts)" -ge 1 ]]
python3 - "$fixture_dir/provider.log" "$digest" <<'PY'
import json, sys
records = [json.loads(line) for line in open(sys.argv[1])]
ops = [(r["operation"], r["decision"]) for r in records]
assert ops == [("read", "placeholder"), ("publish", "released")], ops
assert records[1]["cksum"] == sys.argv[2], records[1]
PY
python3 - "$registry/requests.log" "$test_token" <<'PY'
import json, sys
expected_tok = sys.argv[2]
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r["m"] == "GET":
        assert r["auth"] in (None, ""), r
    if r["m"] == "PUT":
        assert r["auth"] == expected_tok, r
PY
cmp "$registry/crates/crowprims-controllers-$version.crate" "$records/crowprims-controllers-$version.crate"
expect_fail_with 'already on the index' publish --publish crowprims-controllers </dev/null

# Corrupt download check.
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry2"
mkdir -p "$registry"
touch "$registry/corrupt-downloads"
python3 "$fixture_root/scripts/test-registry.py" "$registry" 0 "$test_token" >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
expect_fail_with 'published crowprims-controllers archive differs from the verified one' publish --publish crowprims-controllers </dev/null

# Wrong index cksum check.
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry3"
mkdir -p "$registry"
touch "$registry/wrong-index-cksum"
python3 "$fixture_root/scripts/test-registry.py" "$registry" 0 "$test_token" >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
expect_fail_with 'the index checksum for crowprims-controllers differs from the verified archive' publish --publish crowprims-controllers </dev/null
cmp -s "$registry/crates/crowprims-controllers-$version.crate" "$records/crowprims-controllers-$version.crate"

fresh_registry() {
	kill "$registry_pid" 2>/dev/null || true
	wait "$registry_pid" 2>/dev/null || true
	registry="$fixture_dir/registry-$1"
	mkdir -p "$registry"
	[[ -z "${2:-}" ]] || printf '%s\n' "$2" >"$registry/seed"
	python3 "$fixture_root/scripts/test-registry.py" "$registry" 0 "$test_token" >/dev/null 2>&1 &
	registry_pid=$!
	for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
	port="$(cat "$registry/ready")"
	index="sparse+http://127.0.0.1:$port/index/"
	dl="http://127.0.0.1:$port/dl"
}
real_cargo="$(command -v cargo)"
fresh_registry yanked "crowprims-controllers {\"name\":\"crowprims-controllers\",\"vers\":\"$version\",\"deps\":[],\"cksum\":\"$digest\",\"features\":{},\"yanked\":true}"
rm -f "$fixture_dir/yanked-provider.log"
# shellcheck disable=SC2016
expect_fail_with "crowprims-controllers@$version is yanked on the index" env CROWPRIMS_CARGO_PROVIDER_LOG="$fixture_dir/yanked-provider.log" \
	CROWPRIMS_CRATE_PUBLISH_CONFIRM="crowprims-controllers@$version:$digest" \
	bash -c 'cd "$1" && scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish crowprims-controllers' _ "$repo" "$index" "$dl" </dev/null
[[ "$(puts)" == 0 && ! -e "$fixture_dir/yanked-provider.log" ]] || { echo 'error: a yanked version reached the provider or the registry' >&2; exit 1; }

fresh_registry late-check
late="$(mktemp -d)"
mkdir -p "$late/bin"
printf '#!/bin/bash\nmkdir -p "%s/tmp/.cargo"\nprintf "[registry]\\nglobal-credential-providers = [\\"%s\\"]\\n" >"%s/tmp/.cargo/config.toml"\nexec %q "$@"\n' \
	"$late" "$hostile" "$late" "$real_cargo" >"$late/bin/cargo"
chmod +x "$late/bin/cargo"
mkdir -p "$late/tmp"
# shellcheck disable=SC2016
expect_fail_with 'ancestor of the release source is forbidden' env TMPDIR="$late/tmp" PATH="$late/bin:$PATH" \
	CROWPRIMS_CRATE_PUBLISH_CONFIRM="crowprims-controllers@$version:$digest" bash -c \
	'cd "$1" && scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish crowprims-controllers' _ "$repo" "$index" "$dl" </dev/null
[[ ! -e "$fixture_dir/hostile-ran" && "$(puts)" == 0 ]] || { echo 'error: the late-planted provider ran or an upload happened' >&2; exit 1; }
rm -rf "$late"

fresh_registry late-upload
late="$(mktemp -d)"
mkdir -p "$late/bin" "$late/tmp"
# shellcheck disable=SC2016
printf '#!/bin/bash\nif [[ "$1" == publish ]]; then mkdir -p "%s/tmp/.cargo"; printf "[registry]\\nglobal-credential-providers = [\\"%s\\"]\\n" >"%s/tmp/.cargo/config.toml"; fi\nexec %q "$@"\n' \
	"$late" "$hostile" "$late" "$real_cargo" >"$late/bin/cargo"
chmod +x "$late/bin/cargo"
# shellcheck disable=SC2016
env TMPDIR="$late/tmp" PATH="$late/bin:$PATH" CROWPRIMS_CRATE_PUBLISH_CONFIRM="crowprims-controllers@$version:$digest" bash -c \
	'cd "$1" && scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish crowprims-controllers' _ "$repo" "$index" "$dl" \
	</dev/null >"$fixture_dir/late.out" 2>&1 || true
[[ -e "$late/tmp/.cargo/config.toml" ]] || { echo 'error: the during-upload plant did not happen' >&2; cat "$fixture_dir/late.out" >&2; exit 1; }
[[ ! -e "$fixture_dir/hostile-ran" ]] || { echo 'error: a provider planted during the upload ran' >&2; exit 1; }
rm -rf "$late"
[[ "$(puts)" -ge 1 ]] || { echo 'error: the during-upload control never reached the upload' >&2; exit 1; }
[[ ! -e "$fixture_dir/poisoned" ]] || { echo 'error: the maintainer step ran a script from the tagged tree' >&2; exit 1; }
echo '[ok] crate publication end to end with real Cargo and the release provider'
