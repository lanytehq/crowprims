#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Mock remote/API state; cryptographic controls are tested separately.
# shellcheck disable=SC2016 # Positional parameters expand in the child bash.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fixture="$scratch/repo"
git init -q "$fixture"
mkdir -p "$fixture/scripts" "$fixture/config/release" "$scratch/bin"
cp "$root/scripts/"{release-common.sh,release-fetch-ci-artifacts.sh,release-create-draft.sh,release-publish.sh,validate-release-assets.sh,verify-checksums.sh,release-gh.sh} "$fixture/scripts/"
cp "$root/config/release/binary-platforms.txt" "$root/config/release/release-definition.json" "$fixture/config/release/"
cat >"$fixture/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${MOVED:-0}" == 0 ]] || exit 1
object=1111111111111111111111111111111111111111
commit="$FIXTURE_COMMIT"
[[ -z "${CROWPRIMS_EXPECTED_TAG_OBJECT:-}" || "$CROWPRIMS_EXPECTED_TAG_OBJECT" == "$object" ]] || exit 1
[[ -z "${CROWPRIMS_EXPECTED_COMMIT:-}" || "$CROWPRIMS_EXPECTED_COMMIT" == "$commit" ]] || exit 1
if [[ -n "${CROWPRIMS_ANCHOR_OUT:-}" ]]; then
 printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$commit" > "$CROWPRIMS_ANCHOR_OUT"
fi
SH
for helper in verify-public-keys verify-staged-public verify-signatures; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"$fixture/scripts/$helper.sh"
done
chmod +x "$fixture/scripts/"*.sh
cat >"$scratch/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FIXTURE_CALLS"
# out JSON ARGS...: print JSON, or apply the --jq filter like the CLI (raw strings).
out() {
  local json="$1" filter=''
  shift
  while (($#)); do [[ "$1" != --jq ]] || filter="$2"; shift; done
  if [[ -n "$filter" ]]; then jq -r "$filter" <<<"$json"; else printf '%s\n' "$json"; fi
}
case "$1 $2" in
 'run list')
  if [[ "${ZERO_RUNS:-0}" == 1 ]]; then
   echo '[]'
  elif [[ "${MULTIPLE:-0}" == 0 ]]; then
   echo '[7]'
  else
   echo '[7,8]'
  fi ;;
 'api repos/lanytehq/crowprims/actions/runs/7')
  if [[ "$*" == *'--jq'* ]]; then
   [[ "${ATTEMPT_MOVED:-0}" == 0 ]] && echo 2 || echo 3
  else
   printf '{"run_attempt":2,"status":"completed","conclusion":"success","event":"push","head_sha":"%s","head_branch":"v1.2.3","path":".github/workflows/release.yml"}\n' "$FIXTURE_COMMIT"
  fi ;;
 'run download')
  name= dir=
  while [[ $# -gt 0 ]]; do
   case "$1" in --name) name="$2"; shift;; --dir) dir="$2"; shift;; esac
   shift
  done
  mkdir -p "$dir"
  case "$name" in
   cli-*)
    suffix="${name#cli-}"; ext=tar.gz; [[ "$suffix" == windows-* ]] && ext=zip
    [[ "$suffix" != "${MISSING_SUFFIX:-}" ]] && printf fixture > "$dir/crowprims-1.2.3-$suffix.$ext" || true ;;
   sbom) [[ sbom != "${MISSING_ARTIFACT:-}" ]] && printf fixture > "$dir/sbom-1.2.3.cdx.json" || true ;;
   source)
    git -C "$FIXTURE_REPO" archive --format=tar.gz --prefix=crowprims-1.2.3/ -o "$dir/crowprims-1.2.3-src.tar.gz" "$FIXTURE_COMMIT"
    case "${BAD_SOURCE:-0}" in
     1) printf tampered >> "$dir/crowprims-1.2.3-src.tar.gz" ;;
     # Same content, different gzip encoding (another git or zlib build): accepted.
     regzip) gzip -dc "$dir/crowprims-1.2.3-src.tar.gz" | gzip -1 -n > "$dir/re.gz" && mv "$dir/re.gz" "$dir/crowprims-1.2.3-src.tar.gz" ;;
     # Different content under a valid gzip: refused.
     content) gzip -dc "$dir/crowprims-1.2.3-src.tar.gz" | { cat; printf extra; } | gzip -n > "$dir/re.gz" && mv "$dir/re.gz" "$dir/crowprims-1.2.3-src.tar.gz" ;;
    esac ;;
   release-identity)
    object=1111111111111111111111111111111111111111
    [[ "${BAD_OBJECT:-0}" == 0 ]] || object=3333333333333333333333333333333333333333
    if [[ "${EXTRA_IDENTITY_FIELD:-0}" == 0 ]]; then
     printf '{"tag":"v1.2.3","object":"%s","commit":"%s"}\n' "$object" "$FIXTURE_COMMIT" > "$dir/release-identity.json"
    else
     printf '{"tag":"v1.2.3","object":"%s","module_object":"%s","commit":"%s"}\n' "$object" "$object" "$FIXTURE_COMMIT" > "$dir/release-identity.json"
    fi
    printf fixture > "$dir/LICENSE-MIT"; printf fixture > "$dir/LICENSE-APACHE"
    [[ NOTICE == "${MISSING_ARTIFACT:-}" ]] || printf fixture > "$dir/NOTICE"
    [[ "${EXTRA:-0}" == 0 ]] || printf extra > "$dir/.extra" ;;
   *) exit 1 ;;
  esac ;;
 'api repos/lanytehq/crowprims/releases/tags/v1.2.3')
  # Like GitHub: this endpoint answers 404 for a draft.
  [[ "${RELEASE_EXISTS:-0}" != 1 ]] || { echo '{}'; exit 0; }
  [[ "${API_UNKNOWN:-0}" == 0 ]] && echo 'gh: Not Found (HTTP 404)' >&2 || echo 'gh: Forbidden (HTTP 403)' >&2
  exit 1 ;;
 'api repos/lanytehq/crowprims')
  # Like GitHub: this identity's permissions and public visibility on the repository.
  [[ "${API_UNKNOWN:-0}" == 0 ]] || { echo 'gh: Forbidden (HTTP 403)' >&2; exit 1; }
  [[ "${NO_PUSH:-0}" == 0 ]] && push=true || push=false
  out "{\"private\":false,\"visibility\":\"public\",\"permissions\":{\"push\":$push}}" "$@" ;;
 'api --paginate')
  # Like GitHub: the release list carries drafts only for an identity with push
  # access. LIST_FAILS: the first page is printed, a later page fails.
  [[ "$3" == 'repos/lanytehq/crowprims/releases?per_page=100' ]] || exit 1
  [[ "${API_UNKNOWN:-0}" == 0 ]] || { echo 'gh: Forbidden (HTTP 403)' >&2; exit 1; }
  list='[{"id":9,"tag_name":"v1.2.2","draft":false,"target_commitish":"main"}'
  case "${RELEASE_EXISTS:-0}" in
   1) list+=',{"id":1,"tag_name":"v1.2.3","draft":false,"target_commitish":"'"$FIXTURE_COMMIT"'"}' ;;
   draft) [[ "${NO_PUSH:-0}" == 1 ]] || list+=',{"id":2,"tag_name":"v1.2.3","draft":true,"target_commitish":"'"$FIXTURE_COMMIT"'"}' ;;
   draft-wrong-target) [[ "${NO_PUSH:-0}" == 1 ]] || list+=',{"id":4,"tag_name":"v1.2.3","draft":true,"target_commitish":"main"}' ;;
   untagged) [[ "${NO_PUSH:-0}" == 1 ]] || list+=',{"id":3,"tag_name":"untagged-0123abcd","draft":true,"target_commitish":"'"$FIXTURE_COMMIT"'"}' ;;
  esac
  out "$list]" "$@"
  [[ "${LIST_FAILS:-0}" == 0 ]] || { echo 'gh: Server Error (HTTP 502)' >&2; exit 1; } ;;
 'release view')
  # Like GitHub CLI 2.104: a published release or a draft is found by its tag,
  # but when the get-release-by-tag lookup answers 404 and the draft lookup
  # fails (MIXED), it reports "release not found" although a draft exists.
  [[ "${MIXED:-0}" == 0 ]] || { echo 'release not found' >&2; exit 1; }
  [[ "${RELEASE_EXISTS:-0}" == 0 ]] || { echo '{"tagName":"v1.2.3"}'; exit 0; }
  [[ "${API_UNKNOWN:-0}" == 0 ]] && echo 'release not found' >&2 || echo 'HTTP 403: Resource not accessible by personal access token' >&2
  exit 1 ;;
 'release create') echo created ;;
 *) exit 1 ;;
esac
SH
chmod +x "$scratch/bin/gh"
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
git -C "$fixture" add -A
git -C "$fixture" commit -qm fixture
FIXTURE_COMMIT="$(git -C "$fixture" rev-parse HEAD)"
export PATH="$scratch/bin:$PATH" FIXTURE_CALLS="$scratch/calls" FIXTURE_COMMIT FIXTURE_REPO="$fixture"
# The recorded ceremony anchor, outside the checkout.
printf 'tag=v1.2.3\nobject=1111111111111111111111111111111111111111\ncommit=%s\n' \
    "$FIXTURE_COMMIT" >"$scratch/ceremony.anchor"
export CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/ceremony.anchor"
export CROWPRIMS_RELEASE_TAG=v1.2.3
cd "$fixture"
fail() { if "$@" >"$scratch/output" 2>&1; then
    echo 'error: expected handoff rejection' >&2
    exit 1
fi; }
fetch() {
    rm -rf "$scratch/assets" "$scratch/assets.anchor"
    ./scripts/release-fetch-ci-artifacts.sh v1.2.3 "$scratch/assets"
}
fetch >/dev/null
# The asset declaration is the tagged commit's: a working-tree edit to the
# platform list (even one that drops an archive consistently) is refused.
grep -v '^windows-arm64 ' "$fixture/config/release/binary-platforms.txt" >"$scratch/platforms"
cp "$scratch/platforms" "$fixture/config/release/binary-platforms.txt"
fail env bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'release declaration config/release/binary-platforms.txt differs from the tagged commit' "$scratch/output"
git -C "$fixture" checkout -q -- config/release/binary-platforms.txt
# A working-tree edit to config/release/release-definition.json is refused...
jq '.notes_path_template = "docs/releases/other-{tag}.md"' "$fixture/config/release/release-definition.json" >"$scratch/defn.json"
cp "$scratch/defn.json" "$fixture/config/release/release-definition.json"
fail env bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'release declaration config/release/release-definition.json differs from the tagged commit' "$scratch/output"
git -C "$fixture" checkout -q -- config/release/release-definition.json
# ...while a ceremony script fix on main (outside the data declaration) is accepted (PDR-0010 Rule 6).
printf '\n# local ceremony script fix\n' >>"$fixture/scripts/release-common.sh"
fetch >/dev/null
git -C "$fixture" checkout -q -- scripts/release-common.sh
fail env BAD_OBJECT=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
fail env ATTEMPT_MOVED=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
fail env MISSING_SUFFIX=windows-arm64 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
# A missing SBOM or NOTICE is refused like a missing CLI archive.
for missing in sbom NOTICE; do
	fail env MISSING_ARTIFACT="$missing" bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
done
fail env EXTRA=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
fail env ZERO_RUNS=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'no successful release.yml push run found' "$scratch/output"
fail env MULTIPLE=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'multiple successful release.yml push runs found' "$scratch/output"
fail env -u CROWPRIMS_RELEASE_ANCHOR_FILE bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'ceremony anchor' "$scratch/output"
sed 's/^object=.*/object=5555555555555555555555555555555555555555/' "$scratch/ceremony.anchor" >"$scratch/other.anchor"
fail env CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor" bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
# A ceremony anchor from the two-tag layout (an extra module_object field) is malformed.
printf 'module_object=%s\n' 3333333333333333333333333333333333333333 | cat "$scratch/ceremony.anchor" - >"$scratch/other.anchor"
fail env CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor" bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'malformed ceremony anchor' "$scratch/output"
# An artifact identity with any field beyond tag, object and commit is refused.
fail env EXTRA_IDENTITY_FIELD=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'artifact tag object or commit mismatch' "$scratch/output"
fail env BAD_SOURCE=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'source archive is not gzip' "$scratch/output"
fail env BAD_SOURCE=content bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
grep -q 'source archive content differs' "$scratch/output"
env BAD_SOURCE=regzip bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/regzip" "$fixture/scripts/release-fetch-ci-artifacts.sh" >/dev/null
fail env CROWPRIMS_RELEASE_RUN_ATTEMPT=1 bash -c 'rm -rf "$1"; "$2" v1.2.3 "$1"' _ "$scratch/bad" "$fixture/scripts/release-fetch-ci-artifacts.sh"
source ./scripts/release-common.sh
while IFS= read -r name; do [[ -f "$scratch/assets/$name" ]] || printf fixture >"$scratch/assets/$name"; done < <(release_signable_assets)
files=()
while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
(
    cd "$scratch/assets"
    shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
    shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
)
./scripts/release-create-draft.sh v1.2.3 "$scratch/assets" >/dev/null
# The draft names the anchored commit as its target, so GitHub stores that SHA
# as targetCommitish; upload and publish later require exactly that value.
grep -E "^release create v1\\.2\\.3 .*--verify-tag --draft --target $FIXTURE_COMMIT " "$scratch/calls" >/dev/null || {
    echo 'error: draft not created against the anchored commit' >&2
    exit 1
}
# no_create ARGS...: the draft step must fail without any create request.
no_create() {
    local before
    before="$(wc -l <"$scratch/calls")"
    fail "$@"
    if tail -n "+$((before + 1))" "$scratch/calls" | grep -q '^release create'; then
        echo "error: draft created without an absence proof: $*" >&2
        exit 1
    fi
}
no_create env MOVED=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
no_create env RELEASE_EXISTS=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
if grep -q '^hint: to resume an existing draft' "$scratch/output"; then
    echo 'error: resume hint printed for an already-published release' >&2
    exit 1
fi
# An existing draft is not absence, although the get-release-by-tag endpoint
# answers 404 for it and the CLI's view can report "release not found" when its
# draft lookup fails. When the existing record is a same-tag, same-commit draft,
# the rejection points the operator to the non-clobbering resume targets.
no_create env RELEASE_EXISTS=draft ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
grep -q '^hint: to resume an existing draft without recreating it, run: make release-sign release-upload' "$scratch/output"
no_create env RELEASE_EXISTS=draft MIXED=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
no_create env RELEASE_EXISTS=draft-wrong-target ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
if grep -q '^hint: to resume an existing draft' "$scratch/output"; then
    echo 'error: resume hint printed for a draft targeting another commitish' >&2
    exit 1
fi
no_create env RELEASE_EXISTS=untagged ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
if grep -q '^hint: to resume an existing draft' "$scratch/output"; then
    echo 'error: resume hint printed for an untagged draft collision' >&2
    exit 1
fi
# Without push access the list hides drafts, so it proves nothing.
no_create env RELEASE_EXISTS=draft NO_PUSH=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
no_create env NO_PUSH=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
no_create env LIST_FAILS=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
no_create env API_UNKNOWN=1 ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
sed 's/object=1111111111111111111111111111111111111111/object=3333333333333333333333333333333333333333/' "$scratch/assets.anchor" >"$scratch/changed"
cp "$scratch/changed" "$scratch/assets.anchor"
fail ./scripts/release-create-draft.sh v1.2.3 "$scratch/assets"
echo '[ok] CI artifact object/commit/attempt and local draft controls'
