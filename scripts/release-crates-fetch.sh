#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Fetch one crate's CI verification (the verified package and its record) from
# an exact successful run into the records directory the publication step
# reads.
#
# Usage: release-crates-fetch.sh TAG CRATE [RECORDS_DIR]
# Tier-0 leaf crates (zero internal workspace dependencies: crowprims-store and
# crowprims-controllers) come from the tag push run of release.yml; dependent
# crates come from a crates-verify.yml run dispatched on the tag after their
# internal predecessors were published. The run must be completed and
# successful for the tag at the anchored commit, the record must name the
# anchored tag object, the commit, this run and attempt, and the archive must
# have the recorded digest.
set -euo pipefail
die() {
	builtin printf 'error: %s\n' "$*" >&2
	exit 1
}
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
python_bin="$(command -v python3)" || die 'python3 not found on the trusted PATH'
[[ "$python_bin" == /* ]] || die 'python3 must resolve to an absolute path'
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"
export CROWPRIMS_RELEASE_TAG="${1:?canonical tag required}"
tag="$(release_tag)"
crate="${2:?crate required}"
dest="${3:-dist/crates}"
version="${tag#v}"
[[ "$crate" =~ ^crowprims(-[a-z0-9]+)*$ ]] || die "$crate is not a published crate"
grep -Fxq "$crate" config/release/publishable-crates.txt || die "$crate is not a published crate"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
load_ceremony_anchor || die 'the recorded ceremony anchor (CROWPRIMS_RELEASE_ANCHOR_FILE) is required'
CROWPRIMS_ANCHOR_OUT="$scratch/anchor" "$root/scripts/release-verify-published-tag.sh"
commit="$(awk -F= '$1=="commit" {print $2}' "$scratch/anchor")"
object="$(awk -F= '$1=="object" {print $2}' "$scratch/anchor")"
[[ "$object" == "$CROWPRIMS_EXPECTED_TAG_OBJECT" &&
	"$commit" == "$CROWPRIMS_EXPECTED_COMMIT" ]] || die 'verified tag differs from the recorded ceremony anchor'
# Determine whether this crate has internal workspace dependencies at the
# anchored commit (without running code from the tagged tree).
is_tier0="$(
	"$python_bin" -I -B - "$root" "$commit" "$crate" <<'PY'
import pathlib, subprocess, sys, tomllib

repo, commit, target = sys.argv[1], sys.argv[2], sys.argv[3]
def blob(path):
    return subprocess.run(
        ["git", "-C", repo, "cat-file", "blob", f"{commit}:{path}"],
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")

published = set(blob("config/release/publishable-crates.txt").splitlines())
if target not in published:
    sys.exit(1)
root_manifest = tomllib.loads(blob("Cargo.toml"))
ws_deps = root_manifest.get("workspace", {}).get("dependencies", {})

def resolve_pkg(name, spec):
    if isinstance(spec, dict):
        if "package" in spec:
            return spec["package"]
        if spec.get("workspace") is True:
            ws_spec = ws_deps.get(name)
            if isinstance(ws_spec, dict) and "package" in ws_spec:
                return ws_spec["package"]
    return name

data = tomllib.loads(blob(f"crates/{target}/Cargo.toml"))
internal = set()
for table_name in ("dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies", "build_dependencies"):
    for name, spec in data.get(table_name, {}).items():
        pkg = resolve_pkg(name, spec)
        if pkg in published:
            internal.add(pkg)
for tgt in data.get("target", {}).values():
    for table_name in ("dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies", "build_dependencies"):
        for name, spec in tgt.get(table_name, {}).items():
            pkg = resolve_pkg(name, spec)
            if pkg in published:
                internal.add(pkg)
print("1" if not internal else "0")
PY
)"
if [[ "$is_tier0" == "1" ]]; then
	workflow=release.yml event=push
else
	workflow=crates-verify.yml event=workflow_dispatch
fi
[[ ! -L "$dest" ]] || die 'unsafe records destination'
mkdir -p "$dest"
for name in "$crate-$version.crate" "$crate.identity.json"; do
	[[ ! -e "$dest/$name" && ! -L "$dest/$name" ]] || die "$dest/$name exists; clean explicitly first"
done
runs="$(release_gh run list --repo "$CROWPRIMS_REPOSITORY" --workflow "$workflow" --branch "$tag" --limit 100 \
	--json databaseId,headSha,conclusion,event,attempt,createdAt \
	--jq "[.[] | select(.headSha == \"$commit\" and .conclusion == \"success\" and .event == \"$event\") | {id: .databaseId, attempt, createdAt}]")"
jq -e 'type == "array" and all(.[]; (.id | type) == "number")' <<<"$runs" >/dev/null || die 'unexpected run list'
run="${CROWPRIMS_CRATE_RUN_ID:-}"
if [[ -n "$run" ]]; then
	[[ "$run" =~ ^[1-9][0-9]*$ ]] || die 'invalid selected run'
	jq -e --argjson run "$run" 'any(.[]; .id == $run)' <<<"$runs" >/dev/null || die "selected run is not a successful $workflow run for this tag and commit"
else
	case "$(jq length <<<"$runs")" in
	0) die "no successful $workflow run for $tag at $commit" ;;
	1) run="$(jq -r '.[0].id' <<<"$runs")" ;;
	*)
		echo "error: several successful $workflow runs for $tag at $commit; set one:" >&2
		jq -r '.[] | "  CROWPRIMS_CRATE_RUN_ID=\(.id)  # attempt \(.attempt), created \(.createdAt)"' <<<"$runs" >&2
		exit 1
		;;
	esac
fi
release_gh api "repos/$CROWPRIMS_REPOSITORY/actions/runs/$run" >"$scratch/run.json"
attempt="$(jq -r .run_attempt "$scratch/run.json")"
[[ "$attempt" =~ ^[1-9][0-9]*$ ]] || die 'invalid run attempt'
jq -e --arg commit "$commit" --arg tag "$tag" --arg event "$event" --arg path ".github/workflows/$workflow" \
	'.status == "completed" and .conclusion == "success" and .event == $event and .head_sha == $commit and .head_branch == $tag and .path == $path' \
	"$scratch/run.json" >/dev/null || die 'workflow identity mismatch'
echo "[..] downloading $crate from $workflow run $run attempt $attempt ($tag at $commit)"
release_gh run download "$run" --repo "$CROWPRIMS_REPOSITORY" --name "crate-$crate" --dir "$scratch/download"
[[ "$(release_gh api "repos/$CROWPRIMS_REPOSITORY/actions/runs/$run" --jq .run_attempt)" == "$attempt" ]] || die 'run attempt changed during download'
[[ "$(cd "$scratch/download" && find . -mindepth 1 -print | LC_ALL=C sort | tr '\n' ' ')" == "./$crate-$version.crate ./$crate.identity.json " ]] ||
	die 'artifact holds other entries than the package and its record'
for name in "$crate-$version.crate" "$crate.identity.json"; do
	[[ -f "$scratch/download/$name" && ! -L "$scratch/download/$name" ]] || die 'unsafe artifact entry'
done
jq -e --arg run "$run" --arg attempt "$attempt" '.run_id == $run and .run_attempt == $attempt' \
	"$scratch/download/$crate.identity.json" >/dev/null || die 'record names another run or attempt'
"$python_bin" -I -B "$root/scripts/release-crate-record.py" check "$scratch/download/$crate.identity.json" "$scratch/download/$crate-$version.crate" \
	--tag "$tag" --object "$object" --commit "$commit" \
	--crate "$crate" --version "$version" --registry crates-io >"$scratch/digest" || die 'record does not match this release'
cp "$scratch/download/$crate-$version.crate" "$scratch/download/$crate.identity.json" "$dest/"
echo "[ok] fetched $crate $version verification from $workflow run $run attempt $attempt: sha256 $(cat "$scratch/digest")"
