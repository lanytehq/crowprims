#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for scripts/release-env.sh: reset names every per-release variable,
# and check refuses values that belong to another release (the stale-shell
# failures of a real ceremony), with a fake gh and a throwaway repository.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$scratch"' EXIT
fail() {
	echo "error: $*" >&2
	exit 1
}

# reset prints one unset line covering the per-release set, nothing else.
reset_line="$("$root/scripts/release-env.sh" reset)"
for name in CROWPRIMS_RELEASE_TAG CROWPRIMS_RELEASE_COMMIT CROWPRIMS_EXPECTED_TAG_OBJECT CROWPRIMS_EXPECTED_COMMIT \
	CROWPRIMS_RELEASE_ANCHOR_FILE CROWPRIMS_RELEASE_RECORD_FILE CROWPRIMS_RELEASE_RUN_ID CROWPRIMS_RELEASE_RUN_ATTEMPT \
	CROWPRIMS_CRATE_RUN_ID CROWPRIMS_RELEASE_LATEST CROWPRIMS_RELEASE_PRERELEASE; do
	grep -qw "$name" <<<"$reset_line" || fail "reset does not unset $name"
done
[[ "$reset_line" == unset\ * && "$(wc -l <<<"$reset_line" | tr -d ' ')" == 1 ]] || fail "reset is not a single unset line"
grep -Eq 'GPG|MINISIGN|TAGGER|DECERNOR|YAMLPRIMS_BIN|TOKEN' <<<"$reset_line" && fail 'reset touches long-lived configuration'
"$root/scripts/release-env.sh" bogus >/dev/null 2>&1 && fail 'unknown mode accepted'

repo="$scratch/repo"
mkdir -p "$repo/scripts" "$repo/config/release"
cp "$root/scripts/release-env.sh" "$root/scripts/release-gh.sh" "$root/scripts/release-common.sh" "$repo/scripts/"
cp "$root/config/release/release-definition.json" "$root/config/release/binary-platforms.txt" "$repo/config/release/"
printf '1.2.3\n' >"$repo/VERSION"
git -C "$repo" init -q -b main
git -C "$repo" -c user.name=t -c user.email=t@example.invalid add -A
git -C "$repo" -c user.name=t -c user.email=t@example.invalid commit -qm one
first="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" -c user.name=t -c user.email=t@example.invalid commit -qm two --allow-empty
head="$(git -C "$repo" rev-parse HEAD)"

mkdir -p "$scratch/bin"
# Fake gh: "<head_branch> <head_sha> <run_attempt>" per run id.
cat >"$scratch/bin/gh" <<SH
#!/usr/bin/env bash
for arg in "\$@"; do
	case "\$arg" in
	repos/lanytehq/crowprims/actions/runs/100) echo "v1.2.3 $head 2"; exit 0 ;;
	repos/lanytehq/crowprims/actions/runs/200) echo "v1.2.2 $head 1"; exit 0 ;;
	repos/lanytehq/crowprims/actions/runs/400) echo "v1.2.3 $first 1"; exit 0 ;;
	esac
done
echo 'HTTP 404' >&2
exit 1
SH
chmod +x "$scratch/bin/gh"

# Callers pass env options (-u NAME) first, then NAME=value assignments.
check() { (cd "$repo" && env "$@" PATH="$scratch/bin:$PATH" ./scripts/release-env.sh check) >"$scratch/out" 2>&1; }
passes() { check "$@" || { cat "$scratch/out" >&2; fail "refused: $*"; }; }
refused() {
	local pattern="$1"
	shift
	if check "$@"; then cat "$scratch/out" >&2; fail "accepted, expected: $pattern"; fi
	grep -qF -- "$pattern" "$scratch/out" || { cat "$scratch/out" >&2; fail "refusal did not mention: $pattern"; }
}
clean=(-u CROWPRIMS_RELEASE_COMMIT -u CROWPRIMS_EXPECTED_TAG_OBJECT -u CROWPRIMS_EXPECTED_COMMIT -u CROWPRIMS_RELEASE_ANCHOR_FILE
	-u CROWPRIMS_RELEASE_RECORD_FILE -u CROWPRIMS_RELEASE_RUN_ID -u CROWPRIMS_RELEASE_RUN_ATTEMPT -u CROWPRIMS_CRATE_RUN_ID
	-u CROWPRIMS_RELEASE_LATEST -u CROWPRIMS_RELEASE_PRERELEASE)

# The tag itself.
refused "is not a canonical vX.Y.Z tag" ${clean[@]+"${clean[@]}"} -u CROWPRIMS_RELEASE_TAG
refused "does not match VERSION (v1.2.3)" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.2
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3

# Before the tag: the release commit is HEAD; expected values cannot exist yet.
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_COMMIT="$head"
refused "CROWPRIMS_RELEASE_COMMIT=$first differs from HEAD (no local tag v1.2.3 yet) $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_COMMIT="$first"
refused "is not a full lowercase 40-hex commit" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_COMMIT="${head:0:12}"
refused "CROWPRIMS_EXPECTED_TAG_OBJECT=$first is set but v1.2.3 is not tagged yet" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_EXPECTED_TAG_OBJECT="$first"

# After the tag: the release commit is the tag's; expected values must be the tag's.
git -C "$repo" -c user.name=t -c user.email=t@example.invalid tag -a -m v1.2.3 v1.2.3 "$head"
object="$(git -C "$repo" rev-parse refs/tags/v1.2.3)"
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_COMMIT="$head" CROWPRIMS_EXPECTED_TAG_OBJECT="$object" CROWPRIMS_EXPECTED_COMMIT="$head"
refused "CROWPRIMS_EXPECTED_TAG_OBJECT=$first differs from local tag v1.2.3 ($object)" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_EXPECTED_TAG_OBJECT="$first"
refused "CROWPRIMS_EXPECTED_COMMIT=$first differs from local tag v1.2.3 ($head)" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_EXPECTED_COMMIT="$first"

# The anchor file: not yet recorded is fine; recorded must name this tag and object.
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/absent.anchor"
refused "is not an absolute path" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE=rel.anchor
printf 'tag=v1.2.2\nobject=%s\ncommit=%s\n' "$object" "$head" >"$scratch/old.anchor"
refused "is not a valid ceremony anchor for v1.2.3" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/old.anchor"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$head" >"$scratch/good.anchor"
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/good.anchor"
refused "differs from the recorded anchor ($object); unset it" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/good.anchor" CROWPRIMS_EXPECTED_TAG_OBJECT="$first"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$first" "$first" >"$scratch/moved.anchor"
refused "records commit $first, but local tag v1.2.3 is $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/moved.anchor"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$first" "$head" >"$scratch/otherobj.anchor"
refused "which is not an annotated tag v1.2.3 directly on $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/otherobj.anchor"
# Strict anchor validation: a tag-only or malformed anchor, a symlink and a
# directory are all refused, not accepted on a matching tag line.
printf 'tag=v1.2.3\n' >"$scratch/tagonly.anchor"
refused "is not a valid ceremony anchor for v1.2.3" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/tagonly.anchor"
ln -s "$scratch/good.anchor" "$scratch/link.anchor"
refused "exists but is not a regular file" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/link.anchor"
ln -s "$scratch/nowhere" "$scratch/broken.anchor"
refused "exists but is not a regular file" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/broken.anchor"
mkdir "$scratch/dir.anchor"
refused "exists but is not a regular file" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/dir.anchor"
# Before the tag, a recorded anchor must still name the release commit (HEAD).
git -C "$repo" tag -d v1.2.3 >/dev/null
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$first" >"$scratch/pretag.anchor"
refused "records commit $first, but HEAD (no local tag v1.2.3 yet) is $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/pretag.anchor"
# ... and its object must be a real annotated tag for that commit.
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' 1111111111111111111111111111111111111111 "$head" >"$scratch/bogus.anchor"
refused "records object 1111111111111111111111111111111111111111, which is not an annotated tag v1.2.3 directly on $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/bogus.anchor"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$head" "$head" >"$scratch/commitobj.anchor"
refused "which is not an annotated tag v1.2.3 directly on $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/commitobj.anchor"
# An annotated tag with another embedded name, or a tag of a tag, is refused.
git -C "$repo" -c user.name=t -c user.email=t@example.invalid tag -a -m other other-name "$head"
other_object="$(git -C "$repo" rev-parse refs/tags/other-name)"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$other_object" "$head" >"$scratch/othername.anchor"
refused "which is not an annotated tag v1.2.3 directly on $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/othername.anchor"
git -C "$repo" -c user.name=t -c user.email=t@example.invalid tag -a -m nested v1.2.3-nested "$other_object"
nested_object="$(git -C "$repo" rev-parse refs/tags/v1.2.3-nested)"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$nested_object" "$head" >"$scratch/nested.anchor"
refused "which is not an annotated tag v1.2.3 directly on $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/nested.anchor"
git -C "$repo" tag -d other-name v1.2.3-nested >/dev/null
# A genuine v1.2.3 tag object that is not the current local tag is refused.
git -C "$repo" -c user.name=t -c user.email=t@example.invalid tag -a -m v1.2.3 v1.2.3 "$head"
first_tag_object="$(git -C "$repo" rev-parse refs/tags/v1.2.3)"
git -C "$repo" -c user.name=t -c user.email=t@example.invalid tag -f -a -m v1.2.3-again v1.2.3 "$head" >/dev/null
current_tag_object="$(git -C "$repo" rev-parse refs/tags/v1.2.3)"
[[ "$first_tag_object" != "$current_tag_object" ]]
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$first_tag_object" "$head" >"$scratch/replaced.anchor"
refused "local tag v1.2.3 is $current_tag_object -> $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/replaced.anchor"
git -C "$repo" tag -d v1.2.3 >/dev/null
# A lightweight local tag is not a release tag.
git -C "$repo" tag v1.2.3 "$head"
refused "local tag v1.2.3 is a lightweight tag" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/good.anchor"
git -C "$repo" tag -d v1.2.3 >/dev/null
# The deleted tag's object is still in the repository: a recorded anchor for
# it is accepted before the local tag is restored.
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/good.anchor"
git -C "$repo" -c user.name=t -c user.email=t@example.invalid tag -a -m v1.2.3 v1.2.3 "$head"
object="$(git -C "$repo" rev-parse refs/tags/v1.2.3)"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$head" >"$scratch/good.anchor"
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/good.anchor"

# Selected runs must be runs for this tag.
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=100
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=100 CROWPRIMS_RELEASE_RUN_ATTEMPT=2
refused "CROWPRIMS_RELEASE_RUN_ATTEMPT='3' is not an attempt of run 100 (latest 2)" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=100 CROWPRIMS_RELEASE_RUN_ATTEMPT=3
refused "CROWPRIMS_RELEASE_RUN_ATTEMPT='18446744073709551617' is not an attempt of run 100" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=100 CROWPRIMS_RELEASE_RUN_ATTEMPT=18446744073709551617
refused "CROWPRIMS_RELEASE_RUN_ATTEMPT='9223372036854775809' is not an attempt of run 100" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=100 CROWPRIMS_RELEASE_RUN_ATTEMPT=9223372036854775809
refused "CROWPRIMS_RELEASE_RUN_ATTEMPT='x' is not an attempt of run 100" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=100 CROWPRIMS_RELEASE_RUN_ATTEMPT=x
refused "CROWPRIMS_RELEASE_RUN_ID=400 ran at $first, but local tag v1.2.3 is $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=400
refused "CROWPRIMS_RELEASE_RUN_ID=200 is a run for 'v1.2.2', not v1.2.3" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=200
refused "could not be looked up on GitHub (offline, or not a crowprims run)" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=300
refused "is not a workflow run id" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ID=abc
refused "CROWPRIMS_RELEASE_RUN_ATTEMPT is set without CROWPRIMS_RELEASE_RUN_ID" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RUN_ATTEMPT=1
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_CRATE_RUN_ID=100
refused "CROWPRIMS_CRATE_RUN_ID=200 is a run for 'v1.2.2', not v1.2.3" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_CRATE_RUN_ID=200
refused "is not a workflow run id" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_CRATE_RUN_ID=abc

# Release intent booleans and pre-publication record path hygiene.
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_LATEST=true CROWPRIMS_RELEASE_PRERELEASE=false
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_LATEST=false CROWPRIMS_RELEASE_PRERELEASE=false
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_LATEST=false CROWPRIMS_RELEASE_PRERELEASE=true
refused "CROWPRIMS_RELEASE_LATEST='1' must be true or false" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_LATEST=1
refused "CROWPRIMS_RELEASE_LATEST='' must be true or false" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_LATEST=
refused "CROWPRIMS_RELEASE_PRERELEASE='yes' must be true or false" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_PRERELEASE=yes
refused "CROWPRIMS_RELEASE_PRERELEASE='' must be true or false" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_PRERELEASE=
refused "a prerelease cannot be marked latest" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_LATEST=true CROWPRIMS_RELEASE_PRERELEASE=true

# Raw unresolved macOS /tmp or /var/folders mktemp paths work, while symlinked
# immediate parents or symlinks routing into the repository are refused.
raw_rec_dir="$(mktemp -d)"
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$raw_rec_dir/absent.record"
ln -s "$raw_rec_dir" "$scratch/parent-link"
refused "parent is not a real directory" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/parent-link/absent.record"
mkdir -p "$repo/inside-dir"
ln -s "$repo/inside-dir" "$scratch/into-repo-link"
refused "parent is not a real directory" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/into-repo-link/absent.record"
rm -rf "$raw_rec_dir" "$repo/inside-dir" "$scratch/parent-link" "$scratch/into-repo-link"

passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/absent.record"
refused "is not an absolute path" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE=rel.record
refused "must live outside the checkout" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$repo/inside.record"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\nsignatures=verified\nasset=%064d 10 NOTICE\n' "$object" "$head" 0 >"$scratch/good.record"
passes ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/good.record"
ln -s "$scratch/good.record" "$scratch/link.record"
refused "exists but is not a regular file" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/link.record"
mkdir "$scratch/dir.record"
refused "exists but is not a regular file" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/dir.record"
printf 'tag=v1.2.2\nobject=%s\ncommit=%s\nsignatures=verified\nasset=%064d 10 NOTICE\n' "$object" "$head" 0 >"$scratch/old.record"
refused "records v1.2.2, not v1.2.3" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/old.record"
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\nsignatures=verified\nasset=%064d 10 NOTICE\n' "$object" "$first" 0 >"$scratch/moved.record"
refused "records commit $first, but local tag v1.2.3 is $head" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/moved.record"
printf 'tag=v1.2.3\n' >"$scratch/malformed.record"
refused "is malformed" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_RECORD_FILE="$scratch/malformed.record"

# Every problem is reported, not only the first.
refused "3 problem(s) for v1.2.3" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=v1.2.3 CROWPRIMS_RELEASE_COMMIT="$first" \
	CROWPRIMS_EXPECTED_TAG_OBJECT="$first" CROWPRIMS_RELEASE_RUN_ID=200
# Only the vX.Y.Z namespace is a release tag here.
refused "is not a canonical vX.Y.Z tag" ${clean[@]+"${clean[@]}"} CROWPRIMS_RELEASE_TAG=spec-v1.4
echo '[ok] per-release environment reset and check controls'
