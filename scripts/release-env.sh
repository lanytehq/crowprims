#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Per-release environment hygiene for the signing shell.
#
#   release-env.sh reset   print `unset ...` for every per-release variable;
#                          run as: eval "$(make -s release-env-reset)"
#                          (a make target cannot change the calling shell)
#   release-env.sh check   refuse any per-release value that does not belong
#                          to CROWPRIMS_RELEASE_TAG, naming the variable, the
#                          value and what it should be
#
# Long-lived configuration (keys, tagger, GPG home, checker and reader
# binaries, token file) is not per-release and is neither reset nor checked.
set -euo pipefail

per_release=(
	CROWPRIMS_RELEASE_TAG
	CROWPRIMS_RELEASE_COMMIT
	CROWPRIMS_EXPECTED_TAG_OBJECT
	CROWPRIMS_EXPECTED_COMMIT
	CROWPRIMS_RELEASE_ANCHOR_FILE
	CROWPRIMS_RELEASE_RECORD_FILE
	CROWPRIMS_RELEASE_RUN_ID
	CROWPRIMS_RELEASE_RUN_ATTEMPT
	CROWPRIMS_CRATE_RUN_ID
	CROWPRIMS_RELEASE_LATEST
	CROWPRIMS_RELEASE_PRERELEASE
)

mode="${1:-}"
case "$mode" in
reset)
	printf 'unset'
	printf ' %s' ${per_release[@]+"${per_release[@]}"}
	printf '\n'
	exit 0
	;;
check) ;;
*)
	echo 'usage: release-env.sh check|reset' >&2
	exit 2
	;;
esac

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
# shellcheck source=scripts/release-common.sh
source "$root/scripts/release-common.sh"

problems=0
problem() {
	echo "error: $*" >&2
	problems=$((problems + 1))
}
ok() { echo "[ok] $*"; }

tag="${CROWPRIMS_RELEASE_TAG:-}"
if [[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
	want="v$(tr -d '\r\n' <VERSION)"
	if [[ "$tag" == "$want" ]]; then
		ok "CROWPRIMS_RELEASE_TAG=$tag matches VERSION"
	else
		problem "CROWPRIMS_RELEASE_TAG=$tag does not match VERSION ($want)"
	fi
else
	problem "CROWPRIMS_RELEASE_TAG='$tag' is not a canonical vX.Y.Z tag"
	echo "release-env: $problems problem(s); start from: eval \"\$(make -s release-env-reset)\"" >&2
	exit 1
fi

# The commit this release tags: the local tag's once it exists, else HEAD.
tag_object="$(git rev-parse --verify --quiet "refs/tags/$tag" || true)"
if [[ -n "$tag_object" ]]; then
	tag_commit="$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}")"
	release_commit="$tag_commit"
	where="local tag $tag"
else
	tag_commit=""
	release_commit="$(git rev-parse HEAD)"
	where="HEAD (no local tag $tag yet)"
fi

if [[ -n "${CROWPRIMS_RELEASE_COMMIT+x}" ]]; then
	if [[ ! "$CROWPRIMS_RELEASE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
		problem "CROWPRIMS_RELEASE_COMMIT='$CROWPRIMS_RELEASE_COMMIT' is not a full lowercase 40-hex commit"
	elif [[ "$CROWPRIMS_RELEASE_COMMIT" != "$release_commit" ]]; then
		problem "CROWPRIMS_RELEASE_COMMIT=$CROWPRIMS_RELEASE_COMMIT differs from $where $release_commit"
	else
		ok "CROWPRIMS_RELEASE_COMMIT matches $where"
	fi
fi

# The strict loader from release-common.sh, run in a child shell so it cannot
# change this shell's expected values.
# shellcheck disable=SC2016 # Expands in the child shell.
anchor_loader='set -euo pipefail
source "$1/scripts/release-common.sh"
load_ceremony_anchor
printf "%s %s\n" "$CROWPRIMS_EXPECTED_TAG_OBJECT" "$CROWPRIMS_EXPECTED_COMMIT"'
anchor_object="" anchor_commit=""
if [[ -n "${CROWPRIMS_RELEASE_ANCHOR_FILE+x}" ]]; then
	anchor="$CROWPRIMS_RELEASE_ANCHOR_FILE"
	if [[ "$anchor" != /* ]]; then
		problem "CROWPRIMS_RELEASE_ANCHOR_FILE='$anchor' is not an absolute path"
	elif [[ -L "$anchor" || (-e "$anchor" && ! -f "$anchor") ]]; then
		problem "CROWPRIMS_RELEASE_ANCHOR_FILE=$anchor exists but is not a regular file"
	elif [[ ! -e "$anchor" ]]; then
		ok "CROWPRIMS_RELEASE_ANCHOR_FILE=$anchor is not recorded yet"
	elif anchor_err="$(mktemp)" && ! loaded="$(env -u CROWPRIMS_EXPECTED_TAG_OBJECT -u CROWPRIMS_EXPECTED_COMMIT \
		bash -c "$anchor_loader" bash "$root" 2>"$anchor_err")"; then
		problem "CROWPRIMS_RELEASE_ANCHOR_FILE=$anchor is not a valid ceremony anchor for $tag: $(tr '\n' ' ' <"$anchor_err")"
	else
		read -r anchor_object anchor_commit <<<"$loaded"
		if [[ "$anchor_commit" != "$release_commit" ]]; then
			problem "CROWPRIMS_RELEASE_ANCHOR_FILE=$anchor records commit $anchor_commit, but $where is $release_commit"
		elif [[ "$(git cat-file -t "$anchor_object" 2>/dev/null)" != tag ||
			"$(git cat-file tag "$anchor_object" | sed -n 's/^object //p' | head -1)" != "$anchor_commit" ||
			"$(git cat-file tag "$anchor_object" | sed -n 's/^type //p' | head -1)" != commit ||
			"$(git cat-file tag "$anchor_object" | sed -n 's/^tag //p' | head -1)" != "$tag" ]]; then
			# The recorded object must be an annotated tag named $tag whose
			# direct target is the commit (not another tag, not another name).
			problem "CROWPRIMS_RELEASE_ANCHOR_FILE=$anchor records object $anchor_object, which is not an annotated tag $tag directly on $anchor_commit in this repository (fetch the tag or re-record)"
		elif [[ -n "$tag_object" && "$(git cat-file -t "$tag_object")" != tag ]]; then
			problem "local tag $tag is a lightweight tag ($tag_object); release tags are annotated"
		elif [[ -n "$tag_object" && "$anchor_object" != "$tag_object" ]]; then
			problem "CROWPRIMS_RELEASE_ANCHOR_FILE=$anchor records $anchor_object -> $anchor_commit, local tag $tag is $tag_object -> $tag_commit"
		else
			ok "CROWPRIMS_RELEASE_ANCHOR_FILE records $tag"
		fi
	fi
	rm -f "${anchor_err:-}"
fi

check_expected() {
	local name="$1" value="$2" local_value="$3" anchor_value="$4"
	[[ -n "$value" ]] || return 0
	if [[ -n "$anchor_value" && "$value" != "$anchor_value" ]]; then
		problem "$name=$value differs from the recorded anchor ($anchor_value); unset it"
	elif [[ -n "$anchor_value" ]]; then
		ok "$name matches the recorded anchor (no longer needed: unset it)"
	elif [[ -z "$tag_object" ]]; then
		problem "$name=$value is set but $tag is not tagged yet; it belongs to another release"
	elif [[ "$value" != "$local_value" ]]; then
		problem "$name=$value differs from local tag $tag ($local_value)"
	else
		ok "$name matches local tag $tag"
	fi
}
check_expected CROWPRIMS_EXPECTED_TAG_OBJECT "${CROWPRIMS_EXPECTED_TAG_OBJECT:-}" "$tag_object" "$anchor_object"
check_expected CROWPRIMS_EXPECTED_COMMIT "${CROWPRIMS_EXPECTED_COMMIT:-}" "$tag_commit" "$anchor_commit"

if [[ -n "${CROWPRIMS_RELEASE_PRERELEASE+x}" || -n "${CROWPRIMS_RELEASE_LATEST+x}" ]]; then
	intent_err="$(mktemp)"
	if intent_out="$(release_intent 2>"$intent_err")"; then
		read -r want_pre want_lat <<<"$intent_out"
		ok "release intent prerelease=$want_pre latest=$want_lat"
	else
		problem "$(sed 's/^error: //' "$intent_err" | tr '\n' ' ')"
	fi
	rm -f "$intent_err"
fi

if [[ -n "${CROWPRIMS_RELEASE_RECORD_FILE+x}" ]]; then
	record_raw="$CROWPRIMS_RELEASE_RECORD_FILE"
	record_err="$(mktemp)"
	if [[ "$record_raw" != /* ]]; then
		problem "CROWPRIMS_RELEASE_RECORD_FILE='$record_raw' is not an absolute path"
	elif ! record_checked="$(CROWPRIMS_RELEASE_TAG="$tag" release_record_path "$root/dist/release" 2>"$record_err")"; then
		problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_raw is invalid: $(sed 's/^error: //' "$record_err" | tr '\n' ' ')"
	elif [[ -L "$record_checked" || (-e "$record_checked" && ! -f "$record_checked") ]]; then
		problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked exists but is not a regular file"
	elif [[ ! -e "$record_checked" ]]; then
		ok "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked is not recorded yet"
	else
		rec_tag="$(release_record_field "$record_checked" tag 2>/dev/null || true)"
		rec_obj="$(release_record_field "$record_checked" object 2>/dev/null || true)"
		rec_commit="$(release_record_field "$record_checked" commit 2>/dev/null || true)"
		rec_sigs="$(release_record_field "$record_checked" signatures 2>/dev/null || true)"
		if [[ -z "$rec_tag" || ! "$rec_obj" =~ ^[0-9a-f]{40}$ || ! "$rec_commit" =~ ^[0-9a-f]{40}$ || "$rec_sigs" != verified ]] ||
			! grep -q '^asset=[0-9a-f]\{64\} [0-9][0-9]* [^/ ]\{1,\}$' "$record_checked"; then
			problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked is malformed"
		elif [[ "$rec_tag" != "$tag" ]]; then
			problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked records $rec_tag, not $tag"
		elif [[ "$rec_commit" != "$release_commit" ]]; then
			problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked records commit $rec_commit, but $where is $release_commit"
		elif [[ -n "$anchor_object" && "$rec_obj" != "$anchor_object" ]]; then
			problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked records object $rec_obj, which differs from anchor ($anchor_object)"
		elif [[ -n "$tag_object" && "$rec_obj" != "$tag_object" ]]; then
			problem "CROWPRIMS_RELEASE_RECORD_FILE=$record_checked records object $rec_obj, local tag $tag is $tag_object"
		else
			ok "CROWPRIMS_RELEASE_RECORD_FILE records $tag"
		fi
	fi
	rm -f "$record_err"
fi

# A selected workflow run must be a run for this tag at the release commit.
check_run() {
	local name="$1" run="$2" attempt="${3:-}" info branch sha run_attempt
	[[ -n "$run" ]] || return 0
	if [[ ! "$run" =~ ^[1-9][0-9]*$ ]]; then
		problem "$name='$run' is not a workflow run id"
		return 0
	fi
	if ! info="$(release_gh api "repos/lanytehq/crowprims/actions/runs/$run" --jq '"\(.head_branch) \(.head_sha) \(.run_attempt)"' 2>/dev/null)"; then
		problem "$name=$run could not be looked up on GitHub (offline, or not a crowprims run)"
		return 0
	fi
	read -r branch sha run_attempt <<<"$info"
	if [[ "$branch" != "$tag" ]]; then
		problem "$name=$run is a run for '$branch', not $tag"
	elif [[ "$sha" != "$release_commit" ]]; then
		problem "$name=$run ran at $sha, but $where is $release_commit"
	# Attempts are small; bounding the digits keeps the arithmetic exact.
	elif [[ -n "$attempt" && ! ("$attempt" =~ ^[1-9][0-9]{0,8}$ && "$run_attempt" =~ ^[1-9][0-9]{0,8}$ && "$attempt" -le "$run_attempt") ]]; then
		problem "CROWPRIMS_RELEASE_RUN_ATTEMPT='$attempt' is not an attempt of run $run (latest $run_attempt)"
	else
		ok "$name=$run is a run for $tag at $release_commit"
	fi
}
if [[ -n "${CROWPRIMS_RELEASE_RUN_ATTEMPT:-}" && -z "${CROWPRIMS_RELEASE_RUN_ID:-}" ]]; then
	problem "CROWPRIMS_RELEASE_RUN_ATTEMPT is set without CROWPRIMS_RELEASE_RUN_ID"
fi
check_run CROWPRIMS_RELEASE_RUN_ID "${CROWPRIMS_RELEASE_RUN_ID:-}" "${CROWPRIMS_RELEASE_RUN_ATTEMPT:-}"
check_run CROWPRIMS_CRATE_RUN_ID "${CROWPRIMS_CRATE_RUN_ID:-}"

if ((problems > 0)); then
	echo "release-env: $problems problem(s) for $tag; reset with: eval \"\$(make -s release-env-reset)\"" >&2
	exit 1
fi
echo "[ok] per-release environment belongs to $tag"
