#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Shared release asset and repository invariants.

set -euo pipefail

# shellcheck source=scripts/release-gh.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-gh.sh"

CROWPRIMS_REPOSITORY="lanytehq/crowprims"

release_repo_root() {
    (cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
}

release_version() {
    local repo_path
    repo_path="$(release_repo_root)"
    local version
    version="$(cat "$repo_path/VERSION")"
    if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        echo "error: VERSION must contain one stable semantic version" >&2
        return 1
    fi
    printf '%s\n' "$version"
}

release_tag() {
    local tag="${1:-${CROWPRIMS_RELEASE_TAG:-}}"
    if [[ -z "$tag" ]]; then
        echo "error: CROWPRIMS_RELEASE_TAG is required" >&2
        return 1
    fi
    if [[ ! "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        echo "error: release tag must be canonical vX.Y.Z" >&2
        return 1
    fi
    printf '%s\n' "$tag"
}

# The release platform matrix, one line per command-line archive:
# "<artifact suffix> <rust target> <archive extension>". The tag workflow's
# build matrix must list the same rows (release-workflow-permissions.py).
release_platforms() {
    local file
    file="$(release_repo_root)/config/release/binary-platforms.txt"
    [[ -f "$file" && ! -L "$file" ]] || {
        echo 'error: config/release/binary-platforms.txt is required' >&2
        return 1
    }
    python3 -I - "$file" <<'PYTHON'
import re
import sys
rows = []
for line in open(sys.argv[1], encoding="utf-8").read().splitlines():
    if not line or line.startswith("#"):
        continue
    if not re.fullmatch(r"(linux|darwin|windows)-(amd64|arm64) [a-z0-9_]+-[a-z0-9_]+-[a-z0-9_-]+ (tar\.gz|zip)", line):
        sys.exit("error: malformed binary-platforms.txt line")
    suffix, _target, ext = line.split(" ")
    if (ext == "zip") != suffix.startswith("windows-") or suffix in [r[0] for r in rows]:
        sys.exit("error: malformed binary-platforms.txt line")
    rows.append((suffix, ext))
if not rows:
    sys.exit("error: binary-platforms.txt lists no platform")
for suffix, ext in rows:
    print(suffix, ext)
PYTHON
}

release_base_assets() {
    local version platforms suffix ext
    version="$(release_tag)"
    version="${version#v}"
    platforms="$(release_platforms)" || return 1
    printf '%s\n' LICENSE-APACHE LICENSE-MIT NOTICE "sbom-${version}.cdx.json" "crowprims-${version}-src.tar.gz"
    while read -r suffix ext; do
        printf 'crowprims-%s-%s.%s\n' "$version" "$suffix" "$ext"
    done <<<"$platforms"
}

# The source archive of a commit: git archive of the whole tree under a
# versioned prefix. The tag workflow builds it; the maintainer rebuilds it from
# the same commit and requires identical content.
release_source_archive() {
    local commit="$1" version="$2" output="$3"
    git -C "$(release_repo_root)" archive --format=tar.gz --prefix="crowprims-${version}/" \
        -o "$output" "$commit"
}

# The asset declaration (this file and binary-platforms.txt) is read from the
# working tree, so it must be byte-identical to the verified tagged commit's
# copy before any staged, signed, uploaded or published set is judged by it.
release_declaration_at_commit() {
    local commit="$1" repo_path path mode
    repo_path="$(release_repo_root)"
    for path in scripts/release-common.sh config/release/binary-platforms.txt; do
        mode="$(git -C "$repo_path" ls-tree "$commit" -- "$path" | awk '{print $1}')"
        if [[ "$mode" != 100644 && "$mode" != 100755 ]] || [[ ! -f "$repo_path/$path" || -L "$repo_path/$path" ]] ||
            ! git -C "$repo_path" cat-file blob "$commit:$path" | cmp -s - "$repo_path/$path"; then
            echo "error: release declaration $path differs from the tagged commit" >&2
            return 1
        fi
    done
}

release_signable_assets() {
    local tag
    tag="$(release_tag)"
    release_base_assets
    printf 'release-notes-%s.md\n' "$tag"
    printf '%s\n' expected-fingerprints.txt expected-fingerprints.ndjson crowprims-minisign.pub crowprims-release-signing-key.asc
}

release_checksummed_assets() {
    release_signable_assets
    printf '%s\n' SHA256SUMS SHA512SUMS
}

release_signed_without_keys_assets() {
    release_checksummed_assets
    # Both manifests carry both signatures: minisign and OpenPGP.
    printf '%s\n' SHA256SUMS.minisig SHA512SUMS.minisig SHA256SUMS.asc SHA512SUMS.asc
}

release_signed_assets() {
    release_signed_without_keys_assets
}

assert_exact_directory_inventory() (
    local directory="$1"
    local producer="$2"
    if [[ ! -d "$directory" || -L "$directory" ]]; then
        echo "error: release directory is absent or unsafe" >&2
        return 1
    fi

    local expected_file actual_file
    expected_file="$(mktemp "${TMPDIR:-/tmp}/crowprims-expected.XXXXXX")"
    actual_file="$(mktemp "${TMPDIR:-/tmp}/crowprims-actual.XXXXXX")"
    trap 'rm -f "$expected_file" "$actual_file"' EXIT

    "$producer" | LC_ALL=C sort >"$expected_file"
    find "$directory" -mindepth 1 -maxdepth 1 -print |
        while IFS= read -r entry; do basename "$entry"; done |
        LC_ALL=C sort >"$actual_file"

    if ! cmp -s "$expected_file" "$actual_file"; then
        echo "error: release directory inventory mismatch" >&2
        diff -u "$expected_file" "$actual_file" >&2 || true
        return 1
    fi
    while IFS= read -r name; do
        if [[ ! -f "$directory/$name" || ! -s "$directory/$name" || -L "$directory/$name" ]]; then
            echo "error: release asset is not a regular file: $name" >&2
            return 1
        fi
    done <"$expected_file"
)

assert_github_release_state() (
    local expected_assets_producer="$1" inventory_mode="${2:-exact}"
    local tag repo_path tag_commit
    tag="$(release_tag)"
    repo_path="$(release_repo_root)"
    tag_commit="$(git -C "$repo_path" rev-parse "refs/tags/${tag}^{}")"

    if [[ -n "${GH_REPO+x}" ]]; then
        echo "error: GH_REPO must be unset; repository authority is fixed" >&2
        return 1
    fi
    for command_name in gh jq; do
        command -v "$command_name" >/dev/null 2>&1 || {
            echo "error: required release command is unavailable" >&2
            return 1
        }
    done
    if [[ "$(release_gh repo view "$CROWPRIMS_REPOSITORY" \
        --json nameWithOwner --jq .nameWithOwner)" != "$CROWPRIMS_REPOSITORY" ]]; then
        echo "error: GitHub repository identity mismatch" >&2
        return 1
    fi

    local state expected actual
    state="$(mktemp "${TMPDIR:-/tmp}/crowprims-release-state.XXXXXX")"
    expected="$(mktemp "${TMPDIR:-/tmp}/crowprims-remote-expected.XXXXXX")"
    actual="$(mktemp "${TMPDIR:-/tmp}/crowprims-remote-actual.XXXXXX")"
    trap 'rm -f "$state" "$expected" "$actual"' EXIT
    release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" \
        --json tagName,targetCommitish,isDraft,assets >"$state"

    if [[ "$(jq -r .tagName "$state")" != "$tag" ||
    "$(jq -r .targetCommitish "$state")" != "$tag_commit" ||
    "$(jq -r .isDraft "$state")" != "true" ]]; then
        echo "error: GitHub release tag, target, or draft state mismatch" >&2
        return 1
    fi
    "$expected_assets_producer" | LC_ALL=C sort >"$expected"
    jq -r '.assets[].name' "$state" | LC_ALL=C sort >"$actual"
    python3 - "$expected" "$actual" "$inventory_mode" <<'PYTHON'
from pathlib import Path
import sys
expected = Path(sys.argv[1]).read_text().splitlines()
actual = Path(sys.argv[2]).read_text().splitlines()
mode = sys.argv[3]
if len(actual) != len(set(actual)) or mode not in ('exact', 'resume'):
    sys.exit('error: invalid remote inventory or validation mode')
if (mode == 'exact' and actual != expected) or (mode == 'resume' and not set(actual) <= set(expected)):
    sys.exit('error: remote draft asset inventory mismatch')
PYTHON
)

# Bind operator work to the staged annotated object and peeled commit.
require_published_anchor() {
    local directory="$1" anchor tag object commit
    tag="$(release_tag)"
    anchor="$directory.anchor"
    [[ -s "$anchor" && -f "$anchor" && ! -L "$anchor" ]] || {
        echo 'error: staged anchor missing' >&2
        return 1
    }
    [[ "$(awk -F= '$1=="tag" {print $2}' "$anchor")" == "$tag" ]] || {
        echo 'error: staged tag mismatch' >&2
        return 1
    }
    object="$(awk -F= '$1=="object" {print $2}' "$anchor")"
    commit="$(awk -F= '$1=="commit" {print $2}' "$anchor")"
    [[ "$object" =~ ^[0-9a-f]{40}$ && "$commit" =~ ^[0-9a-f]{40}$ ]] || {
        echo 'error: malformed staged identity anchor' >&2
        return 1
    }
    # The staged anchor is a working copy; the recorded ceremony anchor outside
    # the checkout is the authority, and every staged field must equal it.
    (
        load_ceremony_anchor || exit 2
        [[ "$object" == "$CROWPRIMS_EXPECTED_TAG_OBJECT" && "$commit" == "$CROWPRIMS_EXPECTED_COMMIT" ]] || {
            echo 'error: staged anchor differs from the recorded ceremony anchor' >&2
            exit 1
        }
    ) || return 1
    release_declaration_at_commit "$commit" || return 1
    CROWPRIMS_RELEASE_TAG="$tag" CROWPRIMS_EXPECTED_TAG_OBJECT="$object" CROWPRIMS_EXPECTED_COMMIT="$commit" \
        "$(release_repo_root)/scripts/release-verify-published-tag.sh"
}

# The original approved ceremony identity is required across separate release steps.
load_ceremony_anchor() {
    local anchor="${CROWPRIMS_RELEASE_ANCHOR_FILE:-}" identity canonical repo_path
    [[ "$anchor" == /* && -f "$anchor" && -s "$anchor" && ! -L "$anchor" ]] || {
        echo 'error: approved external ceremony anchor required' >&2
        return 1
    }
    canonical="$(cd "$(dirname "$anchor")" && pwd -P)/$(basename "$anchor")"
    repo_path="$(release_repo_root)"
    case "$canonical" in "$repo_path" | "$repo_path"/*)
        echo 'error: ceremony anchor must be outside trusted checkout' >&2
        return 1
        ;;
    esac
    identity="$(
        python3 - "$anchor" "$(release_tag)" <<'PYTHON'
from pathlib import Path
import re
import sys
entries = {}
for line in Path(sys.argv[1]).read_text().splitlines():
    key, sep, value = line.partition('=')
    if not sep or key in entries or key not in ('tag', 'object', 'commit', 'run', 'attempt'):
        sys.exit('error: malformed ceremony anchor')
    entries[key] = value
if entries.get('tag') != sys.argv[2] or any(not re.fullmatch('[0-9a-f]{40}', entries.get(key, '')) for key in ('object', 'commit')):
    sys.exit('error: ceremony tag/object/commit mismatch or missing')
print(entries['object'], entries['commit'])
PYTHON
    )" || return 1
    read -r CROWPRIMS_EXPECTED_TAG_OBJECT CROWPRIMS_EXPECTED_COMMIT <<<"$identity"
    export CROWPRIMS_EXPECTED_TAG_OBJECT CROWPRIMS_EXPECTED_COMMIT
}

# release_lock: serialize the local release operations for one tag (draft
# creation, upload, publication). The lock is a directory in the clone's common
# git directory, keyed by repository and tag and independent of any staging
# path, so every worktree of the clone and every staging directory contend for
# the same lock. It is held until release_unlock, which the caller runs on exit.
# A lock left behind by a crashed run names its owner and is removed by hand
# only after confirming no other operation runs. The lock is local: hosts (or
# separate clones) publishing one tag must coordinate outside this tooling
# (one publisher per tag).
release_lock_path() {
    local tag common
    tag="$(release_tag)" || return 1
    common="$(git -C "$(release_repo_root)" rev-parse --path-format=absolute --git-common-dir)" || {
        echo 'error: the release lock needs the repository git directory' >&2
        return 1
    }
    printf '%s/crowprims-release-locks/%s-%s\n' "$common" "${CROWPRIMS_REPOSITORY//\//-}" "$tag"
}

release_lock() {
    local tag lock
    tag="$(release_tag)" || return 1
    lock="$(release_lock_path)" || return 1
    mkdir -p "$(dirname "$lock")"
    if ! mkdir -m 700 "$lock" 2>/dev/null; then
        echo "error: another release operation for $tag holds $lock ($(cat "$lock/owner" 2>/dev/null || echo 'owner unknown')); one publisher per tag" >&2
        return 1
    fi
    printf 'pid=%s host=%s\n' "$$" "$(hostname 2>/dev/null || echo unknown)" >"$lock/owner"
    RELEASE_LOCK="$lock"
}

# release_lock_or_busy: take the lock or end the calling script with the busy
# outcome (exit 3), the same for every entry point that changes the release.
release_lock_or_busy() {
    local tag
    tag="$(release_tag)" || exit 2
    release_lock || {
        echo "outcome=busy cause=another release operation for $tag holds the lock" >&2
        exit 3
    }
}

release_unlock() {
    if [[ -n "${RELEASE_LOCK:-}" && -d "$RELEASE_LOCK" ]]; then
        rm -rf "$RELEASE_LOCK"
    fi
    RELEASE_LOCK=
}

# The pre-publication verification record, beside the staged directory: the
# anchored tag object and commit, the declaration blobs at that commit, the
# signature result, and every signed asset's SHA-256 and size. It is written
# once from the locally verified set; an existing record must be identical (a
# retry of the same verified set) and is never replaced. Remote draft bytes
# before publication and published bytes after it are judged against this
# record, never against a digest set rebuilt from what is published.
write_publication_record() (
    local directory="$1" record tag anchor object commit declaration scratch tmp inner
    record="$directory.record"
    anchor="$directory.anchor"
    tag="$(release_tag)"
    object="$(awk -F= '$1=="object" {print $2}' "$anchor")"
    commit="$(awk -F= '$1=="commit" {print $2}' "$anchor")"
    [[ "$object" =~ ^[0-9a-f]{40}$ && "$commit" =~ ^[0-9a-f]{40}$ ]] || {
        echo 'error: staged anchor required for the pre-publication record' >&2
        return 1
    }
    declaration="$(git -C "$(release_repo_root)" rev-parse "$commit:scripts/release-common.sh"):$(git -C "$(release_repo_root)" rev-parse "$commit:config/release/binary-platforms.txt")"
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-record.XXXXXX")"
    trap 'rm -rf "$scratch"' EXIT
    release_signed_assets | LC_ALL=C sort >"$scratch/names"
    python3 -I - "$directory" "$scratch/names" "$tag" "$object" "$commit" "$declaration" >"$scratch/record" <<'PYTHON'
import hashlib
import pathlib
import sys
directory, names, tag, object_id, commit, declaration = sys.argv[1:]
print(f"tag={tag}\nobject={object_id}\ncommit={commit}\ndeclaration={declaration}\nsignatures=verified")
for name in pathlib.Path(names).read_text().splitlines():
    path = pathlib.Path(directory) / name
    if path.is_symlink() or not path.is_file():
        sys.exit(f"error: release asset is not a regular file: {name}")
    data = path.read_bytes()
    print(f"asset={hashlib.sha256(data).hexdigest()} {len(data)} {name}")
PYTHON
    # Installed atomically and never replaced: the complete record is written to
    # a temporary file beside it and hard-linked into place, which fails if any
    # entry already holds the name, including one created by a concurrent writer
    # after this run started.
    # ln into an existing directory (or a symlink to one) succeeds by creating a
    # link inside it, so success counts only when the record path itself is a
    # regular file that is the temporary file; a link made inside a directory
    # is removed again.
    tmp="$(mktemp "$record.XXXXXX")"
    cat "$scratch/record" >"$tmp"
    if ln "$tmp" "$record" 2>/dev/null; then
        if [[ -f "$record" && ! -L "$record" && "$record" -ef "$tmp" ]]; then
            rm -f "$tmp"
            return 0
        fi
        inner="$record/$(basename "$tmp")"
        if [[ -e "$inner" && "$inner" -ef "$tmp" ]]; then
            rm -f "$inner"
        fi
    fi
    rm -f "$tmp"
    if [[ -f "$record" && ! -L "$record" ]] && cmp -s "$scratch/record" "$record"; then
        return 0
    fi
    echo 'error: an existing pre-publication record differs from the verified set; it is never replaced' >&2
    return 1
)

# release_record_field <record> <key>: one header field of a record.
release_record_field() {
    awk -F= -v key="$2" '$1==key {print substr($0, length(key) + 2); n++} END {exit n != 1}' "$1"
}

# release_record_compare <record> <directory>: the directory holds exactly the
# recorded assets, each with the recorded size and SHA-256.
release_record_compare() {
    python3 -I - "$1" "$2" <<'PYTHON'
import hashlib
import pathlib
import re
import sys
record, directory = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
if record.is_symlink() or not record.is_file():
    sys.exit("error: pre-publication record missing")
expected = {}
for line in record.read_text().splitlines():
    if line.startswith("asset="):
        match = re.fullmatch(r"asset=([0-9a-f]{64}) ([0-9]+) ([^/\s]+)", line)
        if not match or match.group(3) in expected:
            sys.exit("error: malformed pre-publication record")
        expected[match.group(3)] = (match.group(1), int(match.group(2)))
if not expected:
    sys.exit("error: malformed pre-publication record")
actual = sorted(p.name for p in directory.iterdir())
if actual != sorted(expected):
    sys.exit("error: asset set differs from the pre-publication record")
differ = []
for name, (digest, size) in sorted(expected.items()):
    path = directory / name
    if path.is_symlink() or not path.is_file():
        sys.exit(f"error: asset is not a regular file: {name}")
    data = path.read_bytes()
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        differ.append(name)
if differ:
    sys.exit("error: asset bytes differ from the pre-publication record: " + ", ".join(differ))
PYTHON
}

# The draft's own metadata, immediately before publication: still a draft, not
# a prerelease (the declared intent), and its notes equal to the release notes
# in the anchored tagged commit (docs/releases/<tag>.md), up to line endings
# and trailing newlines.
verify_draft_metadata() (
    local directory="$1" tag commit scratch
    tag="$(release_tag)"
    commit="$(awk -F= '$1=="commit" {print $2}' "$directory.anchor")"
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || {
        echo 'error: staged anchor required to judge the draft notes' >&2
        return 1
    }
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-draft.XXXXXX")"
    trap 'rm -rf "$scratch"' EXIT
    # Not the get-release-by-tag endpoint: it answers 404 for a draft.
    release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" \
        --json isDraft,isPrerelease,body >"$scratch/release.json"
    [[ "$(jq -r '.isDraft' "$scratch/release.json")" == true ]] || {
        echo "error: release $tag is not a draft" >&2
        return 1
    }
    [[ "$(jq -r '.isPrerelease' "$scratch/release.json")" == false ]] || {
        echo "error: draft $tag prerelease flag differs from the declared intent (false)" >&2
        return 1
    }
    git -C "$(release_repo_root)" cat-file blob "$commit:docs/releases/$tag.md" >"$scratch/notes"
    jq -j '.body // ""' "$scratch/release.json" >"$scratch/body"
    python3 -I - "$scratch/notes" "$scratch/body" <<'PYTHON' || {
import sys
def norm(path):
    return open(path, "rb").read().replace(b"\r\n", b"\n").rstrip(b"\n")
sys.exit(0 if norm(sys.argv[1]) == norm(sys.argv[2]) else 1)
PYTHON
        echo "error: draft $tag notes differ from docs/releases/$tag.md in the tagged commit" >&2
        return 1
    }
)

# The remote draft, immediately before publication: still a draft for the
# anchored commit, with exactly the recorded assets and bytes.
verify_remote_release_record() (
    local directory="$1" remote_dir
    remote_dir="$(mktemp -d)"
    trap 'rm -rf "$remote_dir"' EXIT
    assert_github_release_state release_signed_assets
    release_gh release download "$(release_tag)" --repo "$CROWPRIMS_REPOSITORY" --pattern '*' --dir "$remote_dir"
    release_record_compare "$directory.record" "$remote_dir"
)
