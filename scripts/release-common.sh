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

# Validate and render the machine-readable release declaration
# (config/release/release-definition.json + config/release/binary-platforms.txt).
# When an explicit commit argument is passed, both files are read as inert git
# blobs from that commit; inherited environment variables never select a commit.
release_definition_query() {
    local mode="$1" tag="${2:-}" commit="${3:-}" repo_path
    repo_path="$(release_repo_root)"
    python3 -I -B - "$repo_path" "$mode" "$tag" "$commit" <<'PYTHON'
import json
import pathlib
import re
import subprocess
import sys

repo_path, mode, tag, commit = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
root = pathlib.Path(repo_path)


def read_declared_text(rel_path: str) -> str:
    if commit:
        ls = subprocess.run(
            ["git", "-C", repo_path, "ls-tree", commit, "--", rel_path],
            capture_output=True,
            text=True,
            check=False,
        )
        parts = ls.stdout.split(" ", 1)
        if ls.returncode != 0 or not parts or parts[0] not in ("100644", "100755"):
            sys.exit(f"error: {rel_path} is required in tagged commit")
        blob = subprocess.run(
            ["git", "-C", repo_path, "cat-file", "blob", f"{commit}:{rel_path}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if blob.returncode != 0:
            sys.exit(f"error: {rel_path} could not be read from tagged commit")
        return blob.stdout
    path = root / rel_path
    if path.is_symlink() or not path.is_file():
        sys.exit(f"error: {rel_path} is required")
    return path.read_text(encoding="utf-8")


raw_def = read_declared_text("config/release/release-definition.json")
try:
    defn = json.loads(raw_def)
except ValueError:
    sys.exit("error: malformed config/release/release-definition.json")

EXPECTED_KEYS = {
    "schema_version",
    "profile",
    "repository",
    "expected_visibility",
    "tag_pattern",
    "companion_tags",
    "notes_path_template",
    "platforms_file",
    "base_assets",
    "platform_asset_template",
    "public_material_assets",
    "checksum_manifests",
    "manifest_signature_extensions",
}
if not isinstance(defn, dict) or set(defn.keys()) != EXPECTED_KEYS:
    sys.exit("error: config/release/release-definition.json must match closed schema v1")
if (
    defn.get("schema_version") != "1"
    or defn.get("profile") != "PDR-0010"
    or defn.get("repository") != "lanytehq/crowprims"
    or defn.get("expected_visibility") != "public"
    or defn.get("companion_tags") != []
    or defn.get("platforms_file") != "config/release/binary-platforms.txt"
    or not isinstance(defn.get("notes_path_template"), str)
    or not isinstance(defn.get("platform_asset_template"), str)
):
    sys.exit("error: invalid header fields in config/release/release-definition.json")

for list_key in ("base_assets", "public_material_assets", "checksum_manifests", "manifest_signature_extensions"):
    val = defn.get(list_key)
    if not isinstance(val, list) or not val or any(not isinstance(x, str) or not x for x in val):
        sys.exit(f"error: invalid {list_key} in config/release/release-definition.json")

raw_platforms = read_declared_text(defn["platforms_file"])
rows = []
for line in raw_platforms.splitlines():
    if not line or line.startswith("#"):
        continue
    if not re.fullmatch(
        r"(linux|darwin|windows)-(amd64|arm64) [a-z0-9_]+-[a-z0-9_]+-[a-z0-9_-]+ (tar\.gz|zip)",
        line,
    ):
        sys.exit("error: malformed binary-platforms.txt line")
    suffix, _target, ext = line.split(" ")
    if (ext == "zip") != suffix.startswith("windows-") or suffix in [r[0] for r in rows]:
        sys.exit("error: malformed binary-platforms.txt line")
    rows.append((suffix, ext))
if not rows:
    sys.exit("error: binary-platforms.txt lists no platform")

if mode == "validate":
    sys.exit(0)
if mode == "expected-visibility":
    print(defn["expected_visibility"])
    sys.exit(0)
if mode == "platforms":
    for suffix, ext in rows:
        print(suffix, ext)
    sys.exit(0)

if not tag or not re.fullmatch(defn["tag_pattern"], tag):
    sys.exit("error: release tag does not match config/release/release-definition.json tag_pattern")
version = tag[1:] if tag.startswith("v") else tag

if mode == "notes-path":
    notes_rel = defn["notes_path_template"].format(tag=tag, version=version)
    if "/" not in notes_rel or ".." in pathlib.PurePosixPath(notes_rel).parts or notes_rel.startswith("/"):
        sys.exit("error: invalid notes_path_template in config/release/release-definition.json")
    print(notes_rel)
    sys.exit(0)

base = [item.format(tag=tag, version=version) for item in defn["base_assets"]]
for suffix, ext in rows:
    base.append(defn["platform_asset_template"].format(tag=tag, version=version, platform=suffix, ext=ext))
public_mat = [item.format(tag=tag, version=version) for item in defn["public_material_assets"]]
manifests = [item.format(tag=tag, version=version) for item in defn["checksum_manifests"]]
sigs = [
    f"{m}.{sig_ext}"
    for sig_ext in defn["manifest_signature_extensions"]
    for m in manifests
]

all_names = base + public_mat + manifests + sigs
if len(all_names) != len(set(all_names)) or any("/" in n or n.startswith(".") for n in all_names):
    sys.exit("error: malformed or duplicate asset name in config/release/release-definition.json")

if mode == "base":
    out = base
elif mode == "signable":
    out = base + public_mat
elif mode == "checksummed":
    out = base + public_mat + manifests
elif mode == "signed":
    out = all_names
else:
    sys.exit(f"error: unknown declaration query mode: {mode}")

for item in out:
    print(item)
PYTHON
}

# The release platform matrix, one line per command-line archive:
# "<artifact suffix> <rust target> <archive extension>". The tag workflow's
# build matrix must list the same rows (release-workflow-permissions.py).
release_platforms() {
    release_definition_query platforms
}

release_base_assets() {
    local tag
    tag="$(release_tag)" || return 1
    release_definition_query base "$tag"
}

# The source archive of a commit: git archive of the whole tree under a
# versioned prefix. The tag workflow builds it; the maintainer rebuilds it from
# the same commit and requires identical content.
release_source_archive() {
    local commit="$1" version="$2" output="$3"
    git -C "$(release_repo_root)" archive --format=tar.gz --prefix="crowprims-${version}/" \
        -o "$output" "$commit"
}

# The committed release declaration lives strictly in data files
# (config/release/release-definition.json and config/release/binary-platforms.txt),
# NOT in executable ceremony scripts. Both files must exist as regular files in
# the verified tagged commit, validate against the closed schema, and equal the
# working-tree copies before any staged, signed, uploaded or published set is
# judged by them. Fixing a ceremony script bug on main therefore never forces
# abandoning an already-signed tag.
release_declaration_at_commit() {
    local commit="$1" repo_path path mode
    repo_path="$(release_repo_root)"
    for path in config/release/release-definition.json config/release/binary-platforms.txt; do
        mode="$(git -C "$repo_path" ls-tree "$commit" -- "$path" | awk '{print $1}')"
        if [[ "$mode" != 100644 && "$mode" != 100755 ]] || [[ ! -f "$repo_path/$path" || -L "$repo_path/$path" ]] ||
            ! git -C "$repo_path" cat-file blob "$commit:$path" | cmp -s - "$repo_path/$path"; then
            echo "error: release declaration $path differs from the tagged commit" >&2
            return 1
        fi
    done
    release_definition_query validate "" "$commit"
}

release_signable_assets() {
    local tag
    tag="$(release_tag)" || return 1
    release_definition_query signable "$tag"
}

release_checksummed_assets() {
    local tag
    tag="$(release_tag)" || return 1
    release_definition_query checksummed "$tag"
}

release_signed_without_keys_assets() {
    local tag
    tag="$(release_tag)" || return 1
    release_definition_query signed "$tag"
}

release_signed_assets() {
    release_signed_without_keys_assets
}

# Explicit boolean publication intent: defaults when unset to latest=true,
# prerelease=false (maintainer-approved; empty values when set are refused).
# Rejects non-boolean values and the invalid latest=true + prerelease=true pair.
# Prints "<prerelease> <latest>".
release_intent() {
    local prerelease="${CROWPRIMS_RELEASE_PRERELEASE-false}"
    local latest="${CROWPRIMS_RELEASE_LATEST-true}"
    if [[ "$prerelease" != true && "$prerelease" != false ]]; then
        echo "error: CROWPRIMS_RELEASE_PRERELEASE='$prerelease' must be true or false" >&2
        return 1
    fi
    if [[ "$latest" != true && "$latest" != false ]]; then
        echo "error: CROWPRIMS_RELEASE_LATEST='$latest' must be true or false" >&2
        return 1
    fi
    if [[ "$prerelease" == true && "$latest" == true ]]; then
        echo "error: a prerelease cannot be marked latest (CROWPRIMS_RELEASE_PRERELEASE=true and CROWPRIMS_RELEASE_LATEST=true)" >&2
        return 1
    fi
    printf '%s %s\n' "$prerelease" "$latest"
}

# Resolve and validate the external pre-publication verification record path.
# Order of precedence:
#   1. CROWPRIMS_RELEASE_RECORD_FILE (explicit absolute path)
#   2. $CROWPRIMS_RELEASE_EVIDENCE_ROOT/<tag>/release.record (when evidence root is set)
#   3. <directory>.record (only when <directory> itself resolves outside the repository)
# Ancestor symlinks (such as macOS /tmp -> private/tmp and /var -> private/var)
# are permitted, matching tag_message_file, provided the immediate parent
# directory (and evidence root) is a real non-symlink directory and the fully
# resolved path lives outside the repository, git common dir, and all worktrees.
release_record_path() {
    local directory="${1:-dist/release}" tag repo_path candidate evidence_root=""
    tag="$(release_tag)" || return 1
    repo_path="$(release_repo_root)"
    if [[ -n "${CROWPRIMS_RELEASE_RECORD_FILE+x}" ]]; then
        candidate="$CROWPRIMS_RELEASE_RECORD_FILE"
        [[ -n "$candidate" && "$candidate" == /* ]] || {
            echo "error: CROWPRIMS_RELEASE_RECORD_FILE must be an absolute path" >&2
            return 1
        }
    elif [[ -n "${CROWPRIMS_RELEASE_EVIDENCE_ROOT:-}" ]]; then
        evidence_root="${CROWPRIMS_RELEASE_EVIDENCE_ROOT%/}"
        [[ -n "$evidence_root" && "$evidence_root" == /* ]] || {
            echo "error: CROWPRIMS_RELEASE_EVIDENCE_ROOT must be an absolute path" >&2
            return 1
        }
        candidate="$evidence_root/$tag/release.record"
    else
        candidate="$directory.record"
    fi
    python3 -I -B - "$repo_path" "$candidate" "$evidence_root" <<'PYTHON'
import os
import pathlib
import subprocess
import sys

repo_path, raw_candidate, raw_evidence_root = sys.argv[1], sys.argv[2], sys.argv[3]
if "\n" in raw_candidate or "\r" in raw_candidate or "\n" in raw_evidence_root or "\r" in raw_evidence_root:
    sys.exit("error: pre-publication record path contains control characters")

candidate = pathlib.Path(raw_candidate)
if not candidate.is_absolute():
    candidate = pathlib.Path(os.getcwd()) / candidate

# Normalize lexical "." and ".." without resolving a symlink at the final leaf
# (write_publication_record tests and rejects a symlink or directory at leaf).
norm = pathlib.Path(os.path.normpath(str(candidate)))
parent = norm.parent

common = subprocess.run(
    ["git", "-C", repo_path, "rev-parse", "--path-format=absolute", "--git-common-dir"],
    capture_output=True,
    text=True,
    check=True,
).stdout.strip()
wt_out = subprocess.run(
    ["git", "--git-dir", common, "worktree", "list", "--porcelain"],
    capture_output=True,
    text=True,
    check=True,
).stdout

roots = [
    pathlib.Path(os.path.realpath(repo_path)),
    pathlib.Path(os.path.normpath(repo_path)),
    pathlib.Path(os.path.realpath(common)),
]
for line in wt_out.splitlines():
    if line.startswith("worktree "):
        wt = line[len("worktree "):]
        if os.path.exists(wt):
            roots.append(pathlib.Path(os.path.realpath(wt)))
            roots.append(pathlib.Path(os.path.normpath(wt)))

def ensure_outside_checkout(*paths):
    for check_path in paths:
        folded_target = str(check_path).casefold()
        for r in roots:
            rf = str(r).casefold().rstrip("/")
            if folded_target == rf or folded_target.startswith(rf + "/"):
                sys.exit(
                    "error: pre-publication record must live outside the checkout "
                    "(set CROWPRIMS_RELEASE_RECORD_FILE or CROWPRIMS_RELEASE_EVIDENCE_ROOT)"
                )

ensure_outside_checkout(norm)

if raw_evidence_root:
    ev_root = pathlib.Path(os.path.normpath(raw_evidence_root))
    ensure_outside_checkout(ev_root)
    if os.path.islink(ev_root):
        sys.exit(f"error: CROWPRIMS_RELEASE_EVIDENCE_ROOT must not be a symlink: {ev_root}")
    ensure_outside_checkout(pathlib.Path(os.path.realpath(str(ev_root.parent))) / ev_root.name)
    if not os.path.lexists(ev_root):
        ev_parent = ev_root.parent
        if not os.path.isdir(ev_parent):
            sys.exit(f"error: evidence root parent directory does not exist: {ev_parent}")
        os.mkdir(ev_root, 0o700)
    elif not os.path.isdir(ev_root):
        sys.exit(f"error: CROWPRIMS_RELEASE_EVIDENCE_ROOT is not a directory: {ev_root}")
    if not os.path.lexists(parent):
        os.mkdir(parent, 0o700)

if not os.path.lexists(parent):
    sys.exit(f"error: pre-publication record parent directory does not exist: {parent}")
if os.path.islink(parent) or not os.path.isdir(parent):
    sys.exit(f"error: pre-publication record parent is not a real directory: {parent}")

real_parent = pathlib.Path(os.path.realpath(parent))
final_path = real_parent / norm.name
ensure_outside_checkout(final_path, norm)

print(str(norm))
PYTHON
}

# Verify the GitHub repository matches the declared visibility before publishing
# an immutable release: on GitHub Free/Pro/Team plans, Sigstore release
# attestations (release_gh release verify) are minted only when a release is
# published on a public repository. When a staging directory is supplied, binds
# the declaration check to its verified anchored commit.
verify_repository_public_visibility() {
    local directory="${1:-}" commit="" expected info
    if [[ -n "$directory" ]]; then
        commit="$(awk -F= '$1=="commit" {print $2}' "$directory.anchor" 2>/dev/null || true)"
        [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || {
            echo 'error: staged anchor required to verify repository visibility' >&2
            return 1
        }
        release_declaration_at_commit "$commit" || return 1
    fi
    expected="$(release_definition_query expected-visibility "" "$commit")" || return 1
    [[ "$expected" == "public" ]] || {
        echo "error: expected_visibility must be public (got '$expected')" >&2
        return 1
    }
    info="$(release_gh api "repos/$CROWPRIMS_REPOSITORY" 2>/dev/null)" || {
        echo "error: could not read repository visibility for $CROWPRIMS_REPOSITORY" >&2
        return 1
    }
    jq -e '.private == false and (.visibility == null or .visibility == "public")' >/dev/null <<<"$info" || {
        echo "error: repository $CROWPRIMS_REPOSITORY is not public; flip visibility to public before publishing an immutable release" >&2
        return 1
    }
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
    python3 -I -B - "$expected" "$actual" "$inventory_mode" <<'PYTHON'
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
        python3 -I -B - "$anchor" "$(release_tag)" <<'PYTHON'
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

# The pre-publication verification record, stored outside the checkout: the
# anchored tag object and commit, the committed declaration blob hashes at that
# commit, the normalized tagged release-notes SHA-256, the explicit boolean
# prerelease and latest intent, the signature result, and every signed asset's
# SHA-256 and size. It is written once from the locally verified set; an
# existing record must be identical (a retry of the same verified set) and is
# never replaced. Remote draft bytes before publication and published bytes
# after it are judged against this record, never against a digest set rebuilt
# from what is published.
write_publication_record() (
    local directory="$1" record tag anchor object commit declaration notes_rel intent prerelease latest scratch tmp inner
    record="$(release_record_path "$directory")" || return 1
    anchor="$directory.anchor"
    tag="$(release_tag)"
    intent="$(release_intent)" || return 1
    read -r prerelease latest <<<"$intent"
    object="$(awk -F= '$1=="object" {print $2}' "$anchor")"
    commit="$(awk -F= '$1=="commit" {print $2}' "$anchor")"
    [[ "$object" =~ ^[0-9a-f]{40}$ && "$commit" =~ ^[0-9a-f]{40}$ ]] || {
        echo 'error: staged anchor required for the pre-publication record' >&2
        return 1
    }
    declaration="$(git -C "$(release_repo_root)" rev-parse "$commit:config/release/release-definition.json"):$(git -C "$(release_repo_root)" rev-parse "$commit:config/release/binary-platforms.txt")"
    notes_rel="$(release_definition_query notes-path "$tag" "$commit")" || return 1
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-record.XXXXXX")"
    trap 'rm -rf "$scratch"' EXIT
    git -C "$(release_repo_root)" cat-file blob "$commit:$notes_rel" >"$scratch/notes" || {
        echo "error: committed release notes missing at $commit:$notes_rel" >&2
        return 1
    }
    release_definition_query signed "$tag" "$commit" | LC_ALL=C sort >"$scratch/names"
    python3 -I -B - "$directory" "$scratch/names" "$scratch/notes" "$tag" "$object" "$commit" "$declaration" "$prerelease" "$latest" >"$scratch/record" <<'PYTHON'
import hashlib
import pathlib
import sys

directory, names, notes_file, tag, object_id, commit, declaration, prerelease, latest = sys.argv[1:]
norm_notes = pathlib.Path(notes_file).read_bytes().replace(b"\r\n", b"\n").rstrip(b"\n")
notes_sha256 = hashlib.sha256(norm_notes).hexdigest()
print(
    f"tag={tag}\n"
    f"object={object_id}\n"
    f"commit={commit}\n"
    f"declaration={declaration}\n"
    f"notes_sha256={notes_sha256}\n"
    f"prerelease={prerelease}\n"
    f"latest={latest}\n"
    f"signatures=verified"
)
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
    chmod 600 "$tmp"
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
    python3 -I -B - "$1" "$2" <<'PYTHON'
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

# The draft's own metadata, immediately before publication: still a draft,
# prerelease matching the declared intent, and its notes equal to the release
# notes in the anchored tagged commit (docs/releases/<tag>.md), up to line
# endings and trailing newlines.
verify_draft_metadata() (
    local directory="$1" tag commit notes_rel intent want_prerelease _want_latest scratch
    tag="$(release_tag)"
    intent="$(release_intent)" || return 1
    read -r want_prerelease _want_latest <<<"$intent"
    commit="$(awk -F= '$1=="commit" {print $2}' "$directory.anchor")"
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || {
        echo 'error: staged anchor required to judge the draft notes' >&2
        return 1
    }
    notes_rel="$(release_definition_query notes-path "$tag" "$commit")" || return 1
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/crowprims-draft.XXXXXX")"
    trap 'rm -rf "$scratch"' EXIT
    # Not the get-release-by-tag endpoint: it answers 404 for a draft.
    release_gh release view "$tag" --repo "$CROWPRIMS_REPOSITORY" \
        --json isDraft,isPrerelease,body >"$scratch/release.json"
    [[ "$(jq -r '.isDraft' "$scratch/release.json")" == true ]] || {
        echo "error: release $tag is not a draft" >&2
        return 1
    }
    [[ "$(jq -r '.isPrerelease' "$scratch/release.json")" == "$want_prerelease" ]] || {
        echo "error: draft $tag prerelease flag differs from the declared intent ($want_prerelease)" >&2
        return 1
    }
    git -C "$(release_repo_root)" cat-file blob "$commit:$notes_rel" >"$scratch/notes"
    jq -j '.body // ""' "$scratch/release.json" >"$scratch/body"
    python3 -I -B - "$scratch/notes" "$scratch/body" <<'PYTHON' || {
import sys
def norm(path):
    return open(path, "rb").read().replace(b"\r\n", b"\n").rstrip(b"\n")
sys.exit(0 if norm(sys.argv[1]) == norm(sys.argv[2]) else 1)
PYTHON
        echo "error: draft $tag notes differ from $notes_rel in the tagged commit" >&2
        return 1
    }
)

# The remote draft, immediately before publication: still a draft for the
# anchored commit, with exactly the recorded assets and bytes.
verify_remote_release_record() (
    local directory="$1" record remote_dir
    record="$(release_record_path "$directory")" || return 1
    remote_dir="$(mktemp -d)"
    trap 'rm -rf "$remote_dir"' EXIT
    assert_github_release_state release_signed_assets
    release_gh release download "$(release_tag)" --repo "$CROWPRIMS_REPOSITORY" --pattern '*' --dir "$remote_dir"
    release_record_compare "$record" "$remote_dir"
)
