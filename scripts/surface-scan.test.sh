#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# surface-scan.sh enforces its gate against a synthetic catalog built here at
# run time (invented terms, not the maintainer's): a term in the tree, a commit
# message, the PR text or the branch name fails; the catalog must block its own
# canary; a scanner error or a bad report fails closed and visibly; the catalog
# path rules hold. Needs limensafe; without it this suite is skipped (the scan
# is a maintainer gate and never runs in CI).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
bin="${CROWPRIMS_LIMENSAFE_BIN:-$(command -v limensafe || true)}"
if [[ -z "$bin" || ! -x "$bin" ]]; then
	echo '[skip] surface-scan controls: limensafe is not installed'
	exit 0
fi
scratch="$(mktemp -d)"
# shellcheck disable=SC2154 # rc is assigned inside the trap itself.
trap 'rc=$?; rm -rf "$scratch"; exit "$rc"' EXIT
unset LIMENSAFE_CATALOG_PATH CROWPRIMS_SURFACE_PR_TEXT CROWPRIMS_SURFACE_SCAN_REQUIRED CROWPRIMS_SURFACE_SCOPE
# Invented terms, split so this file never holds them whole.
term="zq""lantern" canary="canp-test-canary-""7f3e19a2"
printf '%s==>Codename\n%s==>CrowprimsCanary\n' "$term" "$canary" >"$scratch/terms.txt"
"$bin" catalog build --from-termlist "$scratch/terms.txt" --out "$scratch/catalog.yaml" \
	--catalog-id crowprims-release >/dev/null 2>&1
printf '%s==>CrowprimsCanary\n' "$canary" >"$scratch/onlycanary.txt"
"$bin" catalog build --from-termlist "$scratch/onlycanary.txt" --out "$scratch/onlycanary.yaml" \
	--catalog-id crowprims-release >/dev/null 2>&1
printf '%s==>Codename\n' "$term" >"$scratch/nocanary.txt"
"$bin" catalog build --from-termlist "$scratch/nocanary.txt" --out "$scratch/nocanary.yaml" \
	--catalog-id crowprims-release >/dev/null 2>&1
printf '%s==>Codename\n%s==>CrowprimsCanary\n' "$term" "$canary" >"$scratch/otherid.txt"
"$bin" catalog build --from-termlist "$scratch/otherid.txt" --out "$scratch/otherid.yaml" \
	--catalog-id some-other-catalog >/dev/null 2>&1

# A small repository carrying the scan scripts, with origin/main as a base.
repo="$scratch/repo"
git init -q -b main "$repo"
git -C "$repo" config core.autocrlf false
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
mkdir -p "$repo/scripts"
cp "$root/scripts/surface-scan.sh" "$root/scripts/surface-canary.py" "$root/scripts/surface-catalog-path.py" \
	"$root/scripts/export-committed-tree.py" "$root/scripts/committed_tree.py" "$repo/scripts/"
printf 'clean\n' >"$repo/README"
git -C "$repo" add -A
git -C "$repo" commit -qm 'clean base'
git -C "$repo" update-ref refs/remotes/origin/main HEAD
git -C "$repo" switch -q -c feature

scan() { (cd "$repo" && env PYTHON="${PYTHON:-python3}" CROWPRIMS_LIMENSAFE_BIN="$bin" "$@" scripts/surface-scan.sh) >"$scratch/out" 2>&1; }
passes() { scan "$@" || { echo "error: refused: $*" >&2; cat "$scratch/out" >&2; exit 1; }; }
refused() {
	local reason="$1"
	shift
	if scan "$@"; then echo "error: accepted, expected: $reason" >&2; cat "$scratch/out" >&2; exit 1; fi
	grep -q -- "$reason" "$scratch/out" || { echo "error: refused for another reason than '$reason'" >&2; cat "$scratch/out" >&2; exit 1; }
}
cat_ok=(LIMENSAFE_CATALOG_PATH="$scratch/catalog.yaml")

passes ${cat_ok[@]+"${cat_ok[@]}"}
grep -q '\[ok\] catalog blocks its canary' "$scratch/out"
# Unset catalog: skip, unless required.
passes env -u LIMENSAFE_CATALOG_PATH
grep -q '\[skip\] surface scan' "$scratch/out"
refused 'LIMENSAFE_CATALOG_PATH is required' CROWPRIMS_SURFACE_SCAN_REQUIRED=1
# Invalid catalog paths fail hard.
refused 'set but empty' LIMENSAFE_CATALOG_PATH=
refused 'must be an absolute path' LIMENSAFE_CATALOG_PATH=catalog.yaml
refused 'does not name a readable file' LIMENSAFE_CATALOG_PATH="$scratch/absent.yaml"
cp "$scratch/catalog.yaml" "$repo/inside.yaml"
refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$repo/inside.yaml"
ln -s "$repo" "$scratch/repo-link"
refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$scratch/repo-link/inside.yaml"
ln -s "$repo/inside.yaml" "$scratch/outside-link.yaml"
refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$scratch/outside-link.yaml"
rm -f "$repo/inside.yaml"
# A hard link to the catalog inside the repository (untracked) is refused.
cp "$scratch/catalog.yaml" "$scratch/linked.yaml"
ln "$scratch/linked.yaml" "$repo/linked-inside.yaml"
refused 'hard link' LIMENSAFE_CATALOG_PATH="$scratch/linked.yaml"
rm -f "$repo/linked-inside.yaml"
# The repository spelled in another letter case, where the volume ignores case,
# including a catalog name with no letters to change (identity, not spelling).
cp "$scratch/catalog.yaml" "$repo/inside.yaml"
cp "$scratch/catalog.yaml" "$repo/123"
upper="$(dirname "$repo")/$(basename "$repo" | tr '[:lower:]' '[:upper:]')"
if [[ -e "$upper/inside.yaml" ]]; then
	refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$upper/inside.yaml"
	refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$upper/123"
	case_checked=1
fi
rm -f "$repo/inside.yaml" "$repo/123"
# A symlink inside the repository that points at a catalog outside it is
# refused: the path the maintainer names lies in the repository.
cp "$scratch/catalog.yaml" "$scratch/outside.yaml"
ln -s "$scratch/outside.yaml" "$repo/link-to-outside.yaml"
refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$repo/link-to-outside.yaml"
rm -f "$repo/link-to-outside.yaml"
# A ".." route back into the repository is refused.
mkdir -p "$repo/sub"
cp "$scratch/catalog.yaml" "$repo/inside.yaml"
refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$repo/sub/../inside.yaml"
rm -rf "$repo/sub" "$repo/inside.yaml"
git -C "$repo" worktree add -q --detach "$scratch/wt" HEAD
cp "$scratch/catalog.yaml" "$scratch/wt/inside.yaml"
refused 'outside this repository' LIMENSAFE_CATALOG_PATH="$scratch/wt/inside.yaml"
git -C "$repo" worktree remove --force "$scratch/wt"
# The catalog must be the right one and block its own canary.
refused 'no usable canary' LIMENSAFE_CATALOG_PATH="$scratch/nocanary.yaml"
refused 'no entity besides CrowprimsCanary' LIMENSAFE_CATALOG_PATH="$scratch/onlycanary.yaml"
refused 'did not load' LIMENSAFE_CATALOG_PATH="$scratch/otherid.yaml"
# Scanner errors fail closed and say so, on stderr that is never hidden.
printf '#!/bin/sh\necho boom >&2\nexit 7\n' >"$scratch/broken"
chmod +x "$scratch/broken"
refused 'limensafe exited 7' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/broken"
printf '#!/bin/sh\nexit 0\n' >"$scratch/silent"
chmod +x "$scratch/silent"
refused 'report is missing or invalid' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/silent"
# The canary block must be the canary entity's own: a block under another
# replacement id does not prove the catalog's canary works.
printf '#!/bin/sh\nprintf %%s '"'"'{"scan_metadata":{"catalogs_loaded":[{"catalog_id":"crowprims-release","load_status":"ok"}],"files_skipped_by_reason":{},"directories_skipped":0},"summary":{"findings_total":1},"findings":[{"decision":"block","replacement_id":"Codename","severity":"high"}]}'"'"'\nexit 1\n' >"$scratch/wrongblock"
chmod +x "$scratch/wrongblock"
refused 'not blocked as CrowprimsCanary' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/wrongblock"
# A scanner that works for the canary and the tree, then writes nothing for a
# commit message, fails on the empty report rather than passing.
cat >"$scratch/flaky" <<SH
#!/bin/sh
count_file="$scratch/flaky.count"
n=\$(cat "\$count_file" 2>/dev/null || echo 0); n=\$((n + 1)); echo "\$n" >"\$count_file"
[ "\$n" -le 2 ] && exec "$bin" "\$@"
exit 0
SH
chmod +x "$scratch/flaky"
printf 'more\n' >"$repo/more.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm 'a clean commit message'
rm -f "$scratch/flaky.count"
refused 'commit .*: limensafe report is missing or invalid' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/flaky"
git -C "$repo" reset -q --hard HEAD~1
# A scanner that reports clean on a canary it should block is caught.
# shellcheck disable=SC2183 # The %s belongs to the generated script.
printf '#!/bin/sh\nprintf %s '"'"'{"scan_metadata":{"catalogs_loaded":[{"catalog_id":"crowprims-release","load_status":"ok"}],"files_skipped_by_reason":{},"directories_skipped":0},"summary":{"findings_total":0},"findings":[]}'"'"'\nexit 0\n' >"$scratch/blind"
chmod +x "$scratch/blind"
refused 'did not block its canary' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/blind"
# A term in each surface fails.
printf 'notes %s\n' "$term" >"$repo/notes.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm 'add notes'
refused '\[block\] tree' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" reset -q --hard HEAD~1
# A committed file marked export-ignore is still pushed, so it is scanned.
printf 'notes %s\n' "$term" >"$repo/hidden.txt"
printf 'hidden.txt export-ignore\n' >"$repo/.gitattributes"
git -C "$repo" add -A
git -C "$repo" commit -qm 'add hidden notes'
refused '\[block\] tree' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" reset -q --hard HEAD~1
# A committed file listed in a committed .gitignore or .limensafeignore is
# still pushed, so it is scanned.
for ignore_file in .gitignore .limensafeignore; do
	printf 'notes %s\n' "$term" >"$repo/leak.txt"
	printf 'leak.txt\n' >"$repo/$ignore_file"
	git -C "$repo" add -f leak.txt "$ignore_file"
	git -C "$repo" commit -qm "add $ignore_file"
	refused '\[block\] tree' ${cat_ok[@]+"${cat_ok[@]}"}
	git -C "$repo" reset -q --hard HEAD~1
done
# A committed text file larger than limensafe's default size cap is scanned.
{ head -c 11000000 /dev/zero | tr '\0' 'a'; printf '\nnotes %s\n' "$term"; } >"$repo/big.txt"
git -C "$repo" add big.txt
git -C "$repo" commit -qm 'add a large file'
refused '\[block\] tree' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" reset -q --hard HEAD~1
# A scanner that skips a file for any reason but binary content fails closed,
# even a reason this script does not know. (These stubs block the canary as the
# catalog would, so each run reaches the completeness check.)
printf '#!/bin/sh\nprintf %%s '"'"'{"scan_metadata":{"catalogs_loaded":[{"catalog_id":"crowprims-release","load_status":"ok"}],"files_skipped_by_reason":{"some_future_reason":1},"directories_skipped":0},"summary":{"findings_total":1},"findings":[{"decision":"block","replacement_id":"CrowprimsCanary","severity":"high"}]}'"'"'\nexit 1\n' >"$scratch/skipper"
chmod +x "$scratch/skipper"
refused 'files were skipped, not scanned: some_future_reason=1' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/skipper"
printf '#!/bin/sh\nprintf %%s '"'"'{"scan_metadata":{"catalogs_loaded":[{"catalog_id":"crowprims-release","load_status":"ok"}],"files_skipped_by_reason":{},"directories_skipped":2},"summary":{"findings_total":1},"findings":[{"decision":"block","replacement_id":"CrowprimsCanary","severity":"high"}]}'"'"'\nexit 1\n' >"$scratch/dirskipper"
chmod +x "$scratch/dirskipper"
refused 'directories were skipped' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/dirskipper"
printf '#!/bin/sh\nprintf %%s '"'"'{"scan_metadata":{"catalogs_loaded":[{"catalog_id":"crowprims-release","load_status":"ok"}]},"summary":{"findings_total":1},"findings":[{"decision":"block","replacement_id":"CrowprimsCanary","severity":"high"}]}'"'"'\nexit 1\n' >"$scratch/noaccount"
chmod +x "$scratch/noaccount"
refused 'does not account for skipped files' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_LIMENSAFE_BIN="$scratch/noaccount"
# A committed binary file is skipped as binary, which is allowed.
printf 'bin\0ary\n' >"$repo/blob.bin"
git -C "$repo" add blob.bin
git -C "$repo" commit -qm 'add a binary'
passes ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" reset -q --hard HEAD~1
# A committed symlink's target text is scanned (staged as a 120000 git entry so
# Windows hosts without symlink privilege exercise the exact same tree object).
link_oid="$(printf '%s' "/opt/$term/x" | git -C "$repo" hash-object -w --stdin)"
git -C "$repo" update-index --add --cacheinfo "120000,$link_oid,link"
git -C "$repo" commit -qm 'add link'
refused '\[block\] tree' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" reset -q --hard HEAD~1
# A local edit does not hide a committed term.
printf 'notes %s\n' "$term" >"$repo/notes.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm 'add notes'
printf 'scrubbed\n' >"$repo/notes.txt"
refused '\[block\] tree' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" checkout -q -- notes.txt
git -C "$repo" reset -q --hard HEAD~1
printf 'more\n' >"$repo/more.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm "mention $term"
refused '\[block\] commit' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" reset -q --hard HEAD~1
printf 'Title\n\nBody about %s\n' "$term" >"$scratch/pr.md"
refused '\[block\] pr text' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_PR_TEXT="$scratch/pr.md"
printf 'Title\n\nclean body\n' >"$scratch/pr-clean.md"
passes ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_PR_TEXT="$scratch/pr-clean.md"
grep -q 'pr text' "$scratch/out"
: >"$scratch/pr-empty.md"
refused 'non-empty file' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_PR_TEXT="$scratch/pr-empty.md"
git -C "$repo" switch -q -c "topic-$term"
refused '\[block\] branch name' ${cat_ok[@]+"${cat_ok[@]}"}
git -C "$repo" switch -q feature
# Required in PR scope, the PR text must be given; the release scope does not need it.
refused 'CROWPRIMS_SURFACE_PR_TEXT is required' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_SCAN_REQUIRED=1
passes ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_SCAN_REQUIRED=1 CROWPRIMS_SURFACE_PR_TEXT="$scratch/pr-clean.md"
passes ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_SCAN_REQUIRED=1 CROWPRIMS_SURFACE_SCOPE=release
grep -q '^\[ok\] audit-publish$' "$scratch/out"
# Release scope runs audit-publish across all refs on origin when configured (or
# local refs otherwise): a danger-pattern branch or a non-HEAD branch carrying a
# protected term blocks release scope even when HEAD itself is clean.
bare_origin="$scratch/origin.git"
git init -q --bare "$bare_origin"
git -C "$repo" remote add origin "$bare_origin"
git -C "$repo" push -q origin main:main
passes ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_SCAN_REQUIRED=1 CROWPRIMS_SURFACE_SCOPE=release
git -C "$repo" branch backup/pre-rewrite HEAD
git -C "$repo" push -q origin backup/pre-rewrite:backup/pre-rewrite
refused '\[block\] audit-publish' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_SCAN_REQUIRED=1 CROWPRIMS_SURFACE_SCOPE=release
git -C "$repo" push -q origin --delete backup/pre-rewrite
git -C "$repo" branch -D backup/pre-rewrite >/dev/null
git -C "$repo" switch -q -c side-leak
printf 'leak on side ref %s\n' "$term" >"$repo/side.txt"
git -C "$repo" add side.txt
git -C "$repo" commit -qm 'side commit'
git -C "$repo" push -q origin side-leak:side-leak
git -C "$repo" switch -q feature
git -C "$repo" branch -D side-leak >/dev/null
refused '\[block\] audit-publish' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_SCAN_REQUIRED=1 CROWPRIMS_SURFACE_SCOPE=release
git -C "$repo" push -q origin --delete side-leak
git -C "$repo" remote remove origin
# A missing base is an error, not an empty commit range.
refused 'base no-such-ref not found' ${cat_ok[@]+"${cat_ok[@]}"} CROWPRIMS_SURFACE_BASE=no-such-ref
[[ "$(uname -s)" != Darwin || "${case_checked:-0}" == 1 ]] || { echo 'error: the case-alias controls did not run on macOS' >&2; exit 1; }
echo '[ok] surface-scan: catalog location (path, case incl. numeric names, .., hard link), canary and vocabulary, scanner errors, each surface incl. export-ignore, ignore files, oversize files, symlinks and local edits, skip accounting, required PR text'
