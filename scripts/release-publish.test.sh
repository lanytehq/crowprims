#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Publication outcomes against mocked remote state, without real API writes:
# the pre-publication record and remote recheck, the publication request with
# the declared intent, and the independent post-publication read. Every
# failure reports its own outcome code and cause, and a failure before
# publication never sends the publication request. Cryptographic checks are
# covered by verify-signatures.test.sh and stubbed here.
# shellcheck disable=SC2031 # The sourced release-common.sh assigns these names only inside its own subshell functions.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
scratch="$fixture_dir"
fixture="$scratch/repo"
git init -q -b main "$fixture"
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
git -C "$fixture" config commit.gpgsign false
mkdir -p "$fixture/scripts" "$fixture/config/release" "$scratch/local" "$scratch/remote" "$scratch/state" "$scratch/bin"
cp "$fixture_root/scripts/"{release-common.sh,release-gh.sh,release-publish.sh,release-verify-publication.sh,validate-release-assets.sh,verify-checksums.sh,release-create-draft.sh,upload-release-assets.sh} "$fixture/scripts/"
cp "$fixture_root/config/release/binary-platforms.txt" "$fixture_root/config/release/release-definition.json" "$fixture/config/release/"
printf '#!/usr/bin/env bash\nexit 0\n' >"$fixture/scripts/verify-staged-public.sh"
# Signatures verify locally; SIG_FAIL_PUBLISHED=1 fails them on the downloaded set.
cat >"$fixture/scripts/verify-signatures.sh" <<'SH'
#!/usr/bin/env bash
[[ "${SIG_FAIL_PUBLISHED:-0}" != 1 || "$1" == "$FIXTURE_LOCAL" ]]
SH
# The tag still resolves to the anchored object and commit, unless MOVED (at
# any time) or MOVED_AFTER (once published) says otherwise.
cat >"$fixture/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${MOVED:-0}" == 0 ]]
[[ "${MOVED_AFTER:-0}" == 0 || ! -e "$FIXTURE_STATE/published" ]]
[[ "$CROWPRIMS_EXPECTED_COMMIT" == "$(git rev-parse 'refs/tags/v1.2.3^{}')" ]]
SH
chmod +x "$fixture/scripts/"*.sh
# The release notes the draft must carry, from the tagged commit.
mkdir -p "$fixture/docs/releases"
printf 'synthetic release-notes-v1.2.3.md\n' >"$fixture/docs/releases/v1.2.3.md"
git -C "$fixture" add -A
git -C "$fixture" commit -qm fixture
git -C "$fixture" tag v1.2.3
commit="$(git -C "$fixture" rev-parse HEAD)"
export CROWPRIMS_RELEASE_TAG=v1.2.3
# shellcheck source=scripts/release-common.sh
source "$fixture/scripts/release-common.sh"
while IFS= read -r name; do printf 'synthetic %s\n' "$name" >"$scratch/local/$name"; done < <(release_signable_assets)
manifests() {
	local files=()
	while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
	(
		cd "$1"
		shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
		shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
	)
}
manifests "$scratch/local"
for signature in SHA256SUMS.minisig SHA512SUMS.minisig SHA256SUMS.asc SHA512SUMS.asc; do
	printf 'synthetic signature\n' >"$scratch/local/$signature"
done
printf 'tag=v1.2.3\nobject=%040d\ncommit=%s\n' 1 "$commit" >"$scratch/local.anchor"
cp "$scratch/local.anchor" "$scratch/ceremony.anchor"
# An internally consistent replacement: a different archive with both
# manifests regenerated to match it.
cat >"$scratch/swap" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'replacement archive\n' >"$FIXTURE_REMOTE/crowprims-1.2.3-linux-amd64.tar.gz"
cd "$FIXTURE_REMOTE"
for manifest in SHA256SUMS:256 SHA512SUMS:512; do
	file="${manifest%%:*}" bits="${manifest#*:}"
	names="$(awk '{print $2}' "$file")"
	# shellcheck disable=SC2086 # One name per word.
	shasum -a "$bits" $names >"$file"
done
SH
chmod +x "$scratch/swap"
fixture_release_gh "$scratch/bin"
export PATH="$scratch/bin:$PATH" FIXTURE_REMOTE="$scratch/remote" FIXTURE_COMMIT="$commit" FIXTURE_CALLS="$scratch/calls" \
	FIXTURE_STATE="$scratch/state" FIXTURE_LOCAL="$scratch/local" CROWPRIMS_RELEASE_ANCHOR_FILE="$scratch/ceremony.anchor"
cd "$fixture"

reset_remote() {
	rm -f "$scratch/state/published" "$scratch/remote/"*
	cp "$scratch/local/"* "$scratch/remote/"
	: >"$scratch/calls"
}
publish() { ./scripts/release-publish.sh "$scratch/local"; }
verify_publication() { ./scripts/release-verify-publication.sh "$scratch/local"; }
# outcome CODE NAME CAUSE COMMAND...: the command exits with CODE and reports
# that outcome name and cause. Codes 1-10 also prove that the publication
# request was never sent.
outcome() {
	local code="$1" name="$2" cause="$3" status=0
	shift 3
	"$@" >"$scratch/out" 2>&1 || status=$?
	[[ "$status" == "$code" ]] || {
		echo "error: $* exited $status, expected $code ($cause)" >&2
		cat "$scratch/out" >&2
		exit 1
	}
	if ! grep -q "^outcome=$name" "$scratch/out" || ! grep -qF -- "$cause" "$scratch/out"; then
		echo "error: $* did not report outcome $name: $cause" >&2
		cat "$scratch/out" >&2
		exit 1
	fi
	if ((code > 0 && code < 11)) && grep -q -- '--draft=false' "$scratch/calls"; then
		echo "error: the publication request was sent after: $cause" >&2
		exit 1
	fi
}

# Complete: published with the declared intent, then verified, including both
# forge attestations with an explicit repository and tag for every asset.
reset_remote
outcome 0 complete 'outcome=complete' publish
grep -qx 'release edit v1.2.3 --repo lanytehq/crowprims --draft=false --prerelease=false --latest' "$scratch/calls"
grep -qx 'release verify v1.2.3 --repo lanytehq/crowprims' "$scratch/calls"
[[ "$(grep -c '^release verify-asset v1\.2\.3 .* --repo lanytehq/crowprims$' "$scratch/calls")" == \
	"$(release_signed_assets | wc -l | tr -d ' ')" ]]
grep -q "^commit=$commit$" "$scratch/local.record"
[[ "$(grep -c '^asset=' "$scratch/local.record")" == "$(release_signed_assets | wc -l | tr -d ' ')" ]]
# Re-reading changes nothing and passes; re-running publish never edits again.
: >"$scratch/calls"
outcome 0 complete 'outcome=complete' verify_publication
outcome 0 complete 'outcome=complete' publish
if grep -q '^release edit' "$scratch/calls"; then
	echo 'error: a published release was edited again' >&2
	exit 1
fi

# Before publication: altered remote bytes, and an internally consistent
# replacement set, are both judged against the record and never published.
reset_remote
printf poison >"$scratch/remote/crowprims-1.2.3-darwin-arm64.tar.gz"
outcome 10 staged-unpublished 'remote draft differs from the pre-publication record' publish
grep -q 'asset bytes differ from the pre-publication record: crowprims-1.2.3-darwin-arm64.tar.gz' "$scratch/out"
reset_remote
FIXTURE_REMOTE="$scratch/remote" "$scratch/swap"
outcome 10 staged-unpublished 'remote draft differs from the pre-publication record' publish
grep -q 'asset bytes differ from the pre-publication record: SHA256SUMS, SHA512SUMS, crowprims-1.2.3-linux-amd64.tar.gz' "$scratch/out"
# A verified record is never replaced by a different set: a consistent local
# swap (archive and manifests) after the record was written is refused.
reset_remote
cp -R "$scratch/local" "$scratch/local.saved"
FIXTURE_REMOTE="$scratch/local" "$scratch/swap"
outcome 10 staged-unpublished 'pre-publication record' publish
grep -q 'existing pre-publication record differs from the verified set' "$scratch/out"
rm -rf "$scratch/local"
mv "$scratch/local.saved" "$scratch/local"
# The draft's own metadata: notes that differ from the tagged release notes,
# or a prerelease flag, are refused before publication. Line endings and a
# trailing newline are not differences.
reset_remote
outcome 10 staged-unpublished 'draft notes or prerelease flag differ' env DRAFT_BODY='other notes' ./scripts/release-publish.sh "$scratch/local"
grep -q 'draft v1.2.3 notes differ from docs/releases/v1.2.3.md in the tagged commit' "$scratch/out"
reset_remote
outcome 10 staged-unpublished 'draft notes or prerelease flag differ' env DRAFT_PRERELEASE=true ./scripts/release-publish.sh "$scratch/local"
grep -q 'draft v1.2.3 prerelease flag differs from the declared intent (false)' "$scratch/out"
reset_remote
outcome 0 complete 'outcome=complete' env DRAFT_BODY=$'synthetic release-notes-v1.2.3.md\r\n\n' ./scripts/release-publish.sh "$scratch/local"
# The tag moved before publication.
reset_remote
outcome 10 staged-unpublished 'tag identity' env MOVED=1 ./scripts/release-publish.sh "$scratch/local"
# The release state cannot be read before publication.
reset_remote
outcome 12 publication-unknown 'could not be read before publication' env API_DOWN=always ./scripts/release-publish.sh "$scratch/local"
if grep -q '^release edit' "$scratch/calls"; then
	echo 'error: publication was requested without a readable release state' >&2
	exit 1
fi

# The publication request fails, or returns without publishing.
reset_remote
outcome 11 publication-failed 'is still a draft' env PUBLISH_FAIL=1 ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 11 publication-failed 'is still a draft' env PUBLISH_NOOP=1 ./scripts/release-publish.sh "$scratch/local"
# The release cannot be read after publication.
reset_remote
outcome 12 publication-unknown 'state could not be read' env API_DOWN=1 ./scripts/release-publish.sh "$scratch/local"

# After publication, each verification failure has its own outcome.
# A failed outcome keeps its diagnostics in a private evidence directory beside
# the staged directory and names it; a complete run keeps none.
rm -rf "$scratch/evidence"
reset_remote
outcome 0 complete 'outcome=complete' publish
[[ ! -e "$scratch/evidence" ]] || { echo 'error: a complete run kept evidence' >&2; exit 1; }
reset_remote
outcome 21 published-verification-failed 'is not immutable' env IMMUTABLE=false ./scripts/release-publish.sh "$scratch/local"
evidence="$(sed -n 's/^evidence: //p' "$scratch/out")"
[[ "$evidence" == "$scratch/evidence/v1.2.3-"* && -d "$evidence" && ! -L "$evidence" && "$(python3 -I -c 'import os, stat, sys; print(format(stat.S_IMODE(os.lstat(sys.argv[1]).st_mode), "o"))' "$evidence")" == 700 ]] || {
	echo "error: no private evidence directory was named: $evidence" >&2
	exit 1
}
grep -qx 'outcome=published-verification-failed' "$evidence/outcome.txt"
grep -qx 'code=21' "$evidence/outcome.txt"
jq -e '.immutable == false' "$evidence/release.json" >/dev/null
cmp -s "$evidence/pre-publication.record" "$scratch/local.record"
rm -rf "$scratch/evidence"
# Keeping evidence is best-effort: when it fails, in part or entirely, the
# original outcome, its cause and its exit code are still reported.
real_cp="$(command -v cp)"
mkdir -p "$scratch/cp-bin"
cat >"$scratch/cp-bin/cp" <<SH
#!/usr/bin/env bash
for target in "\$@"; do :; done
[[ "\$target" != */pre-publication.record ]] || exit 1
exec "$real_cp" "\$@"
SH
chmod +x "$scratch/cp-bin/cp"
reset_remote
outcome 21 published-verification-failed 'is not immutable' env PATH="$scratch/cp-bin:$PATH" IMMUTABLE=false ./scripts/release-publish.sh "$scratch/local"
grep -q '^warning: the diagnostics were kept only in part$' "$scratch/out"
evidence="$(sed -n 's/^evidence: \(.*\) (partial)$/\1/p' "$scratch/out")"
[[ -n "$evidence" && -f "$evidence/outcome.txt" && ! -e "$evidence/pre-publication.record" ]] || {
	echo 'error: the partial evidence was not named' >&2
	cat "$scratch/out" >&2
	exit 1
}
grep -qx 'code=21' "$evidence/outcome.txt"
rm -rf "$scratch/evidence"
printf 'not a directory\n' >"$scratch/evidence"
reset_remote
outcome 21 published-verification-failed 'is not immutable' env IMMUTABLE=false ./scripts/release-publish.sh "$scratch/local"
grep -q "^warning: the diagnostics could not be kept under $scratch/evidence$" "$scratch/out"
if grep -q '^evidence: ' "$scratch/out"; then
	echo 'error: an evidence location was named although none was kept' >&2
	exit 1
fi
rm -f "$scratch/evidence"
mkdir "$scratch/symlink-target"
ln -s "$scratch/symlink-target" "$scratch/evidence"
reset_remote
outcome 21 published-verification-failed 'is not immutable' env IMMUTABLE=false ./scripts/release-publish.sh "$scratch/local"
grep -q "^warning: the diagnostics could not be kept under $scratch/evidence$" "$scratch/out"
[[ -z "$(find "$scratch/symlink-target" -mindepth 1 -print)" ]] || {
	echo 'error: diagnostics were written through a symlinked evidence directory' >&2
	exit 1
}
rm -rf "$scratch/evidence" "$scratch/symlink-target"
reset_remote
outcome 21 published-verification-failed 'is not immutable (immutable=false)' env IMMUTABLE=false ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 21 published-verification-failed 'is not immutable (immutable=null)' env IMMUTABLE=absent ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 22 published-verification-failed 'another tag or target commit' env AFTER_TARGET="$(printf '%040d' 2)" ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 22 published-verification-failed 'no longer resolves to the recorded tag object' env MOVED_AFTER=1 ./scripts/release-publish.sh "$scratch/local"
# An internally consistent replacement set after publication.
reset_remote
outcome 23 published-verification-failed 'asset bytes differ from the pre-publication record: SHA256SUMS, SHA512SUMS, crowprims-1.2.3-linux-amd64.tar.gz' \
	env SWAP_ON_PUBLISH="$scratch/swap" ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 24 published-verification-failed 'manifests or signatures do not verify' env SIG_FAIL_PUBLISHED=1 ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 25 published-verification-failed 'attestation does not verify' env ATTEST_FAIL=1 ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 26 published-verification-failed 'asset attestation does not verify: SHA256SUMS' env ASSET_ATTEST_FAIL=SHA256SUMS ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 27 published-verification-failed 'is marked prerelease' env PRERELEASE=true ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 27 published-verification-failed 'is not the latest release (latest is v1.2.2)' env LATEST=v1.2.2 ./scripts/release-publish.sh "$scratch/local"

# Concurrent publishers. A record that appears between the start of the run
# and its installation is never overwritten: the install is a no-clobber hard
# link, so the run fails and the other writer's record is kept.
reset_remote
mv "$scratch/local.record" "$scratch/record.saved"
real_ln="$(command -v ln)"
mkdir -p "$scratch/race-bin"
cat >"$scratch/race-bin/ln" <<SH
#!/usr/bin/env bash
for target in "\$@"; do :; done
[[ "\$target" != *.record ]] || printf 'tag=v1.2.3\nforeign=record\n' >"\$target"
exec "$real_ln" "\$@"
SH
chmod +x "$scratch/race-bin/ln"
outcome 10 staged-unpublished 'pre-publication record' env PATH="$scratch/race-bin:$PATH" ./scripts/release-publish.sh "$scratch/local"
grep -q 'existing pre-publication record differs from the verified set' "$scratch/out"
grep -qx 'foreign=record' "$scratch/local.record" || {
	echo 'error: a concurrently created record was overwritten' >&2
	exit 1
}
if find "$scratch" -maxdepth 1 -name 'local.record.*' | grep -q .; then
	echo 'error: a temporary record was left behind' >&2
	exit 1
fi
mv "$scratch/record.saved" "$scratch/local.record"
# A directory, or a symlink to one, at the record path is not a record: the
# hard link that lands inside it is removed and the run fails.
mv "$scratch/local.record" "$scratch/record.saved"
for shape in directory symlink; do
	reset_remote
	mkdir "$scratch/record-dir"
	if [[ "$shape" == directory ]]; then
		mv "$scratch/record-dir" "$scratch/local.record"
		inside="$scratch/local.record"
	else
		ln -s "$scratch/record-dir" "$scratch/local.record"
		inside="$scratch/record-dir"
	fi
	outcome 10 staged-unpublished 'pre-publication record' publish
	grep -q 'existing pre-publication record differs from the verified set' "$scratch/out"
	[[ -z "$(find "$inside" -mindepth 1 -print)" ]] || {
		echo "error: a record link was left inside the $shape" >&2
		exit 1
	}
	if find "$scratch" -maxdepth 1 -name 'local.record.*' | grep -q .; then
		echo 'error: a temporary record was left behind' >&2
		exit 1
	fi
	rm -rf "$scratch/local.record" "$scratch/record-dir"
done
# A link that reports success while a different regular file holds the record
# path is not an install: the record must be the very file that was written.
mkdir -p "$scratch/substitute-bin"
cat >"$scratch/substitute-bin/ln" <<SH
#!/usr/bin/env bash
for target in "\$@"; do :; done
if [[ "\$target" == *.record ]]; then
	printf 'tag=v1.2.3\nsubstituted=record\n' >"\$target"
	exit 0
fi
exec "$real_ln" "\$@"
SH
chmod +x "$scratch/substitute-bin/ln"
reset_remote
outcome 10 staged-unpublished 'pre-publication record' env PATH="$scratch/substitute-bin:$PATH" ./scripts/release-publish.sh "$scratch/local"
grep -q 'existing pre-publication record differs from the verified set' "$scratch/out"
if [[ ! -f "$scratch/local.record" || -L "$scratch/local.record" ]] || ! grep -qx 'substituted=record' "$scratch/local.record"; then
	echo 'error: the substituted record was not left untouched' >&2
	exit 1
fi
if find "$scratch" -maxdepth 1 -name 'local.record.*' | grep -q .; then
	echo 'error: a temporary record was left behind' >&2
	exit 1
fi
rm -f "$scratch/local.record"
mv "$scratch/record.saved" "$scratch/local.record"
# One local release operation per tag, wherever it stages: the lock lives in
# the clone's common git directory, keyed by repository and tag. A lock taken
# for another staging parent, or from another worktree of the clone, refuses
# publication, draft creation and upload alike with exit 3 (busy) before any
# request, and a finished run leaves no lock behind.
lock="$(git -C "$fixture" rev-parse --path-format=absolute --git-common-dir)/crowprims-release-locks/lanytehq-crowprims-v1.2.3"
take_lock() { (cd "$1" && bash -c 'set -euo pipefail; source scripts/release-common.sh; release_lock; [[ "$RELEASE_LOCK" == "$2" ]]' _ "$2" "$lock"); }
all_busy() {
	reset_remote
	outcome 3 busy 'holds the lock' publish
	outcome 3 busy 'holds the lock' ./scripts/release-create-draft.sh v1.2.3 "$scratch/other-parent/release"
	outcome 3 busy 'holds the lock' ./scripts/upload-release-assets.sh v1.2.3 "$scratch/third/release"
	if grep -qE '^(release (edit|create|upload)|api )' "$scratch/calls"; then
		echo 'error: a release request was sent while another operation held the lock' >&2
		exit 1
	fi
	[[ -d "$lock" ]] || { echo 'error: another operation lock was removed' >&2; exit 1; }
	rm -r "$lock"
}
take_lock "$fixture" "$scratch/elsewhere/release"
grep -q "pid=" "$lock/owner"
all_busy
git -C "$fixture" worktree add -q --detach "$scratch/worktree" HEAD
take_lock "$scratch/worktree" "$scratch/worktree/dist/release"
all_busy
git -C "$fixture" worktree remove --force "$scratch/worktree"
reset_remote
outcome 0 complete 'outcome=complete' publish
[[ ! -e "$lock" ]] || { echo 'error: the release lock was left behind' >&2; exit 1; }

# Nothing is judged without the record for this tag.
mv "$scratch/local.record" "$scratch/record.saved"
expect_fail_with 'pre-publication record .* is required' ./scripts/release-verify-publication.sh "$scratch/local"
sed 's/^tag=v1.2.3$/tag=v1.2.2/' "$scratch/record.saved" >"$scratch/local.record"
expect_fail_with 'is not a pre-publication record for v1.2.3' ./scripts/release-verify-publication.sh "$scratch/local"
mv "$scratch/record.saved" "$scratch/local.record"

# Private repository visibility, invalid publication intent, and in-checkout
# pre-publication record paths are all refused before --draft=false is sent.
reset_remote
outcome 10 staged-unpublished 'repository visibility' env REPO_PRIVATE=1 ./scripts/release-publish.sh "$scratch/local"
reset_remote
outcome 10 staged-unpublished 'publication intent' env CROWPRIMS_RELEASE_PRERELEASE=true CROWPRIMS_RELEASE_LATEST=true ./scripts/release-publish.sh "$scratch/local"
mkdir -p "$fixture/dist"
cp -R "$scratch/local" "$fixture/dist/release"
cp "$scratch/local.anchor" "$fixture/dist/release.anchor"
reset_remote
outcome 10 staged-unpublished 'pre-publication record' ./scripts/release-publish.sh "$fixture/dist/release"
grep -q 'pre-publication record must live outside the checkout' "$scratch/out"
rm -rf "$fixture/dist"

# External CROWPRIMS_RELEASE_RECORD_FILE and CROWPRIMS_RELEASE_LATEST=false work end-to-end.
mkdir -p "$scratch/ext-records"
reset_remote
outcome 0 complete 'outcome=complete' env CROWPRIMS_RELEASE_RECORD_FILE="$scratch/ext-records/v1.2.3-nonlatest.record" \
	CROWPRIMS_RELEASE_LATEST=false LATEST=v1.2.2 ./scripts/release-publish.sh "$scratch/local"
grep -qx 'release edit v1.2.3 --repo lanytehq/crowprims --draft=false --prerelease=false --latest=false' "$scratch/calls"
grep -qx 'latest=false' "$scratch/ext-records/v1.2.3-nonlatest.record"
grep -qx 'prerelease=false' "$scratch/ext-records/v1.2.3-nonlatest.record"
# Under latest=false, an unreadable latest endpoint (HTTP 503) fails closed with
# outcome 27, whereas HTTP 404 (no non-prerelease release exists yet) passes.
outcome 27 published-verification-failed 'the latest release could not be read' \
	env CROWPRIMS_RELEASE_RECORD_FILE="$scratch/ext-records/v1.2.3-nonlatest.record" LATEST_DOWN=1 \
	./scripts/release-verify-publication.sh "$scratch/local"
outcome 0 complete 'outcome=complete' \
	env CROWPRIMS_RELEASE_RECORD_FILE="$scratch/ext-records/v1.2.3-nonlatest.record" LATEST_404=1 \
	./scripts/release-verify-publication.sh "$scratch/local"

# Post-publication notes_sha256 binding: tampered published notes fail 27;
# CRLF / trailing-newline published notes normalize and pass; archived v0.4.1
# records without notes_sha256 / prerelease / latest remain compatible.
outcome 27 published-verification-failed 'notes differ from the pre-publication record' \
	env PUBLISHED_BODY='tampered published body' ./scripts/release-verify-publication.sh "$scratch/local"
outcome 0 complete 'outcome=complete' \
	env PUBLISHED_BODY=$'synthetic release-notes-v1.2.3.md\r\n\n' ./scripts/release-verify-publication.sh "$scratch/local"
grep -Ev '^(notes_sha256|prerelease|latest)=' "$scratch/local.record" >"$scratch/ext-records/legacy-v041.record"
outcome 0 complete 'outcome=complete' \
	env CROWPRIMS_RELEASE_RECORD_FILE="$scratch/ext-records/legacy-v041.record" ./scripts/release-verify-publication.sh "$scratch/local"

# Empty CROWPRIMS_RELEASE_LATEST or CROWPRIMS_RELEASE_PRERELEASE fails closed,
# and an inherited CROWPRIMS_DECLARATION_COMMIT pointing at a private-visibility
# commit cannot bypass the anchored public-visibility requirement.
reset_remote
outcome 10 staged-unpublished 'publication intent' env CROWPRIMS_RELEASE_LATEST= ./scripts/release-publish.sh "$scratch/local"
git -C "$fixture" switch -q -c side-private
jq '.expected_visibility = "private"' "$fixture/config/release/release-definition.json" >"$scratch/private-def.json"
cp "$scratch/private-def.json" "$fixture/config/release/release-definition.json"
git -C "$fixture" add config/release/release-definition.json
git -C "$fixture" commit -qm 'side private declaration'
private_commit="$(git -C "$fixture" rev-parse HEAD)"
git -C "$fixture" switch -q main
git -C "$fixture" branch -D side-private >/dev/null
reset_remote
outcome 10 staged-unpublished 'repository visibility' env CROWPRIMS_DECLARATION_COMMIT="$private_commit" REPO_PRIVATE=1 ./scripts/release-publish.sh "$scratch/local"

# Unresolved macOS /tmp and mktemp (/var/folders) paths work for external records
# and evidence roots, while release-verify-publication surfaces the checkout refusal.
raw_tmp_root="$(mktemp -d /tmp/crowprims-pub-raw.XXXXXX)"
reset_remote
outcome 0 complete 'outcome=complete' env CROWPRIMS_RELEASE_EVIDENCE_ROOT="$raw_tmp_root" ./scripts/release-publish.sh "$scratch/local"
[[ -f "$raw_tmp_root/v1.2.3/release.record" ]]
rm -rf "$raw_tmp_root"
expect_fail_with 'pre-publication record must live outside the checkout' ./scripts/release-verify-publication.sh "$fixture/dist/release"

echo '[ok] publication outcomes: record, remote recheck, intent, immutability, tag binding, bytes, signatures and attestations'
