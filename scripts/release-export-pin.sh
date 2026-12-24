#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Maintainer-only, one time: write the public pins that are then committed.
# The operator environment feeds this first write only; every later step reads
# the committed files. Nothing that already exists is overwritten: a pin that
# is already present (the OpenPGP export and subkey shared with the other
# 3 Leaps prims) must be byte-identical to the approved export, and only the
# missing pins are written.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
stop() {
	echo "STOP: $1" >&2
	exit 1
}
: "${CROWPRIMS_GPG_HOMEDIR:?load the approved GPG home}"
: "${CROWPRIMS_PGP_KEY_ID:?load the approved signing-subkey selector (40 hex, ending in !)}"
: "${CROWPRIMS_MINISIGN_PUB_EXPORT:?path to the approved minisign public key for this first write}"
[[ "$CROWPRIMS_GPG_HOMEDIR" == /* && -d "$CROWPRIMS_GPG_HOMEDIR" ]] || stop 'approved GPG home must be an absolute directory'
[[ "$CROWPRIMS_PGP_KEY_ID" =~ ^[0-9A-F]{40}!$ ]] || stop 'signing-subkey selector must be 40 uppercase hex ending in !'
[[ -f "$CROWPRIMS_MINISIGN_PUB_EXPORT" && -s "$CROWPRIMS_MINISIGN_PUB_EXPORT" && ! -L "$CROWPRIMS_MINISIGN_PUB_EXPORT" ]] ||
	stop 'minisign public export must be a nonempty regular file, not a symlink'
python3 -I -B - "$CROWPRIMS_GPG_HOMEDIR" "$HOME/.gnupg" "$root" <<'PY'
from pathlib import Path
import sys
home, default, repo = (Path(p).resolve() for p in sys.argv[1:4])
if home == default:
    raise SystemExit('STOP: the default GPG home is not approved for this export')
if home == repo or repo in home.parents:
    raise SystemExit('STOP: the GPG home must be outside the repository')
PY
asc=docs/security/release-signing-keys.asc
pub=docs/security/crowprims-minisign.pub
subkey=config/release/signing-subkey.txt
for path in "$asc" "$pub" "$subkey"; do
	[[ ! -L "$path" && (! -e "$path" || -f "$path") ]] || stop "$path is not a regular file"
done
[[ ! -L docs/security && ! -L config/release ]] || stop 'pin directories must not be symlinks'
# The checker is resolved, and every output is produced and fully validated in
# a scratch directory outside the repository, before anything is written here.
# shellcheck source=scripts/release-decernor.sh
source "$root/scripts/release-decernor.sh"
resolve_release_decernor || stop 'the checker is required before any pin is written'
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/docs/security" "$scratch/config/release"
gpg --homedir "$CROWPRIMS_GPG_HOMEDIR" --batch --armor --export-options export-minimal \
	--export "$CROWPRIMS_PGP_KEY_ID" >"$scratch/$asc" || stop 'OpenPGP public export failed'
cat "$CROWPRIMS_MINISIGN_PUB_EXPORT" >"$scratch/$pub"
printf '%s\n' "${CROWPRIMS_PGP_KEY_ID%!}" >"$scratch/$subkey"
"$root/scripts/release-validate-pin.sh" --staged "$scratch" || stop 'the exported pins did not validate; nothing was written'
missing=()
for path in "$asc" "$pub" "$subkey"; do
	if [[ -e "$path" ]]; then
		cmp -s "$scratch/$path" "$path" || stop "$path already exists and differs from the approved export; pins are written once and reviewed"
	else
		missing+=("$path")
	fi
done
[[ ${#missing[@]} -gt 0 ]] || stop 'every pin already exists; pins are written once and reviewed'
mkdir -p docs/security config/release
for path in ${missing[@]+"${missing[@]}"}; do
	(set -C && cat "$scratch/$path" >"$path") || stop "$path appeared during export"
done
echo "[ok] wrote ${missing[*]+"${missing[*]}"}; the other pins equal the approved export. Review and commit, then run make release-insert-anchors"
