#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for make version-sync and scripts/check-version.sh: bumping VERSION
# and running version-sync updates Cargo.toml and Cargo.lock deterministically
# while preserving versionless path-only crowprims-testkit, and check-version.sh
# refuses workspace, dependency, testkit, and Cargo.lock version mismatches.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"

ws="$fixture_dir/ws"
mkdir -p "$ws/scripts" "$ws/config/release"
cp "$fixture_root/Makefile" "$fixture_root/VERSION" "$fixture_root/Cargo.toml" "$fixture_root/Cargo.lock" \
	"$fixture_root/CHANGELOG.md" "$fixture_root/RELEASE_NOTES.md" "$ws/"
cp "$fixture_root/scripts/check-version.sh" "$fixture_root/scripts/version-sync.py" "$ws/scripts/"
cp "$fixture_root/config/release/workspace-members.txt" "$fixture_root/config/release/publishable-crates.txt" \
	"$ws/config/release/"
cp -R "$fixture_root/crates" "$ws/"

# Positive control on the live tree copy at current version.
"$ws/scripts/check-version.sh" >/dev/null

# Bump 0.6.0 -> 9.8.7 via make version-set + make version-sync.
make -s -C "$ws" version-set V=9.8.7 >/dev/null
expect_fail_with 'Version mismatch' "$ws/scripts/check-version.sh"
make -s -C "$ws" version-sync >/dev/null
sed -i.bak '1s/^/## [9.8.7] - 2026-12-23\n\n/' "$ws/CHANGELOG.md"
sed -i.bak '1s/^/## v9.8.7\n\n/' "$ws/RELEASE_NOTES.md"
rm -f "$ws/CHANGELOG.md.bak" "$ws/RELEASE_NOTES.md.bak"
"$ws/scripts/check-version.sh" >/dev/null

# crowprims-testkit remains versionless and crowprims-store stays exact-pinned (=9.8.7) in [workspace.dependencies].
python3 -I -B - "$ws/Cargo.toml" <<'PY'
import pathlib, tomllib, sys
data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text())
deps = data["workspace"]["dependencies"]
tk = deps["crowprims-testkit"]
assert "version" not in tk and tk["path"] == "crates/crowprims-testkit", tk
assert deps["crowprims-store"]["version"] == "=9.8.7", deps["crowprims-store"]
assert deps["crowprims-sessions"]["version"] == "9.8.7", deps["crowprims-sessions"]
assert deps["crowprims-transcripts"]["version"] == "9.8.7", deps["crowprims-transcripts"]
PY

# If cargo is installed, --locked metadata still parses cleanly after version-sync.
if command -v cargo >/dev/null 2>&1; then
	(cd "$ws" && cargo metadata --no-deps --format-version 1 --locked >/dev/null)
fi

cp "$ws/Cargo.toml" "$fixture_dir/Cargo.toml.good"
cp "$ws/Cargo.lock" "$fixture_dir/Cargo.lock.good"

# Negative control 1: stale Cargo.lock workspace member version.
python3 -I -B - "$ws/Cargo.lock" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('name = "crowprims-store"\nversion = "9.8.7"', 'name = "crowprims-store"\nversion = "0.6.0"', 1))
PY
expect_fail_with 'Cargo.lock workspace member crowprims-store version' "$ws/scripts/check-version.sh"
cp "$fixture_dir/Cargo.lock.good" "$ws/Cargo.lock"

# Negative control 2: forbidden version added to path-only crowprims-testkit.
python3 -I -B - "$ws/Cargo.toml" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('crowprims-testkit = { path = "crates/crowprims-testkit" }', 'crowprims-testkit = { version = "9.8.7", path = "crates/crowprims-testkit" }', 1))
PY
expect_fail_with 'unpublished workspace dependency crowprims-testkit' "$ws/scripts/check-version.sh"
cp "$fixture_dir/Cargo.toml.good" "$ws/Cargo.toml"

# Negative control 3: published internal path dependency version mismatch (and missing '=' exact pin on crowprims-store).
python3 -I -B - "$ws/Cargo.toml" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('crowprims-store = { version = "=9.8.7"', 'crowprims-store = { version = "9.8.7"', 1))
PY
expect_fail_with "published workspace dependency crowprims-store" "$ws/scripts/check-version.sh"
cp "$fixture_dir/Cargo.toml.good" "$ws/Cargo.toml"

python3 -I -B - "$ws/Cargo.toml" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('crowprims-sessions = { version = "9.8.7"', 'crowprims-sessions = { version = "=9.8.7"', 1))
PY
expect_fail_with "published workspace dependency crowprims-sessions" "$ws/scripts/check-version.sh"
cp "$fixture_dir/Cargo.toml.good" "$ws/Cargo.toml"

# Negative control 4: member crate stops inheriting version.workspace = true.
cp "$ws/crates/crowprims-store/Cargo.toml" "$fixture_dir/store.toml.good"
python3 -I -B - "$ws/crates/crowprims-store/Cargo.toml" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace("version.workspace = true", 'version = "9.8.7"', 1))
PY
expect_fail_with 'must set version.workspace = true' "$ws/scripts/check-version.sh"
cp "$fixture_dir/store.toml.good" "$ws/crates/crowprims-store/Cargo.toml"

"$ws/scripts/check-version.sh" >/dev/null
echo '[ok] version-sync and check-version controls passed'
