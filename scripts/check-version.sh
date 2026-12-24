#!/usr/bin/env bash
# Version consistency check for crowprims
# Validates that VERSION matches the Cargo workspace version, the release
# notes, and the workspace path-dependency versions.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

VERSION_FILE="$PROJECT_ROOT/VERSION"
CARGO_TOML="$PROJECT_ROOT/Cargo.toml"
CHANGELOG="$PROJECT_ROOT/CHANGELOG.md"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

error() {
	echo -e "${RED}[ERROR]${NC} $*" >&2
}

warn() {
	echo -e "${YELLOW}[WARN]${NC} $*" >&2
}

ok() {
	echo -e "${GREEN}[OK]${NC} $*"
}

info() {
	echo "[INFO] $*"
}

if [[ ! -f "$VERSION_FILE" ]]; then
	error "VERSION file not found: $VERSION_FILE"
	exit 1
fi

VERSION_FROM_FILE=$(tr -d '[:space:]' <"$VERSION_FILE")

if [[ -z "$VERSION_FROM_FILE" ]]; then
	error "VERSION file is empty"
	exit 1
fi

if ! echo "$VERSION_FROM_FILE" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?(\+[a-zA-Z0-9.-]+)?$'; then
	error "VERSION file contains invalid semver: $VERSION_FROM_FILE"
	exit 1
fi

ok "VERSION file: $VERSION_FROM_FILE"

if [[ ! -f "$CARGO_TOML" ]]; then
	error "Cargo.toml not found: $CARGO_TOML"
	exit 1
fi

VERSION_FROM_CARGO=$(
	python3 -I -B - "$CARGO_TOML" <<'PY'
import pathlib, sys, tomllib
data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text())
print(data.get("workspace", {}).get("package", {}).get("version", ""))
PY
)

if [[ -z "$VERSION_FROM_CARGO" ]]; then
	error "Could not extract version from Cargo.toml [workspace.package]"
	exit 1
fi

ok "Cargo.toml workspace version: $VERSION_FROM_CARGO"

if [[ "$VERSION_FROM_FILE" != "$VERSION_FROM_CARGO" ]]; then
	error "Version mismatch!"
	error "  VERSION file:    $VERSION_FROM_FILE"
	error "  Cargo.toml:      $VERSION_FROM_CARGO"
	error ""
	error "Run 'make version-sync' to sync Cargo.toml to VERSION file"
	exit 1
fi

ok "VERSION matches Cargo.toml workspace version"

if [[ ! -f "$CHANGELOG" ]]; then
	error "CHANGELOG.md not found: $CHANGELOG"
	exit 1
fi
if grep -qE "^## \[?${VERSION_FROM_FILE}\]?" "$CHANGELOG"; then
	ok "CHANGELOG.md has entry for $VERSION_FROM_FILE"
else
	error "CHANGELOG.md does not have an entry for $VERSION_FROM_FILE"
	exit 1
fi

RELEASE_NOTES="$PROJECT_ROOT/RELEASE_NOTES.md"
if [[ ! -f "$RELEASE_NOTES" ]]; then
	error "RELEASE_NOTES.md not found: $RELEASE_NOTES"
	exit 1
fi
if grep -qE "^## v${VERSION_FROM_FILE}( |$)" "$RELEASE_NOTES"; then
	ok "RELEASE_NOTES.md has heading for v$VERSION_FROM_FILE"
else
	error "RELEASE_NOTES.md has no heading for v$VERSION_FROM_FILE"
	exit 1
fi

info "Checking workspace member Cargo.toml files and internal path-dependency versions..."

if ! python3 -I -B - "$PROJECT_ROOT" "$VERSION_FROM_FILE" <<'PY'; then
import pathlib, sys, tomllib

root = pathlib.Path(sys.argv[1])
expected_version = sys.argv[2]
root_data = tomllib.loads((root / "Cargo.toml").read_text())

members_file = root / "config" / "release" / "workspace-members.txt"
declared_members = [
    line.strip()
    for line in members_file.read_text().splitlines()
    if line.strip() and not line.strip().startswith("#")
]
publishable_file = root / "config" / "release" / "publishable-crates.txt"
publishable_crates = {
    line.strip()
    for line in publishable_file.read_text().splitlines()
    if line.strip() and not line.strip().startswith("#")
}

crate_dirs = sorted(p for p in (root / "crates").iterdir() if p.is_dir() and (p / "Cargo.toml").is_file())
seen_names = set()
failed_crates = []
for crate_dir in crate_dirs:
    crate_toml = crate_dir / "Cargo.toml"
    data = tomllib.loads(crate_toml.read_text())
    pkg = data.get("package", {})
    name = pkg.get("name", crate_dir.name)
    seen_names.add(name)
    ver_field = pkg.get("version")
    if isinstance(ver_field, dict) and ver_field.get("workspace") is True:
        print(f"\033[0;32m[OK]\033[0m   {name}: using workspace version")
    else:
        print(f"\033[0;31m[ERROR]\033[0m   {name}: must set version.workspace = true (got {ver_field!r})", file=sys.stderr)
        failed_crates.append(name)

missing_members = [m for m in declared_members if m not in seen_names]
if missing_members:
    print(f"\033[0;31m[ERROR]\033[0m Missing Cargo.toml for declared workspace member(s): {', '.join(missing_members)}", file=sys.stderr)
    sys.exit(1)

if failed_crates:
    print("\033[0;31m[ERROR]\033[0m Update all workspace member Cargo.toml files to use: version.workspace = true", file=sys.stderr)
    sys.exit(1)

print("\033[0;32m[OK]\033[0m All crates use workspace version")

ws_deps = root_data.get("workspace", {}).get("dependencies", {})
exact_pin_crates = {"crowprims-store"}
dep_mismatch = False
for dep_name, spec in sorted(ws_deps.items()):
    if not isinstance(spec, dict) or "path" not in spec:
        continue
    target_pkg = spec.get("package", dep_name)
    dep_ver = spec.get("version")
    if target_pkg in publishable_crates:
        want_dep_ver = f"={expected_version}" if target_pkg in exact_pin_crates else expected_version
        if dep_ver != want_dep_ver:
            print(
                f"\033[0;31m[ERROR]\033[0m published workspace dependency {dep_name} (path={spec['path']!r}) "
                f"version {dep_ver!r} does not match required {want_dep_ver!r}",
                file=sys.stderr,
            )
            dep_mismatch = True
    else:
        if dep_ver is not None:
            print(
                f"\033[0;31m[ERROR]\033[0m unpublished workspace dependency {dep_name} (path={spec['path']!r}) "
                f"must omit version so cargo package strips path-only dev-dependencies (got {dep_ver!r})",
                file=sys.stderr,
            )
            dep_mismatch = True

if dep_mismatch:
    print("\033[0;31m[ERROR]\033[0m Fix workspace internal path-dependency versions (run 'make version-sync' for published crates)", file=sys.stderr)
    sys.exit(1)

print("\033[0;32m[OK]\033[0m Workspace path-dependency versions match")

lock_file = root / "Cargo.lock"
if lock_file.is_file():
    lock_data = tomllib.loads(lock_file.read_text(encoding="utf-8"))
    lock_members = {
        pkg["name"]: pkg.get("version")
        for pkg in lock_data.get("package", [])
        if isinstance(pkg, dict) and pkg.get("name") in declared_members and "source" not in pkg
    }
    lock_failed = False
    for member in declared_members:
        if member not in lock_members:
            print(
                f"\033[0;31m[ERROR]\033[0m Cargo.lock is missing workspace member entry for {member}",
                file=sys.stderr,
            )
            lock_failed = True
        elif lock_members[member] != expected_version:
            print(
                f"\033[0;31m[ERROR]\033[0m Cargo.lock workspace member {member} version {lock_members[member]!r} "
                f"does not match VERSION {expected_version} (run 'make version-sync')",
                file=sys.stderr,
            )
            lock_failed = True
    if lock_failed:
        sys.exit(1)
    print("\033[0;32m[OK]\033[0m Cargo.lock workspace member versions match")
PY
	exit 1
fi

echo ""
ok "Version consistency check passed"
