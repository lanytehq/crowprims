VERSION_FILE := VERSION

.PHONY: all help build test fmt fmt-check lint schema check-controllers-v0 deny precommit check clean demo-release demo-recovery-census demo-session-census version-set version-sync version-check version-patch version-minor version-major release-guard-tag-version

all: check

help:
	@echo "crowprims - host-side harness session discovery"
	@echo "  check                Run formatting, lint, tests, and dependency policy"
	@echo "  schema               Meta-validate repository schemas with goneat"
	@echo "  check-controllers-v0 Validate controllers/v0 schemas, fixtures, semantics, and packet-v1"
	@echo "  demo-release         Deterministic synthetic release walkthrough (primary)"
	@echo "  demo-recovery-census Deterministic 2,500-session mixed-harness recovery proof"
	@echo "  demo-session-census  List recent sessions from this host as JSON (live operator check; output stays local)"
	@echo "  version-set V=X.Y.Z  Set VERSION file (only bump path; use version-sync after)"
	@echo "  version-sync         Sync Cargo workspace versions from VERSION file"
	@echo "  version-check        Validate version consistency across files"
	@echo "  version-patch        Bump patch version (0.1.0 -> 0.1.1)"
	@echo "  version-minor        Bump minor version (0.1.0 -> 0.2.0)"
	@echo "  version-major        Bump major version (0.1.0 -> 1.0.0)"
	@echo "  release-guard-tag-version  Verify tag matches VERSION (CROWPRIMS_RELEASE_KEY or exact HEAD tag)"

build:
	cargo build --workspace --locked

test:
	cargo test --workspace --locked
	cargo test --workspace --all-features --locked

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy --workspace --all-targets --all-features -- -D warnings

schema:
	goneat validate schemas --enable-meta --fail-on high

check-controllers-v0:
	python3 -I tools/validate-controllers-v0.py

deny:
	cargo deny check

precommit: fmt-check lint schema check-controllers-v0

check: precommit test deny

clean:
	cargo clean

demo-release:
	cargo run --locked -p crowprims-sessions --example release_demo

demo-recovery-census:
	cargo test --locked -p crowprims-sessions --test recovery complete_scan_can_return_a_truncated_newest_shortlist -- --nocapture

demo-session-census:
	cargo run --locked -p crowprims-cli -- list --since-hours 168 --json

# -----------------------------------------------------------------------------
# Version
# -----------------------------------------------------------------------------
#
# The VERSION file is the single source of truth. Never hand-edit crate
# versions: bump only through these targets, then run version-check.
#
# Workflow:
# 1. Pre-tag: make version-set V=X.Y.Z && make version-sync && make version-check
# 2. Tag and push: git tag vX.Y.Z && git push origin vX.Y.Z
# 3. Wait for the release workflow to open a draft release
#
# There is intentionally no release-preflight target: the tag plus the
# release workflow's draft (with local maintainer signing) is the path.

version-minor: ## Bump minor version (0.1.0 -> 0.2.0)
	@current=$$(cat $(VERSION_FILE)); \
	major=$$(echo $$current | cut -d. -f1); \
	minor=$$(echo $$current | cut -d. -f2); \
	patch=$$(echo $$current | cut -d. -f3 | cut -d- -f1); \
	new_minor=$$((minor + 1)); \
	new_version="$$major.$$new_minor.0"; \
	echo "$$new_version" > $(VERSION_FILE); \
	echo "Version bumped: $$current -> $$new_version"

version-major: ## Bump major version (0.1.0 -> 1.0.0)
	@current=$$(cat $(VERSION_FILE)); \
	major=$$(echo $$current | cut -d. -f1); \
	new_major=$$((major + 1)); \
	new_version="$$new_major.0.0"; \
	echo "$$new_version" > $(VERSION_FILE); \
	echo "Version bumped: $$current -> $$new_version"

version-patch: ## Bump patch version (0.1.0 -> 0.1.1)
	@current=$$(cat $(VERSION_FILE)); \
	major=$$(echo $$current | cut -d. -f1); \
	minor=$$(echo $$current | cut -d. -f2); \
	patch=$$(echo $$current | cut -d. -f3); \
	new_patch=$$((patch + 1)); \
	new_version="$$major.$$minor.$$new_patch"; \
	echo "$$new_version" > $(VERSION_FILE); \
	echo "Version bumped: $$current -> $$new_version"

version-set: ## Set explicit version (V=X.Y.Z)
	@if [ -z "$(V)" ]; then \
		echo "Usage: make version-set V=1.2.3"; \
		exit 1; \
	fi
	@echo "$(V)" > $(VERSION_FILE)
	@echo "Version set to $(V)"

version-sync: ## Sync VERSION file to Cargo workspace
	@ver=$$(tr -d ' \t\r\n' < $(VERSION_FILE)); \
	if cargo set-version -V >/dev/null 2>&1; then \
		cargo set-version --workspace "$$ver"; \
		echo "[ok] Synced Cargo workspace to $$ver"; \
	else \
		python3 -c "import pathlib, re, sys; \
ver = sys.argv[1]; \
p = pathlib.Path('Cargo.toml'); \
text = p.read_text(); \
text, n = re.subn(r'(?m)^version = \"[^\"]*\"', 'version = \"%s\"' % ver, text, count=1); \
text, m = re.subn(r'(?m)^(crowprims-(sessions|testkit) = \{ version = \")[^\"]*(\")', r'\g<1>%s\g<3>' % ver, text); \
p.write_text(text); \
print('[ok] Synced Cargo workspace to %s' % ver)" "$$ver"; \
	fi

version-check: ## Validate version consistency across files
	@echo "Checking version consistency..."
	@./scripts/check-version.sh

release-guard-tag-version: ## Verify tag matches VERSION (CROWPRIMS_RELEASE_KEY or exact HEAD tag)
	./scripts/release-guard-tag-version.sh
