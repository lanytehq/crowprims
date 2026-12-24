SHELL := bash
VERSION_FILE := VERSION

.PHONY: all help build test fmt fmt-check lint schema check-controllers-v0 deny precommit check prepush pr-final clean demo-release demo-recovery-census demo-session-census version-set version-sync version-check version-patch version-minor version-major
.PHONY: content-check license-check source-check jq-portability workflow-pin doctor surface-scan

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
	@echo "  content-check        Refuse local paths, private keys, tokens and commit markers in tracked files"
	@echo "  license-check        Verify LICENSE/NOTICE files, NC LLC wording, and licvet SPDX coverage"
	@echo "  source-check         Verify HEAD release source is inert for Cargo and crate publishability matches plan"
	@echo "  prepush              Run check plus optional surface-scan before pushing"
	@echo "  pr-final             Run check plus required surface-scan (needs CROWPRIMS_SURFACE_PR_TEXT)"
	@echo "  workflow-pin         Every workflow matches its reviewed digest and is read-only (CROWPRIMS_YAMLPRIMS_BIN)"
	@echo "  release-check        Package publishable crates locally without compiling or publishing"
	@echo "  release-tooling-test Synthetic release-tooling controls (no operator keys or credentials)"
	@echo "  release-*            Release ceremony targets; see RELEASE_CHECKLIST.md"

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
	python3 -I -B tools/validate-controllers-v0.py

deny:
	cargo deny check

precommit: fmt-check lint schema check-controllers-v0

check: precommit test deny content-check license-check source-check jq-portability

prepush: check surface-scan ## Run check plus optional surface-scan

pr-final: check ## Run check plus required PR surface-scan (needs LIMENSAFE_CATALOG_PATH and CROWPRIMS_SURFACE_PR_TEXT)
	@CROWPRIMS_SURFACE_SCAN_REQUIRED=1 scripts/surface-scan.sh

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
# Pre-tag: make version-set V=X.Y.Z && make version-sync && make version-check.
# Tagging, staging, signing and publication follow RELEASE_CHECKLIST.md.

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

version-sync: ## Sync VERSION file to Cargo workspace and Cargo.lock
	@ver=$$(tr -d ' \t\r\n' < $(VERSION_FILE)); \
	python3 -I -B scripts/version-sync.py "$$ver"

version-check: ## Validate version consistency across files
	@echo "Checking version consistency..."
	@./scripts/check-version.sh

# -----------------------------------------------------------------------------
# Hygiene and workflow guards
# -----------------------------------------------------------------------------

# Vocabulary-free shapes only (local paths, keys, tokens, commit markers) in
# committed blobs at HEAD.
content-check: ## Refuse local paths, private keys, tokens and commit markers in tracked files
	@python3 -I -B scripts/content-check.py

license-check: ## Verify LICENSE/NOTICE files, NC LLC wording, and licvet SPDX coverage
	@scripts/license-check.sh

source-check: ## Verify HEAD release source is inert for Cargo and crate publishability matches plan
	@python3 -I -B scripts/release-source-check.py HEAD

jq-portability: ## jq variables are valid in jq 1.6 and 1.7; scripts parse under bash 3.2
	@scripts/jq-portability.sh

# The workflow checkers read YAML only through the yamlprims CLI named by
# CROWPRIMS_YAMLPRIMS_BIN (absolute path; no PATH lookup). See
# config/yamlprims-cli.txt.
workflow-pin: ## Every workflow matches its reviewed digest and is read-only (needs CROWPRIMS_YAMLPRIMS_BIN)
	python3 -I -B scripts/release-workflow-pin.py check

doctor: ## Report host tool versions against the recommended minimums (DOCTOR_SCOPE=release|dev)
	@scripts/doctor.sh $(or $(DOCTOR_SCOPE),release)

# The public-surface scan uses limensafe with a maintainer catalog named by
# LIMENSAFE_CATALOG_PATH, outside this repository. It never runs in CI.
surface-scan: ## Public-surface scan (tree, commit messages, branch) when LIMENSAFE_CATALOG_PATH is set
	@scripts/surface-scan.sh

# -----------------------------------------------------------------------------
# Release (crucible PDR-0008 identity, PDR-0010 publication, PDR-0011 crates.io)
# -----------------------------------------------------------------------------
#
# A release is one signed annotated tag, vX.Y.Z, at a commit of main. The tag
# is an explicit input (CROWPRIMS_RELEASE_TAG); it is never derived from
# VERSION, git describe or the branch. A bare RELEASE_TAG and the retired
# CROWPRIMS_RELEASE_KEY are refused from any origin.
#
# Maintainer inputs (local environment; never in this tree):
#   CROWPRIMS_RELEASE_TAG             vX.Y.Z
#   CROWPRIMS_TAG_MESSAGE_DIR         per-release message directory ending in the tag
#   CROWPRIMS_DECERNOR_BIN            absolute path to decernor >= 0.1.8 (no fallback)
#   CROWPRIMS_YAMLPRIMS_BIN           absolute path to the yamlprims CLI (no fallback)
#   CROWPRIMS_TAGGER_NAME/EMAIL       the committed tagger identity
#   CROWPRIMS_PGP_KEY_ID              the committed signing subkey followed by !
#   CROWPRIMS_GPG_HOMEDIR             external GPG home
#   CROWPRIMS_GPG_SIGNING_FINGERPRINT the approved primary fingerprint
#   CROWPRIMS_MINISIGN_KEY            minisign secret key locator (signing only)
#   CROWPRIMS_MINISIGN_PUB_EXPORT     approved minisign public key (first pin export only)
#   CROWPRIMS_RELEASE_ANCHOR_FILE     external ceremony anchor record
#   CROWPRIMS_RELEASE_RECORD_FILE     external pre-publication record (or CROWPRIMS_RELEASE_EVIDENCE_ROOT)
#   CROWPRIMS_RELEASE_LATEST          publication intent boolean (default true)
#   CROWPRIMS_RELEASE_PRERELEASE      publication intent boolean (default false)
#   CROWPRIMS_CARGO_TOKEN_FILE        external crates.io token file (crates.io step only)
#
# The public pins are committed (docs/security, keys/, config/release) and
# every verify and staging step reads them from the tagged commit. CI holds
# no signing, release or registry authority; publication is a local maintainer step.

# Release stages must not overlap under `make -j`.
.NOTPARALLEL:

ifneq ($(origin RELEASE_TAG),undefined)
$(error RELEASE_TAG is not accepted; set CROWPRIMS_RELEASE_TAG=vX.Y.Z)
endif
ifneq ($(origin CROWPRIMS_RELEASE_KEY),undefined)
$(error CROWPRIMS_RELEASE_KEY is retired; set CROWPRIMS_RELEASE_TAG=vX.Y.Z)
endif
REQUIRE_RELEASE_TAG = @if [ -z "$(CROWPRIMS_RELEASE_TAG)" ]; then \
	echo "error: CROWPRIMS_RELEASE_TAG=vX.Y.Z is required"; exit 1; fi

DIST_RELEASE := dist/release
DIST_PUBLISHED := dist/published
DIST_CRATES := dist/crates

.PHONY: release-tooling-test release-check release-github-preflight release-preflight release-prepare-tag-message release-tag
.PHONY: release-push-tag release-verify-tag release-verify-remote-tag release-record-anchor release-env-reset release-env-check
.PHONY: release-export-pin release-validate-pin release-insert-anchors release-crates-list release-source-check
.PHONY: release-crates-fetch release-crate-dry-run release-crate-publish release-crates-clean release-clean
.PHONY: release-download release-notes release-checksums release-create-draft release-stage release-sign release-verify
.PHONY: release-upload release-publish release-verify-publication release release-stage-published

release-tooling-test: ## Synthetic release-tooling controls (no operator keys or credentials)
	scripts/release-tooling-test.sh

release-check: version-check ## Package publishable crates locally (does not compile or publish)
	scripts/check-packages.sh

release-github-preflight: ## Verify the Tag Publish Protection ruleset and immutable releases (read-only)
	scripts/release-github-preflight.sh

release-preflight: ## Pre-tag gate on a clean main synced with origin
	@source scripts/release-decernor.sh && resolve_release_decernor && echo "[ok] checker $$RELEASE_DECERNOR_BIN"
	@source scripts/release-yamlprims.sh && resolve_release_yamlprims && echo "[ok] YAML reader $$RELEASE_YAMLPRIMS_BIN"
	@test -z "$$(git status --porcelain)" || { echo "error: working tree not clean"; git status --short; exit 1; }
	@# The gate builds and tests the tree; no registry credential or token-file
	@# pointer may be present in the environment, Cargo home, or Cargo config.
	@test -z "$${CROWPRIMS_CARGO_TOKEN_FILE+x}" || { echo "error: unset CROWPRIMS_CARGO_TOKEN_FILE before release-preflight; export it only at crates.io publication"; exit 1; }
	@leaked_tokens="$$(compgen -e -X '!CARGO_REGISTRIES_*_TOKEN' || true)"; \
	test -z "$${CARGO_REGISTRY_TOKEN+x}$$leaked_tokens" || { echo "error: unset CARGO_REGISTRY_TOKEN / CARGO_REGISTRIES_*_TOKEN"; exit 1; }
	python3 -I -B scripts/check-registry-config.py --forbid-tokens
	@test "$$(git symbolic-ref --quiet --short HEAD)" = main || { echo "error: release from main"; exit 1; }
	git fetch --quiet origin main
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "error: HEAD differs from origin/main"; exit 1; }
	python3 -I -B scripts/release-prepare-tag-message.py --validate-commit-footer HEAD
	scripts/release-github-preflight.sh
	@# The source to be tagged must be inert for Cargo before anything builds it.
	python3 -I -B scripts/release-source-check.py HEAD
	CROWPRIMS_LICENSE_CHECK_REQUIRED=1 scripts/license-check.sh
	$(MAKE) check version-check workflow-pin release-tooling-test release-check
	CROWPRIMS_SURFACE_SCAN_REQUIRED=1 CROWPRIMS_SURFACE_SCOPE=release scripts/surface-scan.sh
	@ver="$$(tr -d ' \t\r\n' < $(VERSION_FILE))"; \
	notes="docs/releases/v$$ver.md"; \
	test -f "$$notes" || { echo "error: $$notes is required"; exit 1; }; \
	grep -q "^## \[$$ver\]" CHANGELOG.md || { echo "error: CHANGELOG.md has no [$$ver] section"; exit 1; }; \
	grep -q "^\[$$ver\]: " CHANGELOG.md || { echo "error: CHANGELOG.md has no [$$ver] compare link"; exit 1; }
	@echo "[ok] release preflight; next: make release-prepare-tag-message"

release-prepare-tag-message: ## Prepare the tag annotation message (outside the repo, pre-seeded from release notes + HEAD footer)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-tag-operator.sh prepare-message

release-tag: ## Create the release tag, signed and local only
	$(REQUIRE_RELEASE_TAG)
	scripts/release-tag-operator.sh local-tag

release-push-tag: ## Push the verified release tag, then verify it
	$(REQUIRE_RELEASE_TAG)
	scripts/release-tag-operator.sh remote-push

release-verify-tag: ## Verify the local release tag against the committed pin
	$(REQUIRE_RELEASE_TAG)
	scripts/release-verify-tag.sh

release-verify-remote-tag: ## Verify the pushed release tag against the committed pin and GitHub
	$(REQUIRE_RELEASE_TAG)
	scripts/release-verify-published-tag.sh

release-record-anchor: ## Record the approved tag object and commit (no overwrite)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-record-anchor.sh

# The calling shell must run the reset itself: eval "$$(make -s release-env-reset)"
release-env-reset: ## Print the unset line for every per-release variable
	@scripts/release-env.sh reset

release-env-check: ## Refuse per-release values that belong to another release
	$(REQUIRE_RELEASE_TAG)
	scripts/release-env.sh check

release-export-pin: ## One time: write the public pins for review (refuses overwrite)
	scripts/release-export-pin.sh

release-validate-pin: ## Validate the committed public pins and anchors
	scripts/release-validate-pin.sh

release-insert-anchors: ## Derive the fingerprint anchors with decernor (refuses overwrite)
	scripts/release-insert-anchors.sh

release-crates-list: ## List the published crates in registry order
	@python3 -I -B scripts/release-crates.py list

release-source-check: ## The tagged release source is inert for Cargo (git plumbing only)
	$(REQUIRE_RELEASE_TAG)
	@commit="$$(git rev-parse --verify --quiet "refs/tags/$(CROWPRIMS_RELEASE_TAG)^{commit}")" || { echo "error: $(CROWPRIMS_RELEASE_TAG) is absent"; exit 1; }; \
	python3 -I -B scripts/release-source-check.py "$$commit"

release-crates-fetch: ## Fetch one crate's CI package verification (CRATE=name)
	$(REQUIRE_RELEASE_TAG)
	@test -n "$(CRATE)" || { echo "error: CRATE=<name> is required"; exit 1; }
	/bin/bash scripts/release-crates-fetch.sh "$(CROWPRIMS_RELEASE_TAG)" "$(CRATE)" "$(DIST_CRATES)"

release-crate-dry-run: ## Match the local package to the CI-verified archive (CRATE=name; no upload)
	$(REQUIRE_RELEASE_TAG)
	@test -n "$(CRATE)" || { echo "error: CRATE=<name> is required"; exit 1; }
	CROWPRIMS_CRATE_RECORDS="$(abspath $(DIST_CRATES))" /bin/bash scripts/release-crate-publish.sh "$(CRATE)"

release-crate-publish: ## Publish one crate through the release credential provider (CRATE=name; maintainer)
	$(REQUIRE_RELEASE_TAG)
	@test -n "$(CRATE)" || { echo "error: CRATE=<name> is required"; exit 1; }
	CROWPRIMS_CRATE_RECORDS="$(abspath $(DIST_CRATES))" /bin/bash scripts/release-crate-publish.sh --publish "$(CRATE)"

release-crates-clean: ## Remove dist/crates
	rm -rf "$(DIST_CRATES)"

release-clean: release-crates-clean ## Remove dist/release, dist/published, their staging anchors, and dist/crates
	rm -rf "$(DIST_RELEASE)" "$(DIST_RELEASE).anchor" "$(DIST_PUBLISHED)" "$(DIST_PUBLISHED).anchor"

release-download: ## Fetch the exact successful tag-workflow artifacts
	$(REQUIRE_RELEASE_TAG)
	scripts/release-fetch-ci-artifacts.sh "$(CROWPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-notes: ## Stage cut notes and public material from the tagged commit
	$(REQUIRE_RELEASE_TAG)
	scripts/release-stage-public.sh "$(DIST_RELEASE)"

release-checksums: ## Generate SHA256SUMS and SHA512SUMS
	$(REQUIRE_RELEASE_TAG)
	scripts/generate-checksums.sh "$(DIST_RELEASE)" "$(CROWPRIMS_RELEASE_TAG)"

release-create-draft: ## Create the draft release from the checksummed set
	$(REQUIRE_RELEASE_TAG)
	scripts/release-create-draft.sh "$(CROWPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-stage: ## Clean -> download -> stage -> checksums -> draft (unsigned; inspect before signing)
	$(REQUIRE_RELEASE_TAG)
	$(MAKE) release-clean
	$(MAKE) release-download
	$(MAKE) release-notes
	$(MAKE) release-checksums
	$(MAKE) release-create-draft
	@echo "[ok] unsigned draft staged in $(DIST_RELEASE); inspect SHA256SUMS, then run: make release-sign release-upload release-publish"

release-sign: ## Sign both checksum manifests with minisign and OpenPGP
	$(REQUIRE_RELEASE_TAG)
	scripts/sign-release-assets.sh "$(CROWPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-verify: ## Verify checksums, staged public material and signatures
	$(REQUIRE_RELEASE_TAG)
	scripts/verify-checksums.sh "$(DIST_RELEASE)"
	scripts/verify-staged-public.sh "$(DIST_RELEASE)"
	scripts/verify-signatures.sh "$(DIST_RELEASE)"

release-upload: release-verify ## Upload the signed set to the draft
	scripts/upload-release-assets.sh "$(CROWPRIMS_RELEASE_TAG)" "$(DIST_RELEASE)"

release-publish: ## Record, recheck, publish and verify the immutable release (maintainer)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-publish.sh "$(DIST_RELEASE)"

release-verify-publication: ## Re-read the published release against the pre-publication record (changes nothing)
	$(REQUIRE_RELEASE_TAG)
	scripts/release-verify-publication.sh "$(DIST_RELEASE)"

release: ## Clean -> download -> stage -> checksums -> draft -> sign -> upload
	$(REQUIRE_RELEASE_TAG)
	$(MAKE) release-stage
	$(MAKE) release-sign
	$(MAKE) release-upload
	@echo "[ok] signed draft staged; make release-publish publishes and verifies it"

release-stage-published: ## Download and verify the published GitHub release into dist/published
	$(REQUIRE_RELEASE_TAG)
	rm -rf "$(DIST_PUBLISHED)" "$(DIST_PUBLISHED).anchor"
	scripts/release-stage-published.sh "$(CROWPRIMS_RELEASE_TAG)" "$(DIST_PUBLISHED)"
