#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check a release workflow's read-only boundary on the parsed YAML.

Every rule applies to decoded values (quoting, escapes, flow style and folded
scalars cannot hide anything), with shell continuations joined and comment
lines removed before commands are matched. Usage:
  release-workflow-permissions.py check FILE
  release-workflow-permissions.py mutations FILE   (each mutation must fail)
FILE is one of the reviewed workflows in PROFILES (release.yml or
crates-verify.yml, by file name); any other file is refused. YAML is read by
the yamlprims CLI (CROWPRIMS_YAMLPRIMS_BIN) through scripts/yaml_json.py;
check_data() applies the same rules to an already parsed workflow, which the
structural mutation controls use.
"""

import os
import sys

# Import the standard library only: never a module from this script's
# directory or the working directory. The YAML helper is compiled from its
# source bytes so an untracked __pycache__ .pyc can never execute.
_here = os.path.dirname(os.path.abspath(__file__))
_untrusted = {os.path.realpath(p) for p in (_here, os.getcwd())}
sys.path[:] = [p for p in sys.path if p not in ("", ".") and os.path.realpath(p) not in _untrusted]
sys.dont_write_bytecode = True
import copy  # noqa: E402
import re  # noqa: E402
import types  # noqa: E402


def _load_reader():
    path = os.path.join(_here, "yaml_json.py")
    with open(path, "rb") as handle:
        source = handle.read()
    module = types.ModuleType("crowprims_yaml_json")
    module.__file__ = path
    exec(compile(source, path, "exec", dont_inherit=True), module.__dict__)
    return module


yaml_json = _load_reader()

ACTIONS = {"actions/checkout", "actions/upload-artifact", "dtolnay/rust-toolchain"}
RUNNERS = {"ubuntu-24.04", "macos-15", "windows-2025", "ubuntu-latest-arm64-s", "windows-latest-arm64-s"}
SBOM_IMAGE = "ghcr.io/fulmenhq/sbom-tools@sha256:954267f9aca809b89af42bb97471a3c4d7b93c385c5625829b244b17b252fbde"
PLATFORMS_FILE = os.path.join(_here, "..", "config", "release", "binary-platforms.txt")
MANDATORY = (
    '(cd "$tool_dir" && sha256sum --check "$GITHUB_WORKSPACE/config/release/decernor-ci-sha256.txt")',
    "./scripts/release-restore-tag-ref.sh",
    "./scripts/release-validate-pin.sh",
    "./scripts/verify-pinned-tag.sh",
    "python3 -I scripts/release-source-check.py",
)
FORBIDDEN_COMMANDS = re.compile(
    r"(?i)(^|[\s;&|(`$=])[\\$'\"]*(?:[^\s;&|()`'\"]*/)?['\"]?gh['\"]?(\s|$)"
    r"|\bcargo\b[^\n]*\bpublish\b"
    r"|api/v1/crates|uploads\.github\.com|api\.github\.com/repos/[^\s\"']*/releases"
)
CHECKOUT_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
UPLOAD_ARTIFACT_ACTION = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
RUST_TOOLCHAIN_ACTION = "dtolnay/rust-toolchain@6c977a6ca4077a0ceb28ffbe03f59d46e9ac8772"

VERIFY_OUTPUTS = {
    "version": "${{ steps.identity.outputs.version }}",
    "object": "${{ steps.identity.outputs.object }}",
    "commit": "${{ steps.identity.outputs.commit }}",
}

PROFILES = {
    "release.yml": {
        "trigger": {"push": {"tags": ["v*"]}},
        "workflow_env": {"CARGO_TERM_COLOR": "always", "RUST_TOOLCHAIN": "1.89.0"},
        "verify_outputs": VERIFY_OUTPUTS,
        "require_build_cli": True,
        "images": [SBOM_IMAGE],
        "boundary": "release-identity.json",
        "verify_steps": [
            {
                "uses": CHECKOUT_ACTION,
                "with": {"persist-credentials": False, "fetch-depth": 0},
                "env": None,
            },
            {
                "env": None,
                "run": [
                    "set -euo pipefail",
                    "scripts/ci-install-yamlprims.sh python3",
                    'tool_dir="$(mktemp -d "$RUNNER_TEMP/decernor.XXXXXX")"',
                    'name="$(awk \'{print $2}\' config/release/decernor-ci-sha256.txt)"',
                    'version="${name#decernor_}"',
                    'version="${version%%_*}"',
                    'curl --proto \'=https\' --tlsv1.2 --fail --silent --show-error --location --retry 3   "https://github.com/3leaps/decernor/releases/download/v${version}/${name}"   --output "$tool_dir/$name"',
                    '(cd "$tool_dir" && sha256sum --check "$GITHUB_WORKSPACE/config/release/decernor-ci-sha256.txt")',
                    'tar -xzf "$tool_dir/$name" -C "$tool_dir" decernor',
                    'echo "CROWPRIMS_DECERNOR_BIN=$tool_dir/decernor" >> "$GITHUB_ENV"',
                ],
            },
            {
                "env": {
                    "GITHUB_TOKEN": "${{ github.token }}",
                    "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                },
                "run": [
                    "set -euo pipefail",
                    "./scripts/release-restore-tag-ref.sh",
                    "source scripts/release-decernor.sh",
                    "resolve_release_decernor",
                    "export RELEASE_DECERNOR_BIN",
                    "./scripts/release-validate-pin.sh",
                    "./scripts/verify-pinned-tag.sh",
                    'python3 -I scripts/release-source-check.py "$(git rev-parse "refs/tags/$CROWPRIMS_RELEASE_TAG^{commit}")"',
                    'version="$(tr -d \'\\r\\n\' < VERSION)"',
                    'object="$(git rev-parse "refs/tags/$CROWPRIMS_RELEASE_TAG")"',
                    'commit="$(git rev-parse "refs/tags/$CROWPRIMS_RELEASE_TAG^{}")"',
                    "{",
                    'echo "version=$version"',
                    'echo "object=$object"',
                    'echo "commit=$commit"',
                    '} >> "$GITHUB_OUTPUT"',
                    'printf \'{"tag":"%s","object":"%s","commit":"%s"}\\n\'   "$CROWPRIMS_RELEASE_TAG" "$object" "$commit" > release-identity.json',
                ],
            },
            {
                "uses": UPLOAD_ARTIFACT_ACTION,
                "with": {
                    "name": "release-identity",
                    "if-no-files-found": "error",
                    "retention-days": 30,
                    "path": "release-identity.json\nLICENSE-MIT\nLICENSE-APACHE\nNOTICE\n",
                },
                "env": None,
            },
        ],
        "jobs": {
            "build-cli": [
                {
                    "uses": CHECKOUT_ACTION,
                    "with": {
                        "persist-credentials": False,
                        "ref": "${{ needs.verify.outputs.commit }}",
                    },
                    "env": None,
                },
                {
                    "env": {
                        "GITHUB_TOKEN": "${{ github.token }}",
                        "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                        "CROWPRIMS_EXPECTED_TAG_OBJECT": "${{ needs.verify.outputs.object }}",
                        "EXPECTED_COMMIT": "${{ needs.verify.outputs.commit }}",
                    },
                    "run": [
                        "./scripts/release-restore-tag-ref.sh",
                        'test "$(git rev-parse HEAD)" = "$EXPECTED_COMMIT"',
                    ],
                },
                {
                    "uses": RUST_TOOLCHAIN_ACTION,
                    "with": {"toolchain": "${{ env.RUST_TOOLCHAIN }}"},
                    "env": None,
                },
                {
                    "env": {"TARGET": "${{ matrix.target }}"},
                    "run": [
                        "set -euo pipefail",
                        "host=$(rustc -vV | awk '/^host:/{print $2}')",
                        'test "$host" = "$TARGET"',
                    ],
                },
                {
                    "env": {"TARGET": "${{ matrix.target }}"},
                    "run": [
                        'cargo build --release --locked --target "$TARGET" -p crowprims-cli',
                    ],
                },
                {
                    "env": {
                        "TARGET": "${{ matrix.target }}",
                        "VERSION": "${{ needs.verify.outputs.version }}",
                        "SUFFIX": "${{ matrix.artifact_suffix }}",
                        "ARCHIVE": "${{ matrix.archive }}",
                    },
                    "run": [
                        "set -euo pipefail",
                        "mkdir -p dist/cli",
                        "cp LICENSE-MIT LICENSE-APACHE NOTICE dist/cli/",
                        'if [ "$ARCHIVE" = "zip" ]; then',
                        'cp "target/$TARGET/release/crowprims.exe" dist/cli/crowprims.exe',
                        'powershell.exe -NoProfile -Command "Compress-Archive -Path dist/cli/* -DestinationPath crowprims-${VERSION}-${SUFFIX}.zip"',
                        "else",
                        'cp "target/$TARGET/release/crowprims" dist/cli/crowprims',
                        'COPYFILE_DISABLE=1 tar -czf "crowprims-${VERSION}-${SUFFIX}.tar.gz" -C dist/cli .',
                        "fi",
                    ],
                },
                {
                    "uses": UPLOAD_ARTIFACT_ACTION,
                    "with": {
                        "name": "cli-${{ matrix.artifact_suffix }}",
                        "if-no-files-found": "error",
                        "retention-days": 30,
                        "path": "crowprims-${{ needs.verify.outputs.version }}-${{ matrix.artifact_suffix }}.${{ matrix.archive }}",
                    },
                    "env": None,
                },
            ],
            "source": [
                {
                    "uses": CHECKOUT_ACTION,
                    "with": {
                        "persist-credentials": False,
                        "ref": "${{ needs.verify.outputs.commit }}",
                    },
                    "env": None,
                },
                {
                    "env": {
                        "GITHUB_TOKEN": "${{ github.token }}",
                        "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                        "CROWPRIMS_EXPECTED_TAG_OBJECT": "${{ needs.verify.outputs.object }}",
                        "EXPECTED_COMMIT": "${{ needs.verify.outputs.commit }}",
                    },
                    "run": [
                        "./scripts/release-restore-tag-ref.sh",
                        'test "$(git rev-parse HEAD)" = "$EXPECTED_COMMIT"',
                    ],
                },
                {
                    "env": {
                        "VERSION": "${{ needs.verify.outputs.version }}",
                        "COMMIT": "${{ needs.verify.outputs.commit }}",
                    },
                    "run": [
                        "set -euo pipefail",
                        "git --version",
                        'git archive --format=tar.gz --prefix="crowprims-${VERSION}/" -o "crowprims-${VERSION}-src.tar.gz" "$COMMIT"',
                    ],
                },
                {
                    "uses": UPLOAD_ARTIFACT_ACTION,
                    "with": {
                        "name": "source",
                        "if-no-files-found": "error",
                        "retention-days": 30,
                        "path": "crowprims-${{ needs.verify.outputs.version }}-src.tar.gz",
                    },
                    "env": None,
                },
            ],
            "crate-check": [
                {
                    "uses": CHECKOUT_ACTION,
                    "with": {
                        "persist-credentials": False,
                        "ref": "${{ needs.verify.outputs.commit }}",
                    },
                    "env": None,
                },
                {
                    "env": {
                        "GITHUB_TOKEN": "${{ github.token }}",
                        "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                        "CROWPRIMS_EXPECTED_TAG_OBJECT": "${{ needs.verify.outputs.object }}",
                        "EXPECTED_COMMIT": "${{ needs.verify.outputs.commit }}",
                    },
                    "run": [
                        "set -euo pipefail",
                        "./scripts/release-restore-tag-ref.sh",
                        'test "$(git rev-parse HEAD)" = "$EXPECTED_COMMIT"',
                    ],
                },
                {
                    "uses": RUST_TOOLCHAIN_ACTION,
                    "with": {"toolchain": "${{ env.RUST_TOOLCHAIN }}"},
                    "env": None,
                },
                {
                    "env": {"CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}"},
                    "run": [
                        'scripts/ci-crate-verify.sh crowprims-store "$RUNNER_TEMP/crate-crowprims-store"',
                    ],
                },
                {
                    "uses": UPLOAD_ARTIFACT_ACTION,
                    "with": {
                        "name": "crate-crowprims-store",
                        "if-no-files-found": "error",
                        "retention-days": 30,
                        "path": "${{ runner.temp }}/crate-crowprims-store/",
                    },
                    "env": None,
                },
                {
                    "env": {"CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}"},
                    "run": [
                        'scripts/ci-crate-verify.sh crowprims-controllers "$RUNNER_TEMP/crate-crowprims-controllers"',
                    ],
                },
                {
                    "uses": UPLOAD_ARTIFACT_ACTION,
                    "with": {
                        "name": "crate-crowprims-controllers",
                        "if-no-files-found": "error",
                        "retention-days": 30,
                        "path": "${{ runner.temp }}/crate-crowprims-controllers/",
                    },
                    "env": None,
                },
            ],
            "sbom": [
                {
                    "uses": CHECKOUT_ACTION,
                    "with": {
                        "persist-credentials": False,
                        "ref": "${{ needs.verify.outputs.commit }}",
                    },
                    "env": None,
                },
                {
                    "env": {
                        "GITHUB_TOKEN": "${{ github.token }}",
                        "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                        "CROWPRIMS_EXPECTED_TAG_OBJECT": "${{ needs.verify.outputs.object }}",
                        "EXPECTED_COMMIT": "${{ needs.verify.outputs.commit }}",
                    },
                    "run": [
                        "./scripts/release-restore-tag-ref.sh",
                        'test "$(git rev-parse HEAD)" = "$EXPECTED_COMMIT"',
                    ],
                },
                {
                    "env": {
                        "VERSION": "${{ needs.verify.outputs.version }}",
                        "COMMIT": "${{ needs.verify.outputs.commit }}",
                    },
                    "run": [
                        "set -euo pipefail",
                        "syft dir:. -o cyclonedx-json > sbom-raw.json",
                        'lock="$(sha256sum Cargo.lock | cut -c1-64)"',
                        'jq --arg lock "$lock" --arg commit "$COMMIT"   \'.metadata.properties = ((.metadata.properties // []) + [{name: "crowprims:cargo-lock-sha256", value: $lock}, {name: "crowprims:source-commit", value: $commit}])\'   sbom-raw.json > "sbom-${VERSION}.cdx.json"',
                    ],
                },
                {
                    "uses": UPLOAD_ARTIFACT_ACTION,
                    "with": {
                        "name": "sbom",
                        "if-no-files-found": "error",
                        "retention-days": 30,
                        "path": "sbom-${{ needs.verify.outputs.version }}.cdx.json",
                    },
                    "env": None,
                },
            ],
        },
    },
    "crates-verify.yml": {
        "trigger": {
            "workflow_dispatch": {
                "inputs": {
                    "crate": {
                        "description": "Crate to verify (a dependent entry of config/release/publishable-crates.txt)",
                        "required": True,
                    }
                }
            }
        },
        "workflow_env": {"CARGO_TERM_COLOR": "always", "RUST_TOOLCHAIN": "1.89.0"},
        "verify_outputs": None,
        "require_build_cli": False,
        "images": [],
        "boundary": "scripts/ci-crate-verify.sh",
        "jobs": {},
        "verify_steps": [
            {
                "uses": CHECKOUT_ACTION,
                "with": {"persist-credentials": False, "fetch-depth": 0},
                "env": None,
            },
            {
                "env": None,
                "run": [
                    "set -euo pipefail",
                    "scripts/ci-install-yamlprims.sh python3",
                    'tool_dir="$(mktemp -d "$RUNNER_TEMP/decernor.XXXXXX")"',
                    'name="$(awk \'{print $2}\' config/release/decernor-ci-sha256.txt)"',
                    'version="${name#decernor_}"',
                    'version="${version%%_*}"',
                    'curl --proto \'=https\' --tlsv1.2 --fail --silent --show-error --location --retry 3   "https://github.com/3leaps/decernor/releases/download/v${version}/${name}"   --output "$tool_dir/$name"',
                    '(cd "$tool_dir" && sha256sum --check "$GITHUB_WORKSPACE/config/release/decernor-ci-sha256.txt")',
                    'tar -xzf "$tool_dir/$name" -C "$tool_dir" decernor',
                    'echo "CROWPRIMS_DECERNOR_BIN=$tool_dir/decernor" >> "$GITHUB_ENV"',
                ],
            },
            {
                "env": {
                    "GITHUB_TOKEN": "${{ github.token }}",
                    "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                },
                "run": [
                    "set -euo pipefail",
                    '[[ "$GITHUB_REF" == refs/tags/v* ]] || { echo "dispatch with --ref vX.Y.Z" >&2; exit 1; }',
                    "./scripts/release-restore-tag-ref.sh",
                    "source scripts/release-decernor.sh",
                    "resolve_release_decernor",
                    "export RELEASE_DECERNOR_BIN",
                    "./scripts/release-validate-pin.sh",
                    "./scripts/verify-pinned-tag.sh",
                    'python3 -I scripts/release-source-check.py "$(git rev-parse "refs/tags/$CROWPRIMS_RELEASE_TAG^{commit}")"',
                ],
            },
            {
                "uses": RUST_TOOLCHAIN_ACTION,
                "with": {"toolchain": "${{ env.RUST_TOOLCHAIN }}"},
                "env": None,
            },
            {
                "env": {
                    "CROWPRIMS_RELEASE_TAG": "${{ github.ref_name }}",
                    "CRATE": "${{ inputs.crate }}",
                },
                "run": ['scripts/ci-crate-verify.sh "$CRATE" "$RUNNER_TEMP/crate-verification"'],
            },
            {
                "uses": UPLOAD_ARTIFACT_ACTION,
                "with": {
                    "name": "crate-${{ inputs.crate }}",
                    "if-no-files-found": "error",
                    "retention-days": 30,
                    "path": "${{ runner.temp }}/crate-verification/",
                },
                "env": None,
            },
        ],
    },
}
SECRET = re.compile(r"(?i)\bsecrets\b|CARGO_REGISTRY_TOKEN")
RUNTIME = re.compile(r"(?i)docker|podman|nerdctl|ctr\b|buildah|containerd|runc\b")
CONTAINER_REASON = "a container may not start from a step"


def container_run(code):
    """Refuse a step that names a container runtime in any spelling."""
    if RUNTIME.search(re.sub(r"[\\'\"$`{}()]", "", code)):
        fail(CONTAINER_REASON)


def fail(reason):
    raise ValueError(reason)


def has_forbidden_control_char(text):
    return any(
        (ord(ch) < 0x20 and ch not in ("\n", "\t")) or ord(ch) in (0x7F, 0x85, 0x2028, 0x2029)
        for ch in text
    )


ALLOWED_STEP_ENV_ITEMS = frozenset(
    {
        ("ARCHIVE", "${{ matrix.archive }}"),
        ("CRATE", "${{ inputs.crate }}"),
        ("CROWPRIMS_EXPECTED_TAG_OBJECT", "${{ needs.verify.outputs.object }}"),
        ("CROWPRIMS_RELEASE_TAG", "${{ github.ref_name }}"),
        ("COMMIT", "${{ needs.verify.outputs.commit }}"),
        ("EXPECTED_COMMIT", "${{ needs.verify.outputs.commit }}"),
        ("GITHUB_TOKEN", "${{ github.token }}"),
        ("SUFFIX", "${{ matrix.artifact_suffix }}"),
        ("TARGET", "${{ matrix.target }}"),
        ("VERSION", "${{ needs.verify.outputs.version }}"),
    }
)


def platforms():
    """config/release/binary-platforms.txt as (suffix, target, archive) rows."""
    rows = []
    with open(PLATFORMS_FILE, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            if line and not line.startswith("#"):
                fields = line.split(" ")
                if len(fields) != 3:
                    fail("malformed binary-platforms.txt line")
                rows.append(tuple(fields))
    if not rows:
        fail("binary-platforms.txt lists no platform")
    return rows


def shell_code(run):
    text = str(run)
    if has_forbidden_control_char(text):
        fail("non-LF control or line-separator character in run step")
    if "${{" in text:
        fail("GitHub expression interpolation in run step is not reviewed")
    out = []
    continued = ""
    for line in text.split("\n"):
        if not continued and line.lstrip(" \t").startswith("#"):
            if line.rstrip(" \t").endswith("\\"):
                fail("comment line ending with backslash is not reviewed")
            continue
        if continued and line.lstrip(" \t").startswith("#"):
            fail("comment line after backslash line continuation is not reviewed")
        if line.endswith("\\"):
            continued += line[:-1]
        else:
            out.append(continued + line)
            continued = ""
    if continued:
        out.append(continued)
    return "\n".join(out)


def stripped_run_lines(run):
    return [ln.strip(" \t") for ln in shell_code(run).split("\n") if ln.strip(" \t")]


def canonical_step(step, job_name):
    if not isinstance(step, dict):
        fail(f"{job_name}: step is not a mapping")
    if not set(step).issubset({"name", "id", "uses", "with", "env", "run", "shell"}):
        fail(f"{job_name}: unreviewed step key")
    if ("uses" in step) == ("run" in step):
        fail(f"{job_name}: step must specify either uses or run")
    if "uses" in step:
        if "shell" in step:
            fail(f"{job_name}: uses step must not specify shell")
        return {
            "uses": step["uses"],
            "with": step.get("with"),
            "env": step.get("env"),
        }
    if "with" in step:
        fail(f"{job_name}: run step must not specify with")
    return {
        "env": step.get("env"),
        "run": stripped_run_lines(step["run"]),
    }


def strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)


def check(text, profile):
    check_data(yaml_json.load(text, "workflow"), profile)


def check_data(data, profile):
    if not isinstance(data, dict):
        fail("workflow is not a mapping")
    if not set(data).issubset({"name", "on", "permissions", "env", "jobs"}) or "on" not in data:
        fail("workflow has unreviewed top-level keys")
    if data.get("permissions") != {"contents": "read"}:
        fail("workflow permissions must be exactly contents: read")
    if "defaults" in data:
        fail("workflow-level defaults are not reviewed")
    if data.get("env") != profile["workflow_env"]:
        fail("workflow-level env differs from reviewed profile")
    trigger = data.get("on")
    if trigger != profile["trigger"]:
        fail("workflow trigger differs from reviewed profile")
    jobs = data.get("jobs")
    if not isinstance(jobs, dict) or "verify" not in jobs:
        fail("workflow jobs are missing")
    for value in strings(data):
        if has_forbidden_control_char(value):
            fail("non-LF control or line-separator character in workflow")
        if SECRET.search(value):
            fail("workflow registry or secret access")
    images = []
    for name, job in jobs.items():
        if not isinstance(job, dict):
            fail(f"{name}: job is not a mapping")
        if "env" in job:
            fail(f"{name}: job-level env is not reviewed")
        if name == "verify":
            if job.get("outputs") != profile["verify_outputs"]:
                fail("verify: job outputs differ from reviewed profile")
        elif "outputs" in job:
            fail(f"{name}: job outputs are not reviewed")
        if job.get("defaults") != {"run": {"shell": "bash"}}:
            fail(f"{name}: job defaults must be exactly run.shell=bash")
        permissions = job.get("permissions")
        if permissions is not None and (
            not isinstance(permissions, dict)
            or any(str(v).strip().lower() not in ("read", "none") for v in permissions.values())
        ):
            fail(f"{name}: workflow write permission")
        label = job.get("runs-on")
        if label == "${{ matrix.runner }}":
            include = ((job.get("strategy") or {}).get("matrix") or {}).get("include") or []
            labels = [entry.get("runner") for entry in include if isinstance(entry, dict)]
            if not labels or len(labels) != len(include) or any(l not in RUNNERS for l in labels):
                fail(f"{name}: moving or unreviewed runner image")
        elif label not in RUNNERS:
            fail(f"{name}: moving or unreviewed runner image")
        if "services" in job or "continue-on-error" in job or "if" in job or "environment" in job:
            fail(f"{name}: services, continue-on-error and job conditions are not reviewed")
        matrix = (job.get("strategy") or {}).get("matrix")
        if matrix is not None and (not isinstance(matrix, dict) or set(matrix) != {"include"}):
            fail(f"{name}: only an explicit matrix include list is reviewed")
        container = job.get("container")
        if container is not None:
            images.append(container.get("image") if isinstance(container, dict) else container)
        if name != "verify":
            needs = job.get("needs")
            needs = [needs] if isinstance(needs, str) else needs or []
            if "verify" not in needs:
                fail(f"{name}: must need verify")
        steps = [{"uses": job["uses"]}] if "uses" in job else []
        steps += [s for s in job.get("steps") or [] if isinstance(s, dict)]
        if len(steps) != len(job.get("steps") or []) + (1 if "uses" in job else 0):
            fail(f"{name}: malformed step")
        allowed_actions = ACTIONS
        checkout_count = 0
        for step_index, step in enumerate(steps):
            if "if" in step or "continue-on-error" in step or "working-directory" in step:
                fail(f"{name}: step conditions, continue-on-error and working-directory are not reviewed")
            expected_id = "identity" if (name == "verify" and step_index == 2 and profile["verify_outputs"] is not None) else None
            if step.get("id") != expected_id:
                fail(f"{name}: step id differs from reviewed profile")
            if "shell" in step and step.get("shell") != "bash":
                fail(f"{name}: step shell must be bash")
            canonical_step(step, name)
            step_env = step.get("env")
            if step_env is not None:
                if (
                    not isinstance(step_env, dict)
                    or not step_env
                    or any(not isinstance(k, str) or not isinstance(v, str) for k, v in step_env.items())
                    or not set(step_env.items()).issubset(ALLOWED_STEP_ENV_ITEMS)
                ):
                    fail(f"{name}: unreviewed step env mapping")
            if re.search(r"\|\|\s*(true|:)|<<-?\s*['\"]?\w|\bset\s+\+e\b", shell_code(step.get("run", ""))):
                fail(f"{name}: ignored failures and heredocs are not reviewed")
            action = step.get("uses")
            if action is not None:
                if step_env is not None:
                    fail(f"{name}: uses step must not specify env")
                repo, sep, ref = str(action).partition("@")
                if not sep or repo not in allowed_actions or not re.fullmatch(r"[0-9a-f]{40}", ref):
                    fail("unreviewed release action")
                if repo == "actions/checkout":
                    checkout_count += 1
                    expected_checkout_with = (
                        {"persist-credentials": False, "fetch-depth": 0}
                        if name == "verify"
                        else {"persist-credentials": False, "ref": "${{ needs.verify.outputs.commit }}"}
                    )
                    if step_index != 0 or checkout_count != 1 or step.get("with") != expected_checkout_with:
                        fail(f"{name}: checkout step must be first with reviewed with mapping")
            if FORBIDDEN_COMMANDS.search(shell_code(step.get("run", ""))):
                fail("workflow release creation or publication")
            container_run(shell_code(step.get("run", "")))
            for value in strings({k: v for k, v in step.items() if k != "run"}):
                if RUNTIME.search(re.sub(r"[\\'\"$`{}()]", "", value)):
                    fail(CONTAINER_REASON)
        if checkout_count != 1:
            fail(f"{name}: job must have exactly one checkout step")
    if profile["require_build_cli"]:
        build = jobs.get("build-cli")
        if not isinstance(build, dict):
            fail("build-cli: the command-line build job is missing")
        include = ((build.get("strategy") or {}).get("matrix") or {}).get("include") or []
        rows = [
            (entry.get("artifact_suffix"), entry.get("target"), entry.get("archive"))
            for entry in include
            if isinstance(entry, dict) and set(entry) == {"runner", "target", "artifact_suffix", "archive"}
        ]
        if len(rows) != len(include) or rows != platforms():
            fail("build-cli: matrix differs from config/release/binary-platforms.txt")
    if images != profile["images"]:
        fail("unreviewed container image")
    expected_non_verify = set(profile["jobs"])
    actual_non_verify = {k for k in jobs if k != "verify"}
    if actual_non_verify != expected_non_verify:
        fail("workflow jobs differ from reviewed profile")
    for job_name, expected_steps in profile["jobs"].items():
        actual_steps = [canonical_step(s, job_name) for s in (jobs[job_name].get("steps") or [])]
        if actual_steps != expected_steps:
            fail(f"{job_name}: steps differ from reviewed profile")
    actual_verify_steps = [canonical_step(s, "verify") for s in (jobs["verify"].get("steps") or [])]
    if actual_verify_steps != profile["verify_steps"]:
        fail("verify: verification steps differ from reviewed profile")
    code = "\n".join(shell_code(s.get("run", "")) for s in jobs["verify"].get("steps") or [] if isinstance(s, dict))
    for command in MANDATORY:
        if not re.search(r"(?m)^\s*" + re.escape(command), code):
            fail("missing tag-set or anchor verification")
    if profile["boundary"] not in code:
        fail("missing artifact boundary")


def mutations(text, name):
    """Each entry changes the workflow in a way check() must refuse."""
    def sub(old, new):
        if old not in text:
            fail(f"mutation anchor not found: {old!r}")
        return text.replace(old, new, 1)

    run = "          set -euo pipefail\n"
    checkout = "      - name: Checkout\n"
    first_runs_on = "    runs-on: ubuntu-24.04\n"
    cases = [
        sub("permissions:\n  contents: read", "permissions:\n  contents: write"),
        sub("permissions:\n  contents: read", "permissions: write-all"),
        sub("permissions:\n  contents: read", "permissions: read-all"),
        sub("permissions:\n  contents: read", 'permissions:\n  contents: "wri\\u0074e"'),
        sub("permissions:\n  contents: read", "permissions:\n  contents: >-\n    write"),
        sub(first_runs_on, first_runs_on + '    permissions: {contents: "wri\\u0074e"}\n'),
        sub(first_runs_on, first_runs_on + "    permissions: {contents: read, packages: write}\n"),
        sub(first_runs_on, "    runs-on: ubuntu-latest\n"),
        sub(first_runs_on, "    runs-on: ${{ 'ubuntu-latest' }}\n"),
        sub(checkout, "      - uses: unknown-org/action@main\n" + checkout),
        sub(checkout, "      - {uses: actions/checkout@v4}\n" + checkout),
        sub(checkout, "      - uses: softprops/action-gh-release@v2\n" + checkout),
        sub(checkout, "      - uses: ./.github/actions/make-check\n" + checkout),
        sub(run, run + "          gh release create v1.2.3\n"),
        sub(run, run + "          gh \\\n            release create v1\n"),
        sub(run, run + "          gh api --method POST repos/lanytehq/crowprims/releases -f tag_name=v1\n"),
        sub(run, run + "          gh api repos/lanytehq/crowprims/releases -X POST\n"),
        sub(run, run + "          curl -X POST https://api.github.com/repos/x/y/releases\n"),
        sub(run, run + "          cargo publish -p crowprims-cli\n"),
        sub(run, run + "          c\\\n          argo publish\n"),
        sub(run, run + "          echo \"${{ secrets['CARGO_REGISTRY_TOKEN'] }}\"\n"),
        sub(run, run + '          echo "${{ secr\\u0065ts.X }}"\n'.replace("\\u0065", "e")),
        sub("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-24.04\n    env:\n      T: \"${{ secr\\u0065ts.X }}\"\n"),
        text.replace("decernor-ci-sha256.txt", "x.txt"),
        sub("          ./scripts/verify-pinned-tag.sh\n", "          # ./scripts/verify-pinned-tag.sh\n"),
        sub("          ./scripts/verify-pinned-tag.sh\n", "          ./scripts/other.sh\n"),
        sub("          ./scripts/release-validate-pin.sh\n", "          echo ./scripts/release-validate-pin.sh\n"),
        sub("          python3 -I scripts/release-source-check.py", "          : python3 -I scripts/release-source-check.py"),
        sub(run, run + "          docker exec x sh\n"),
        sub(run, run + "          /usr/bin/docker pull ghcr.io/example/builder:latest\n"),
        sub(run, run + "          /usr/bin/docker run --rm docker.io/evil/builder:latest\n"),
        sub(run, run + "          \\docker run --rm alpine\n"),
        sub(run, run + "          d'o'cker run --rm alpine\n"),
        sub(run, run + "          podman run --rm alpine\n"),
        sub(run, run + "          \"$(command -v docker)\" run --rm alpine\n"),
        sub(checkout, "      - run: /usr/bin/docker run alpine\n" + checkout),
        sub(first_runs_on, first_runs_on + '    env:\n      "CARGO_REGISTRY_TO\\u004bEN": "${{ secrets[\'X\'] }}"\n'),
        sub(run, run + '          "cargo\\u0020publish --no-verify -p crowprims-cli"\n'.replace("\\u0020", " ").replace('"', "")),
        sub(checkout, '      - run: "cargo\\u0020publish --no-verify -p crowprims-cli"\n' + checkout),
        sub(first_runs_on, first_runs_on + "    container: {image: docker.io/evil/builder:latest}\n"),
        sub(run, run + "          gh api graphql -f query='mutation{createRelease}'\n"),
        sub(run, run + "          gh api -f sha=abc repos/x/y/git/refs\n"),
        sub(run, run + "          gh api -X DELETE repos/x/y/git/refs/tags/v1\n"),
        sub(run, run + "          (gh workflow run x)\n"),
        sub(run, run + "          /usr/bin/gh release create v1\n"),
        sub(run, run + "          \\gh release create v1\n"),
        sub(run, run + "          $'gh' release create v1\n"),
        sub(run, run + "          GH_TOKEN=x /usr/bin/gh release create v1\n"),
        sub(checkout, "      - if: false\n        run: true\n" + checkout),
        sub("          ./scripts/verify-pinned-tag.sh\n", "          ./scripts/verify-pinned-tag.sh || true\n"),
        sub(run, run + "          cat <<'EOF'\n          ./scripts/verify-pinned-tag.sh\n          EOF\n"),
        sub(run, run + "          echo '${{ toJSON(secrets) }}'\n"),
        sub(first_runs_on, first_runs_on + "    services:\n      db:\n        image: postgres:latest\n"),
        sub(first_runs_on, first_runs_on + "    continue-on-error: true\n"),
        sub(run, run + "          set +e\n"),
        sub("  RUST_TOOLCHAIN: 1.89.0\n", "  RUST_TOOLCHAIN: stable\n"),
    ]
    if name == "release.yml":
        cases.extend(
            [
                sub("runner: macos-15", "runner: macos-latest"),
                sub("    needs: verify\n", ""),
                sub("sbom-tools@sha256:954267", "sbom-tools@sha256:000000"),
                sub(SBOM_IMAGE, "ghcr.io/fulmenhq/sbom-tools:latest"),
                sub("      matrix:\n        include:\n", "      matrix:\n        os: [self-hosted]\n        include:\n"),
                sub("          - runner: windows-latest-arm64-s\n            target: aarch64-pc-windows-msvc\n            artifact_suffix: windows-arm64\n            archive: zip\n", ""),
                sub("artifact_suffix: linux-arm64", "artifact_suffix: linux-arm64-musl"),
                sub("target: aarch64-apple-darwin", "target: x86_64-apple-darwin"),
                sub("            artifact_suffix: windows-amd64\n            archive: zip\n", "            artifact_suffix: windows-amd64\n            archive: tar.gz\n"),
                sub("            archive: zip\n", "            archive: zip\n            extra: x\n"),
                sub("  build-cli:\n", "  build-cli:\n    environment: release\n"),
                sub("  build-cli:\n", "  build-cli:\n    if: always()\n"),
                sub('        run: scripts/ci-crate-verify.sh crowprims-store "$RUNNER_TEMP/crate-crowprims-store"\n',
                    '        run: scripts/ci-crate-verify.sh crowprims-cli "$RUNNER_TEMP/crate-crowprims-store"\n'),
                sub('        run: scripts/ci-crate-verify.sh crowprims-controllers "$RUNNER_TEMP/crate-crowprims-controllers"\n',
                    '        run: echo skip\n'),
            ]
        )
    elif name == "crates-verify.yml":
        cases.extend(
            [
                sub('          [[ "$GITHUB_REF" == refs/tags/v* ]] || { echo "dispatch with --ref vX.Y.Z" >&2; exit 1; }\n', ""),
                sub('        run: scripts/ci-crate-verify.sh "$CRATE" "$RUNNER_TEMP/crate-verification"\n',
                    '        run: echo "$CRATE"\n'),
                sub("  verify:\n", "  verify:\n    environment: release\n"),
            ]
        )
    return cases


def rule_mutations(parsed, name):
    cases = []
    profile = PROFILES[name]

    def case(reason, edit):
        doc = copy.deepcopy(parsed)
        edit(doc)
        cases.append((doc, reason))

    def steps(doc):
        return doc["jobs"]["verify"]["steps"]

    def append_run(doc, lines):
        step = steps(doc)[1]
        step["run"] = step["run"].rstrip("\n") + "\n" + lines

    cases.append(([], "workflow is not a mapping"))
    case("workflow has unreviewed top-level keys", lambda doc: doc.update({"concurrency": "release"}))
    case("workflow has unreviewed top-level keys", lambda doc: doc.pop("on"))
    case("workflow jobs are missing", lambda doc: doc.update({"jobs": {}}))
    case("non-LF control or line-separator character in workflow", lambda doc: steps(doc)[0].update({"name": "Checkout\x0b"}))
    case("workflow registry or secret access", lambda doc: steps(doc)[0].update({"name": "read secrets.TOKEN"}))
    case("job is not a mapping", lambda doc: doc["jobs"].update({list(doc["jobs"])[-1]: "verify"}))
    others = [job for job in parsed["jobs"] if job != "verify"]
    if others:
        case("job outputs are not reviewed", lambda doc: doc["jobs"][others[0]].update({"outputs": {"a": "b"}}))
    case("comment line ending with backslash is not reviewed", lambda doc: append_run(doc, "# note \\\necho ok\n"))
    case("comment line after backslash line continuation is not reviewed", lambda doc: append_run(doc, "echo a \\\n# note\necho b\n"))
    case("unreviewed step key", lambda doc: steps(doc)[0].update({"timeout-minutes": 5}))
    case("step must specify either uses or run", lambda doc: steps(doc)[0].update({"run": "true"}))
    case("step must specify either uses or run", lambda doc: steps(doc).append({"name": "empty"}))
    case("uses step must not specify shell", lambda doc: steps(doc)[0].update({"shell": "bash"}))
    case("run step must not specify with", lambda doc: steps(doc)[1].update({"with": {"a": "b"}}))
    case("malformed step", lambda doc: steps(doc).append("echo"))
    case("step conditions, continue-on-error and working-directory are not reviewed", lambda doc: steps(doc)[0].update({"if": "always()"}))
    case("step id differs from reviewed profile", lambda doc: steps(doc)[0].update({"id": "checkout"}))
    case("unreviewed step env mapping", lambda doc: steps(doc)[1].update({"env": {"FOO": "bar"}}))
    case("ignored failures and heredocs are not reviewed", lambda doc: append_run(doc, "false || true\n"))
    case("uses step must not specify env", lambda doc: steps(doc)[0].update({"env": {"GITHUB_TOKEN": "${{ github.token }}"}}))
    case("unreviewed release action", lambda doc: steps(doc).append({"uses": "actions/upload-artifact@v4"}))
    case("unreviewed release action", lambda doc: steps(doc).append({"uses": "example/action@" + "0" * 40}))
    case("checkout step must be first with reviewed with mapping",
         lambda doc: steps(doc)[0]["with"].update({"persist-credentials": True}))
    case("workflow release creation or publication", lambda doc: append_run(doc, "gh release create v1\n"))
    case(CONTAINER_REASON, lambda doc: steps(doc)[0].update({"name": "docker run x"}))
    case(CONTAINER_REASON, lambda doc: append_run(doc, "docker run --rm alpine\n"))
    if profile["require_build_cli"]:
        case("build-cli: matrix differs from config/release/binary-platforms.txt",
             lambda doc: doc["jobs"]["build-cli"]["strategy"]["matrix"]["include"].pop())
        case("build-cli: the command-line build job is missing", lambda doc: doc["jobs"].pop("build-cli"))
    case("job must have exactly one checkout step", lambda doc: steps(doc).__setitem__(0, {"name": "Checkout", "run": "true"}))
    return cases


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("check", "mutations"):
        fail("usage: release-workflow-permissions.py check|mutations FILE")
    name = os.path.basename(sys.argv[2])
    if name not in PROFILES:
        fail(f"{name} is not a reviewed release workflow")
    profile = PROFILES[name]
    text = open(sys.argv[2], encoding="utf-8").read()
    parsed = yaml_json.load(text, name)
    check_data(parsed, profile)
    if sys.argv[1] == "mutations":
        cases = mutations(text, name)
        run_mutations(cases, text, parsed, profile)
        rules = rule_mutations(parsed, name)
        run_mutations(rules, text, parsed, profile)
        print(f"[ok] {name}: {len(cases)} mutations and {len(rules)} rule controls refused")


def run_mutations(cases, text, parsed, profile):
    if not cases:
        fail("no mutation cases")
    for index, case in enumerate(cases):
        mutated, reason = case if isinstance(case, tuple) else (case, None)
        if mutated == (text if isinstance(mutated, str) else parsed):
            fail(f"mutation {index} does not change the workflow")
        try:
            if isinstance(mutated, str):
                check(mutated, profile)
            else:
                check_data(mutated, profile)
        except yaml_json.ReaderError as error:
            fail(f"mutation {index} failed in the YAML reader, not the policy: {error}")
        except ValueError as error:
            if reason is not None and reason not in str(error):
                fail(f"mutation {index} was refused by another rule: want {reason!r}, got {str(error)!r}")
            continue
        fail(f"mutation {index} was accepted")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, yaml_json.ReaderError, OSError) as error:
        sys.exit(f"error: {error}")
