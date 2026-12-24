#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Deterministically sync Cargo.toml and Cargo.lock workspace versions from VERSION."""

import pathlib
import re
import sys

# Internal published crates that are not standalone stability surfaces must use
# an exact `=<VERSION>` requirement in [workspace.dependencies].
EXACT_PIN_CRATES = frozenset({"crowprims-store"})


def _dep_version(line_prefix: str, path_value: str, ver: str) -> str:
    m_pkg = re.search(r'\bpackage = "([^"]+)"', line_prefix)
    dep_key = line_prefix.split("=", 1)[0].strip()
    target_pkg = (
        m_pkg.group(1)
        if m_pkg
        else pathlib.PurePosixPath(path_value.rstrip("/")).name or dep_key
    )
    return f"={ver}" if target_pkg in EXACT_PIN_CRATES else ver


def main() -> None:
    if len(sys.argv) != 2 or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?",
        sys.argv[1],
    ):
        sys.exit("error: usage: version-sync.py <semver>")
    ver = sys.argv[1]

    cargo_toml = pathlib.Path("Cargo.toml")
    text = cargo_toml.read_text(encoding="utf-8")
    text, count = re.subn(r'(?m)^version = "[^"]*"', f'version = "{ver}"', text, count=1)
    if count != 1:
        sys.exit("error: failed to update [workspace.package] version in Cargo.toml")
    text, _ = re.subn(
        r'(?m)^([a-z0-9][a-z0-9_-]* = \{[^}\n]*\bversion = ")[^"]*("[^}\n]*\bpath = "(crates/[^"\n]*)")',
        lambda m: f"{m.group(1)}{_dep_version(m.group(1), m.group(3), ver)}{m.group(2)}",
        text,
    )
    text, _ = re.subn(
        r'(?m)^([a-z0-9][a-z0-9_-]* = \{[^}\n]*\bpath = "(crates/[^"\n]*)"[^}\n]*\bversion = ")[^"]*(")',
        lambda m: f"{m.group(1)}{_dep_version(m.group(1), m.group(2), ver)}{m.group(3)}",
        text,
    )
    cargo_toml.write_text(text, encoding="utf-8")

    lock_path = pathlib.Path("Cargo.lock")
    members_path = pathlib.Path("config/release/workspace-members.txt")
    if lock_path.is_file() and members_path.is_file():
        members = {
            line.strip()
            for line in members_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        blocks = lock_path.read_text(encoding="utf-8").split("[[package]]\n")
        out = [blocks[0]]
        for block in blocks[1:]:
            m_name = re.search(r'(?m)^name = "([^"]+)"$', block)
            has_source = re.search(r"(?m)^source = ", block) is not None
            if m_name and m_name.group(1) in members and not has_source:
                block, n = re.subn(
                    r'(?m)^version = "[^"]*"$', f'version = "{ver}"', block, count=1
                )
                if n != 1:
                    sys.exit(
                        f"error: failed to update {m_name.group(1)} version in Cargo.lock"
                    )
            out.append(block)
        lock_path.write_text("[[package]]\n".join(out), encoding="utf-8")

    print(f"[ok] Synced Cargo workspace to {ver}")


if __name__ == "__main__":
    main()
