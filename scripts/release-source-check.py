#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the tagged release source before any Cargo command runs on it.

Cargo and rustup act on files in the tree they run in: toolchain selectors,
.cargo configuration, build scripts, and manifest paths that point elsewhere.
Rather than enumerate what each could do, the release source must contain none
of them. The commit is read with git plumbing only; no file from it executes.

Usage: release-source-check.py <commit> [--repo DIR]
       release-source-check.py <commit> --repo DIR --worktree TREE
         also require every tracked file in TREE to equal its tagged blob
Refuses, anywhere in the commit's tree:
  - a symlink or a submodule;
  - rust-toolchain or rust-toolchain.toml;
  - any path under a .cargo directory;
  - a build.rs;
  - a Cargo.toml whose [package] build, readme, license-file, include or
    exclude, or whose [lib]/[[bin]]/[[test]]/[[bench]]/[[example]] paths, are
    absolute or climb out with "..";
  - a [package] build key other than false, or a procedural-macro target;
  - readme, license-file, include, exclude or build inherited from the
    workspace, and escaping [workspace.package] values;
  - a workspace member outside crates/;
  - a dependency (any table, including target-specific and workspace) from
    another registry, or with a path that is not a crate in the tree;
  - a git dependency that is not an exact entry of
    config/release/git-dependencies.txt (crate, version, repository and tag,
    no branch or rev), and a Cargo.lock git source that is not one of those
    repositories at that tag and its pinned commit;
    [patch], [replace] and package.workspace.
Requires:
  - the workspace members to be exactly the crates listed in
    config/release/workspace-members.txt (read from the commit), each at
    crates/<name>/Cargo.toml naming that package;
  - [workspace.package] publish = false as the fail-closed default;
  - every crate in config/release/publishable-crates.txt to be a workspace
    member setting publish = true and carrying description, license,
    repository, and an in-crate readme blob;
  - every other manifest in the tree to resolve to publish = false.

crowprims bans build.rs tree-wide. A crate that ever needs a build script is
allowlisted by its exact path rather than by removing the build.rs check.
"""

import pathlib
import re
import subprocess
import sys
import tomllib

TARGET_TABLES = ("lib", "bin", "test", "bench", "example")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def blob(repo, commit, path):
    """A regular file of the commit, decoded; a missing one is an error."""
    if git(repo, "ls-tree", commit, "--", path).split(b" ")[0] not in (b"100644", b"100755"):
        raise ValueError(f"{path} is required in the release source")
    return git(repo, "cat-file", "blob", f"{commit}:{path}").decode()


def entries(repo, commit):
    raw = git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, kind, _ = meta.split(b" ")
        yield mode.decode(), kind.decode(), path.decode("utf-8", "surrogateescape")


def contained(value):
    path = pathlib.PurePosixPath(value)
    return (not path.is_absolute() and ".." not in path.parts and "\\" not in value
            and not re.match(r"[A-Za-z]:", value))


PATH_KEYS = ("readme", "license-file", "license_file", "include", "exclude", "build")


def check_paths(path, table, label):
    """readme/license-file/license_file/include/exclude are relative paths that
    stay put; build is refused outright; none of them may be inherited."""
    for key in PATH_KEYS:
        if key not in table:
            continue
        value = table[key]
        if isinstance(value, dict):
            raise ValueError(f"{path}: {label}.{key} may not be inherited from the workspace")
        if key == "build":
            if value is not False:
                raise ValueError(f"{path}: a build script is not allowed in the release source")
        elif key in ("readme", "license-file", "license_file"):
            if not isinstance(value, (str, bool)) or (isinstance(value, str) and not contained(value)):
                raise ValueError(f"{path}: {label}.{key} must stay inside the crate")
        else:
            if not isinstance(value, list) or any(not isinstance(v, str) or not contained(v) for v in value):
                raise ValueError(f"{path}: {label}.{key} entries must stay inside the crate")


DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies", "build_dependencies")


def dependency_tables(data):
    """Every dependency table in a manifest, with a label."""
    for name in DEPENDENCY_TABLES:
        if name in data:
            yield name, data[name]
    if "dependencies" in data.get("workspace", {}):
        yield "workspace.dependencies", data["workspace"]["dependencies"]
    for target, table in data.get("target", {}).items():
        for name in DEPENDENCY_TABLES:
            if name in table:
                yield f"target.{target}.{name}", table[name]


# The keys a git dependency entry may carry besides its source.
GIT_SPEC_KEYS = {"git", "tag", "version", "optional", "default-features", "default_features", "features", "package"}


def read_git_allowlist(text):
    """config/release/git-dependencies.txt: one line per allowed git
    dependency, "<crate> <version> <repository> <tag> <commit>"."""
    allowed = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(" ")
        if (len(fields) != 5 or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", fields[0])
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", fields[1])
                or not re.fullmatch(r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", fields[2])
                or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", fields[3])
                or not re.fullmatch(r"[0-9a-f]{40}", fields[4]) or fields[0] in allowed):
            raise ValueError(f"malformed or duplicate git-dependencies.txt line: {line!r}")
        allowed[fields[0]] = tuple(fields[1:])
    return allowed


def read_publishable_plan(text):
    """config/release/publishable-crates.txt: one bare crate name per line."""
    names = text.splitlines()
    if (
        not names
        or any(not n or n != n.strip() or n.startswith("#") for n in names)
        or len(names) != len(set(names))
        or any(not re.fullmatch(r"crowprims(?:-[a-z0-9]+)*", n) for n in names)
    ):
        raise ValueError(
            "config/release/publishable-crates.txt must list each published crowprims crate once as a bare name"
        )
    return names


def check_git_dependency(path, label, name, spec, allowed):
    """A git dependency is exactly an allowlisted crate, version, repository and
    tag; nothing else selects its source."""
    crate = spec.get("package", name)
    if crate not in allowed:
        raise ValueError(f"{path}: {label}.{name} uses git; only an allowlisted git dependency is accepted")
    version, repository, tag, _commit = allowed[crate]
    if (set(spec) - GIT_SPEC_KEYS or spec.get("git") != repository or spec.get("tag") != tag
            or spec.get("version") not in (version, f"={version}")):
        raise ValueError(f"{path}: {label}.{name} differs from its git-dependencies.txt entry")


def check_lock(data, allowed):
    """Every git source in Cargo.lock is an allowlisted repository at its tag
    and pinned commit, and every allowlisted crate is locked at its version
    from exactly that source."""
    sources = {f"git+{repository}?tag={tag}#{commit}" for _v, repository, tag, commit in allowed.values()}
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock: malformed package list")
    for package in packages:
        source = package.get("source", "")
        if not isinstance(source, str):
            raise ValueError("Cargo.lock: malformed package source")
        if source.startswith("git+") and source not in sources:
            raise ValueError(f"Cargo.lock: {package.get('name')} is locked to an unallowlisted git source {source}")
        if source and not source.startswith("git+") and source != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError(f"Cargo.lock: {package.get('name')} comes from another registry")
    for crate, (version, repository, tag, commit) in allowed.items():
        locked = [p for p in packages if p.get("name") == crate]
        if len(locked) != 1 or locked[0].get("version") != version or locked[0].get("source") != f"git+{repository}?tag={tag}#{commit}":
            raise ValueError(f"Cargo.lock: {crate} must be locked once at {version} from {repository} {tag} ({commit})")


def check_dependencies(path, data, manifests, allowed):
    """Dependencies come from crates.io, from a crate in this tree, or from an
    exactly allowlisted git repository and tag: no other registry, no branch
    or rev, and a path only to a manifest in the tree."""
    for key in ("patch", "replace"):
        if key in data:
            raise ValueError(f"{path}: [{key}] is not allowed in the release source")
    if "workspace" in data.get("package", {}):
        raise ValueError(f"{path}: package.workspace is not allowed in the release source")
    base = pathlib.PurePosixPath(path).parent
    for label, table in dependency_tables(data):
        if not isinstance(table, dict):
            raise ValueError(f"{path}: [{label}] must be a table")
        for name, spec in table.items():
            if not isinstance(spec, dict):
                continue  # a bare version requirement: crates.io
            if "git" in spec:
                check_git_dependency(path, label, name, spec, allowed)
                continue
            for key in ("registry", "registry-index", "registry_index", "branch", "tag", "rev"):
                if key in spec:
                    raise ValueError(f"{path}: {label}.{name} uses {key}; only crates.io or a path in the tree")
            if "path" in spec:
                value = spec["path"]
                if (not isinstance(value, str) or pathlib.PurePosixPath(value).is_absolute()
                        or "\\" in value or re.match(r"[A-Za-z]:", value)):
                    raise ValueError(f"{path}: {label}.{name} path must stay inside the tree")
                target = pathlib.PurePosixPath(base, value.rstrip("/"), "Cargo.toml")
                parts = []
                for part in target.parts:
                    if part == "..":
                        if not parts:
                            raise ValueError(f"{path}: {label}.{name} path must stay inside the tree")
                        parts.pop()
                    elif part != ".":
                        parts.append(part)
                resolved = "/".join(parts)
                if resolved not in manifests or not resolved.startswith("crates/"):
                    raise ValueError(f"{path}: {label}.{name} path must name a crate under crates/ in the tree")


def check_manifest(path, data):
    if path != "Cargo.toml" and "workspace" in data:
        raise ValueError(f"{path}: nested [workspace] declarations are not allowed")
    if "project" in data:
        # [project] is Cargo's legacy alias for [package]; checks read
        # [package], so the alias is refused rather than half-checked.
        raise ValueError(f"{path}: the legacy [project] table is not allowed; use [package]")
    check_paths(path, data.get("package", {}), "package")
    check_paths(path, data.get("workspace", {}).get("package", {}), "workspace.package")
    for table in TARGET_TABLES:
        targets = data.get(table, [])
        for target in [targets] if isinstance(targets, dict) else targets:
            value = target.get("path")
            if isinstance(value, str) and not contained(value):
                raise ValueError(f"{path}: [{table}] path must stay inside the crate")
            # A procedural macro runs inside the compiler during Cargo's
            # package verification; the release source carries none.
            kinds = []
            for key in ("crate-type", "crate_type"):
                value = target.get(key, [])
                kinds += [value] if isinstance(value, str) else list(value)
            if target.get("proc-macro") or target.get("proc_macro") or "proc-macro" in kinds:
                raise ValueError(f"{path}: a procedural macro is not allowed in the release source")
    members = data.get("workspace", {}).get("members", [])
    for member in members:
        if not isinstance(member, str) or not contained(member) or not member.startswith("crates/"):
            raise ValueError(f"{path}: workspace members must be under crates/")


def has_nonempty_str_or_ws(pkg, ws_pkg, key):
    value = pkg.get(key)
    if isinstance(value, str) and bool(value.strip()):
        return True
    if isinstance(value, dict) and value == {"workspace": True}:
        ws_val = ws_pkg.get(key)
        return isinstance(ws_val, str) and bool(ws_val.strip())
    return False


def check(repo, commit):
    manifests = []
    regular_blobs = set()
    folded_paths = {}
    for mode, kind, path in entries(repo, commit):
        if mode in ("100644", "100755") and kind == "blob":
            regular_blobs.add(path)
        parts = pathlib.PurePosixPath(path).parts
        # Names are compared case-folded: macOS and Windows filesystems are
        # case-insensitive, so .CARGO/config.toml is .cargo/config.toml there.
        folded = [part.casefold() for part in parts]
        name = folded[-1]
        if "/".join(folded) in folded_paths:
            raise ValueError(f"{path}: collides with {folded_paths['/'.join(folded)]} on a case-insensitive filesystem")
        folded_paths["/".join(folded)] = path
        if mode == "120000":
            raise ValueError(f"{path}: symlinks are not allowed in the release source")
        if kind == "commit":
            raise ValueError(f"{path}: submodules are not allowed in the release source")
        if name in ("rust-toolchain", "rust-toolchain.toml"):
            raise ValueError(f"{path}: a toolchain selector is not allowed in the release source")
        if ".cargo" in folded:
            raise ValueError(f"{path}: Cargo configuration is not allowed in the release source")
        if name == "build.rs":
            raise ValueError(f"{path}: a build script is not allowed in the release source")
        if len(parts) == 1 and name.endswith((".py", ".pyc", ".pth", ".pyw")):
            raise ValueError(f"{path}: Python modules at the repository root are not allowed in the release source")
        if name == "cargo.toml":
            if parts[-1] != "Cargo.toml":
                raise ValueError(f"{path}: a manifest must be named exactly Cargo.toml")
            manifests.append(path)
    allowed = read_git_allowlist(blob(repo, commit, "config/release/git-dependencies.txt"))
    parsed = {}
    for path in manifests:
        data = tomllib.loads(blob(repo, commit, path))
        check_manifest(path, data)
        check_dependencies(path, data, set(manifests), allowed)
        parsed[path] = data
    check_lock(tomllib.loads(blob(repo, commit, "Cargo.lock")), allowed)
    plan = [line for line in blob(repo, commit, "config/release/workspace-members.txt").splitlines()
            if line and not line.startswith("#")]
    if not plan or len(plan) != len(set(plan)):
        raise ValueError("config/release/workspace-members.txt must list each workspace crate once")
    publishable = read_publishable_plan(blob(repo, commit, "config/release/publishable-crates.txt"))
    outside_members = [crate for crate in publishable if crate not in plan]
    if outside_members:
        raise ValueError(
            f"config/release/publishable-crates.txt lists crate(s) absent from workspace-members.txt: {', '.join(outside_members)}"
        )
    members = parsed.get("Cargo.toml", {}).get("workspace", {}).get("members", [])
    if sorted(members) != sorted(f"crates/{crate}" for crate in plan):
        raise ValueError("workspace members differ from config/release/workspace-members.txt")
    ws_pkg = parsed.get("Cargo.toml", {}).get("workspace", {}).get("package", {})
    ws_publish = ws_pkg.get("publish")
    if ws_publish is not False:
        raise ValueError("Cargo.toml: workspace.package.publish must be false (fail-closed workspace default)")
    member_manifests = {f"crates/{crate}/Cargo.toml" for crate in plan}
    publishable_manifests = {f"crates/{crate}/Cargo.toml": crate for crate in publishable}
    for crate in plan:
        path = f"crates/{crate}/Cargo.toml"
        pkg = parsed.get(path, {}).get("package", {})
        if pkg.get("name") != crate:
            raise ValueError(f"workspace crate {crate} must be at {path}")
    for path, data in sorted(parsed.items()):
        if path != "Cargo.toml" and "workspace" in data:
            raise ValueError(f"{path}: nested [workspace] declarations are not allowed")
        if "package" not in data:
            continue
        pkg = data.get("package", {})
        if not isinstance(pkg, dict):
            raise ValueError(f"{path}: [package] must be a table")
        pub = pkg.get("publish")
        if path in publishable_manifests:
            crate = publishable_manifests[path]
            if pub is not True:
                raise ValueError(f"{path}: published crate {crate} must explicitly set package.publish = true")
            desc = pkg.get("description")
            if not isinstance(desc, str) or not desc.strip():
                raise ValueError(f"{path}: published crate {crate} must declare package.description")
            if not has_nonempty_str_or_ws(pkg, ws_pkg, "license"):
                raise ValueError(f"{path}: published crate {crate} must declare package.license")
            if not has_nonempty_str_or_ws(pkg, ws_pkg, "repository"):
                raise ValueError(f"{path}: published crate {crate} must declare package.repository")
            readme = pkg.get("readme")
            if not isinstance(readme, str) or not readme.strip():
                raise ValueError(f"{path}: published crate {crate} must declare package.readme")
            readme_rel = "/".join(pathlib.PurePosixPath(f"crates/{crate}", readme).parts)
            if readme_rel not in regular_blobs:
                raise ValueError(f"{path}: published crate {crate} readme {readme_rel} is missing")
        else:
            in_root_workspace = path == "Cargo.toml" or path in member_manifests
            inherited_false = (
                in_root_workspace
                and isinstance(pub, dict)
                and pub.get("workspace") is True
                and ws_publish is False
            )
            if pub is not False and not inherited_false:
                raise ValueError(f"{path}: package.publish must be false (directly or via workspace.package.publish = false)")


def check_worktree(repo, commit, tree):
    """Every tracked file in the checked-out tree is byte-identical to its blob
    in the commit, so checkout attributes or filters rewrote nothing."""
    root = pathlib.Path(tree)
    expected = {}
    for mode, kind, path in entries(repo, commit):
        if kind == "blob":
            expected[path] = git(repo, "rev-parse", f"{commit}:{path}").decode().strip()
    paths = list(expected)
    hashed = subprocess.run(
        ["git", "-C", repo, "hash-object", "--no-filters", "--stdin-paths"],
        input="\n".join(str(root / p) for p in paths).encode(), check=True, capture_output=True,
    ).stdout.decode().split()
    if len(hashed) != len(paths):
        raise ValueError("could not hash the checked-out release source")
    changed = [p for p, h in zip(paths, hashed) if h != expected[p]]
    if changed:
        raise ValueError(f"checked-out bytes differ from the tagged blobs: {', '.join(changed[:5])}")


def main():
    args = sys.argv[1:]
    if len(args) == 5 and args[1] == "--repo" and args[3] == "--worktree":
        check(args[2], args[0])
        check_worktree(args[2], args[0], args[4])
        print("[ok] checked-out release source equals the tagged blobs")
        return
    repo = "."
    if len(args) == 3 and args[1] == "--repo":
        repo = args[2]
        args = args[:1]
    if len(args) != 1:
        raise ValueError("usage: release-source-check.py <commit> [--repo DIR]")
    check(repo, args[0])
    print("[ok] release source has no toolchain selector, Cargo configuration, build script, symlink or escaping path")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError, tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        detail = str(error) if isinstance(error, ValueError) else "unreadable release source"
        sys.exit("error: " + detail)
