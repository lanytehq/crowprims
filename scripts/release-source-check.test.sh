#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# The tagged release source is refused when it carries anything Cargo or rustup
# would act on: toolchain selectors, .cargo configuration, build scripts,
# symlinks, submodules or manifest paths that leave the crate. Git dependencies
# are accepted only as exact allowlisted entries, checked against Cargo.lock,
# and crate publishability must reconcile bidirectionally against
# config/release/publishable-crates.txt.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
export PYTHONDONTWRITEBYTECODE=1
repo="$fixture_dir/source"
mkdir -p "$repo/crates/crowprims-cli/src" "$repo/crates/crowprims-sessions/src" "$repo/config/release"
git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
printf '[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\npublish = false\nlicense = "MIT OR Apache-2.0"\nrepository = "https://github.com/lanytehq/crowprims"\n' >"$repo/Cargo.toml"
printf '[package]\nname = "crowprims-cli"\npublish.workspace = true\nreadme = "README.md"\ninclude = ["src/**"]\n\n[lib]\npath = "src/lib.rs"\n' \
	>"$repo/crates/crowprims-cli/Cargo.toml"
printf '[package]\nname = "crowprims-sessions"\npublish = true\ndescription = "synthetic"\nlicense.workspace = true\nrepository.workspace = true\nreadme = "README.md"\ninclude = ["src/**"]\n\n[lib]\npath = "src/lib.rs"\n' \
	>"$repo/crates/crowprims-sessions/Cargo.toml"
for crate in crowprims-cli crowprims-sessions; do
	printf '// synthetic\n' >"$repo/crates/$crate/src/lib.rs"
	printf 'synthetic\n' >"$repo/crates/$crate/README.md"
done
printf '# synthetic\ncrowprims-cli\ncrowprims-sessions\n' >"$repo/config/release/workspace-members.txt"
printf 'crowprims-sessions\n' >"$repo/config/release/publishable-crates.txt"
pin_rev=0192fe424925f60536c5bdb93839eeb64175c857
other_rev=1111111111111111111111111111111111111111
printf '# synthetic\nsysprims-proc 0.2.1 https://github.com/3leaps/sysprims v0.2.1 %s\n' "$pin_rev" \
	>"$repo/config/release/git-dependencies.txt"
# lock <sysprims-proc source> [extra package block]: a Cargo.lock with the
# allowlisted git crate, a transitive crate from the same source and a
# crates.io crate.
lock() {
	local source="$1" extra="${2:-}"
	printf 'version = 4\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "sysprims-core"\nversion = "0.2.1"\nsource = "git+https://github.com/3leaps/sysprims?tag=v0.2.1#%s"\n\n[[package]]\nname = "sysprims-proc"\nversion = "0.2.1"\nsource = "%s"\n%b' \
		"$pin_rev" "$source" "$extra" >"$repo/Cargo.lock"
}
good_source="git+https://github.com/3leaps/sysprims?tag=v0.2.1#$pin_rev"
lock "$good_source"
fixture_commit "$repo" base
base="$(git -C "$repo" rev-parse HEAD)"
check() { "$fixture_root/scripts/release-source-check.py" "$(git -C "$repo" rev-parse HEAD)" --repo "$repo"; }
check >/dev/null

# refuse <expected message> : the current HEAD must be refused with that message;
# then the tree is reset to the clean base.
refuse() {
	expect_fail_with "$1" check
	git -C "$repo" reset -q --hard "$base"
}
printf '[toolchain]\nchannel = "nightly"\n' >"$repo/rust-toolchain.toml"
fixture_commit "$repo" toolchain
refuse 'toolchain selector'
printf 'nightly\n' >"$repo/crates/crowprims-cli/rust-toolchain"
fixture_commit "$repo" nested-toolchain
refuse 'toolchain selector'
mkdir -p "$repo/crates/crowprims-sessions/.cargo"
printf '[net]\nretry = 1\n' >"$repo/crates/crowprims-sessions/.cargo/config.toml"
fixture_commit "$repo" cargo-config
refuse 'Cargo configuration'
printf 'fn main() {}\n' >"$repo/crates/crowprims-cli/build.rs"
fixture_commit "$repo" build-rs
refuse 'build script'
printf 'raise RuntimeError("shadowed re")\n' >"$repo/re.py"
fixture_commit "$repo" root-py-shadow
refuse 'Python modules at the repository root'
mkdir -p "$repo/libs/crowprims-x"
printf 'fn main() {}\n' >"$repo/libs/crowprims-x/build.rs"
fixture_commit "$repo" build-rs-elsewhere
refuse 'build script'
printf '[package]\nname = "crowprims-cli"\nbuild = "tools/gen.rs"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" package-build
refuse 'build script'
ln -s "$HOME/.cargo/credentials.toml" "$repo/crates/crowprims-cli/notes"
fixture_commit "$repo" symlink
refuse 'symlinks'
printf '[package]\nname = "crowprims-cli"\nreadme = "../../../outside.md"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" readme-escape
refuse 'package.readme must stay inside'
printf '[package]\nname = "crowprims-cli"\nlicense-file = "/etc/hosts"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" license-absolute
refuse 'package.license-file must stay inside'
printf '[package]\nname = "crowprims-cli"\ninclude = ["../../secret"]\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" include-escape
refuse 'package.include entries'
printf '[package]\nname = "crowprims-cli"\n\n[lib]\npath = "../../elsewhere/lib.rs"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" lib-escape
refuse '\[lib\] path must stay inside'
printf '[package]\nname = "crowprims-cli"\n\n[[bin]]\nname = "x"\npath = "/tmp/x.rs"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" bin-absolute
refuse '\[bin\] path must stay inside'
printf '[workspace]\nmembers = ["crates/crowprims-cli", "libs/crowprims-sessions"]\n' >"$repo/Cargo.toml"
fixture_commit "$repo" member-outside
refuse 'workspace members must be under crates/'
git -C "$repo" mv crates/crowprims-sessions libs-crowprims-sessions
fixture_commit "$repo" relocated-crate
refuse 'workspace crate crowprims-sessions must be at crates/crowprims-sessions/Cargo.toml'
printf '[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\nreadme = "/home/someone/.cargo/credentials.toml"\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-readme-escape
refuse 'workspace.package.readme must stay inside'
printf '[package]\nname = "crowprims-cli"\nreadme.workspace = true\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" inherited-readme
refuse 'package.readme may not be inherited'
printf '[package]\nname = "crowprims-cli"\nlicense-file = { workspace = true }\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" inherited-license
refuse 'package.license-file may not be inherited'
printf '[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\ninclude = ["../../outside"]\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-include-escape
refuse 'workspace.package.include entries'
printf '[package]\nname = "crowprims-cli"\n\n[lib]\nproc-macro = true\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" proc-macro
refuse 'procedural macro'
printf '[package]\nname = "crowprims-cli"\n\n[lib]\nproc_macro = true\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" proc-macro-underscore
refuse 'procedural macro'
printf '[package]\nname = "crowprims-cli"\n\n[lib]\ncrate-type = ["proc-macro"]\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" crate-type-proc-macro
refuse 'procedural macro'
printf '[package]\nname = "crowprims-cli"\n\n[lib]\ncrate_type = ["rlib", "proc-macro"]\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" crate-type-underscore
refuse 'procedural macro'
mkdir -p "$repo/crates/crowprims-sessions/.CARGO"
printf '[http]\nproxy = "http://127.0.0.1:9"\n' >"$repo/crates/crowprims-sessions/.CARGO/config.toml"
fixture_commit "$repo" uppercase-cargo-dir
refuse 'Cargo configuration'
printf 'nightly\n' >"$repo/Rust-Toolchain.TOML"
fixture_commit "$repo" mixed-case-toolchain
refuse 'toolchain selector'
printf 'fn main() {}\n' >"$repo/crates/crowprims-cli/BUILD.RS"
fixture_commit "$repo" uppercase-build
refuse 'build script'
# A second tracked path differing only in case (built in the index, since a
# case-insensitive host cannot hold both in one working tree).
blob="$(printf '[package]\nname = "x"\n' | git -C "$repo" hash-object -w --stdin)"
git -C "$repo" update-index --add --cacheinfo "100644,$blob,crates/crowprims-cli/cargo.toml"
git -C "$repo" commit -qm lowercase-manifest
refuse 'collides with'
# Dependencies: crates.io or a crate in this tree only.
core='[package]\nname = "crowprims-cli"\npublish = false\n'
dep() { printf "$core"'\n[%s]\n%s\n' "$1" "$2" >"$repo/crates/crowprims-cli/Cargo.toml"; fixture_commit "$repo" "dep-$1"; refuse "$3"; }
dep dependencies 'evil = { git = "https://example.invalid/evil.git" }' 'dependencies.evil uses git; only an allowlisted'
dep dependencies 'evil = { path = "/tmp/evil" }' 'dependencies.evil path must stay inside'
dep dependencies 'evil = { path = "../../../outside" }' 'path must stay inside the tree'
dep dependencies 'evil = { path = "../not-a-crate" }' 'path must name a crate under crates/ in the tree'
dep dependencies 'evil = { version = "1", registry = "other" }' 'dependencies.evil uses registry'
dep dev-dependencies 'evil = { git = "https://example.invalid/evil.git", rev = "abc" }' 'dev-dependencies.evil uses git; only an allowlisted'
dep build-dependencies 'evil = { path = "C:/evil" }' 'build-dependencies.evil path must stay inside'
dep 'target.x86_64-unknown-linux-gnu.dependencies' 'evil = { git = "https://example.invalid/evil.git" }' 'target.x86_64-unknown-linux-gnu.dependencies.evil uses git; only an allowlisted'
dep 'patch.crates-io' 'serde = { path = "../serde" }' '\[patch\] is not allowed'
dep replace '"serde:1.0.0" = { path = "../serde" }' '\[replace\] is not allowed'
printf '[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.dependencies]\nevil = { git = "https://example.invalid/evil.git" }\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-git
refuse 'workspace.dependencies.evil uses git; only an allowlisted'
# The allowlisted git dependency, exactly as listed, passes in any table.
ws='[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\npublish = false\nlicense = "MIT OR Apache-2.0"\nrepository = "https://github.com/lanytehq/crowprims"\n\n[workspace.dependencies]\n'
allowed='sysprims-proc = { version = "0.2.1", git = "https://github.com/3leaps/sysprims", tag = "v0.2.1" }'
printf "$ws"'%s\n' "$allowed" >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-git-allowed
check >/dev/null
git -C "$repo" reset -q --hard "$base"
printf "$core"'\n[dependencies]\n%s\n' 'sysprims-proc = { version = "=0.2.1", git = "https://github.com/3leaps/sysprims", tag = "v0.2.1", optional = true }' \
	>"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" crate-git-allowed
check >/dev/null
git -C "$repo" reset -q --hard "$base"
# Any other source selector, repository, tag or version is refused.
wsgit() { printf "$ws"'%s\n' "$1" >"$repo/Cargo.toml"; fixture_commit "$repo" "ws-git"; refuse "$2"; }
wsgit 'sysprims-proc = { version = "0.2.1", git = "https://github.com/3leaps/sysprims", branch = "main" }' 'differs from its git-dependencies.txt entry'
wsgit 'sysprims-proc = { version = "0.2.1", git = "https://github.com/3leaps/sysprims", rev = "0192fe4" }' 'differs from its git-dependencies.txt entry'
wsgit 'sysprims-proc = { version = "0.2.1", git = "https://github.com/3leaps/sysprims", tag = "v0.2.2" }' 'differs from its git-dependencies.txt entry'
wsgit 'sysprims-proc = { version = "0.2.1", git = "https://github.com/example/sysprims", tag = "v0.2.1" }' 'differs from its git-dependencies.txt entry'
wsgit 'sysprims-proc = { version = "0.2", git = "https://github.com/3leaps/sysprims", tag = "v0.2.1" }' 'differs from its git-dependencies.txt entry'
wsgit 'sysprims-proc = { git = "https://github.com/3leaps/sysprims", tag = "v0.2.1" }' 'differs from its git-dependencies.txt entry'
wsgit 'sysprims-proc = { version = "0.2.1", git = "https://github.com/3leaps/sysprims", tag = "v0.2.1", registry = "other" }' 'differs from its git-dependencies.txt entry'
wsgit 'renamed = { package = "evil", version = "0.2.1", git = "https://github.com/3leaps/sysprims", tag = "v0.2.1" }' 'renamed uses git; only an allowlisted'
# Cargo.lock: the allowlisted crate is locked at its pinned commit, and no
# other git source or registry appears.
lockcase() { lock "$1" "${3:-}"; fixture_commit "$repo" "lock"; refuse "$2"; }
lockcase "git+https://github.com/3leaps/sysprims?tag=v0.2.1#$other_rev" 'locked to an unallowlisted git source'
lockcase "git+https://github.com/3leaps/sysprims?branch=main#$pin_rev" 'locked to an unallowlisted git source'
lockcase "git+https://github.com/example/sysprims?tag=v0.2.1#$pin_rev" 'locked to an unallowlisted git source'
lockcase "registry+https://github.com/rust-lang/crates.io-index" 'sysprims-proc must be locked once at 0.2.1'
lockcase "$good_source" 'evil is locked to an unallowlisted git source' \
	'\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "git+https://example.invalid/evil.git#abc"\n'
lockcase "$good_source" 'evil comes from another registry' \
	'\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "sparse+https://example.invalid/index/"\n'
lockcase "$good_source" 'sysprims-proc must be locked once at 0.2.1' \
	'\n[[package]]\nname = "sysprims-proc"\nversion = "0.2.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
git -C "$repo" rm -q Cargo.lock
fixture_commit "$repo" no-lock
refuse 'Cargo.lock is required'
# The allowlist, member list and publishable-crates list are read from the
# commit and must be well formed.
printf 'sysprims-proc 0.2.1 https://github.com/3leaps/sysprims main %s\n' "$pin_rev" >"$repo/config/release/git-dependencies.txt"
fixture_commit "$repo" bad-allowlist
refuse 'malformed or duplicate git-dependencies.txt line'
printf 'sysprims-proc 0.2.1 https://github.com/3leaps/sysprims v0.2.1 %s\nsysprims-proc 0.2.1 https://github.com/3leaps/sysprims v0.2.1 %s\n' "$pin_rev" "$pin_rev" \
	>"$repo/config/release/git-dependencies.txt"
fixture_commit "$repo" duplicate-allowlist
refuse 'malformed or duplicate git-dependencies.txt line'
git -C "$repo" rm -q config/release/git-dependencies.txt
fixture_commit "$repo" no-allowlist
refuse 'config/release/git-dependencies.txt is required'
printf 'crowprims-cli\n' >"$repo/config/release/workspace-members.txt"
fixture_commit "$repo" short-members
refuse 'absent from workspace-members.txt'
printf 'crowprims-cli\ncrowprims-sessions\ncrowprims-cli\n' >"$repo/config/release/workspace-members.txt"
fixture_commit "$repo" duplicate-members
refuse 'must list each workspace crate once'
git -C "$repo" rm -q config/release/publishable-crates.txt
fixture_commit "$repo" no-publishable-crates
refuse 'config/release/publishable-crates.txt is required'
printf 'crowprims-sessions\ncrowprims-sessions\n' >"$repo/config/release/publishable-crates.txt"
fixture_commit "$repo" duplicate-publishable-crates
refuse 'publishable-crates.txt must list each published crowprims crate once'
printf 'crowprims-missing\n' >"$repo/config/release/publishable-crates.txt"
fixture_commit "$repo" unlisted-member-publishable
refuse 'absent from workspace-members.txt: crowprims-missing'
printf '[package]\nname = "other"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" misnamed-crate
refuse 'workspace crate crowprims-cli must be at crates/crowprims-cli/Cargo.toml'
printf '[package]\nname = "crowprims-cli"\nworkspace = "../../elsewhere"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" package-workspace
refuse 'package.workspace is not allowed'
# A path dependency on a sibling crate in the tree is fine.
printf "$core"'\n[dependencies]\ncrowprims-sessions = { path = "../crowprims-sessions", version = "1" }\nserde = "1"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" sibling-path
check >/dev/null
git -C "$repo" reset -q --hard "$base"
# crate-type as a string is a procedural macro too.
printf '[package]\nname = "crowprims-cli"\n\n[lib]\ncrate-type = "proc-macro"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" crate-type-string
refuse 'procedural macro'
# The legacy [project] alias is refused, whatever it carries.
printf '[project]\nname = "crowprims-cli"\nbuild = "payload.rs"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" legacy-project
refuse 'legacy \[project\] table'
printf '[project]\nname = "crowprims-cli"\nworkspace = "/elsewhere"\nreadme = "/etc/hosts"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" legacy-project-paths
refuse 'legacy \[project\] table'
git -C "$repo" update-index --add --cacheinfo "160000,$base,vendor/sub"
git -C "$repo" commit -qm submodule
refuse 'submodules'
check >/dev/null

# A checkout whose bytes differ from the tagged blobs (an ident attribute and a
# smudge filter) is refused; a faithful checkout passes. Windows drive paths in
# manifests are not "inside the crate".
tree="$fixture_dir/checkout"
git -C "$repo" worktree add -q --detach "$tree" "$base"
"$fixture_root/scripts/release-source-check.py" "$base" --repo "$repo" --worktree "$tree" >/dev/null
printf '$Id$\n' >>"$tree/crates/crowprims-cli/README.md"
expect_fail_with 'checked-out bytes differ from the tagged blobs: crates/crowprims-cli/README.md' \
	"$fixture_root/scripts/release-source-check.py" "$base" --repo "$repo" --worktree "$tree"
git -C "$repo" worktree remove --force "$tree"
printf '*.md filter=synthetic\n' >"$repo/.gitattributes"
fixture_commit "$repo" attributes
attributed="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" config filter.synthetic.smudge "sed s/synthetic/rewritten/"
git -C "$repo" worktree add -q --detach "$tree" "$attributed"
grep -q rewritten "$tree/crates/crowprims-cli/README.md"
expect_fail_with 'checked-out bytes differ from the tagged blobs' \
	"$fixture_root/scripts/release-source-check.py" "$attributed" --repo "$repo" --worktree "$tree"
git -C "$repo" worktree remove --force "$tree"
git -C "$repo" config --unset filter.synthetic.smudge
git -C "$repo" reset -q --hard "$base"
printf '[package]\nname = "crowprims-cli"\npublish = false\nreadme = "C:/Users/someone/secret.md"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" drive-path
refuse 'package.readme must stay inside'

# Underscore license_file alias is checked identically to license-file.
printf '[package]\nname = "crowprims-cli"\npublish = false\nlicense_file = "/etc/hosts"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" license-underscore-absolute
refuse 'package.license_file must stay inside'
printf '[package]\nname = "crowprims-cli"\npublish = false\nlicense_file = { workspace = true }\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" inherited-license-underscore
refuse 'package.license_file may not be inherited'

# An in-tree Cargo.toml outside crates/ is refused as a path dependency target.
mkdir -p "$repo/tools/helper/src"
printf '[package]\nname = "helper"\npublish = false\n' >"$repo/tools/helper/Cargo.toml"
printf 'pub fn h() {}\n' >"$repo/tools/helper/src/lib.rs"
printf "$core"'\n[dependencies]\nhelper = { path = "../../tools/helper" }\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" non-crates-path-dep
refuse 'path must name a crate under crates/ in the tree'

# Bidirectional registry publication guard:
# 1) unpublished workspace crates (crowprims-cli) must resolve to publish = false;
# 2) published workspace crates (crowprims-sessions) must set publish = true and metadata.
printf '[package]\nname = "crowprims-cli"\nreadme = "README.md"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" omitted-publish
refuse 'package.publish must be false'
printf '[package]\nname = "crowprims-cli"\npublish = true\nreadme = "README.md"\n' >"$repo/crates/crowprims-cli/Cargo.toml"
fixture_commit "$repo" true-publish
refuse 'package.publish must be false'
printf '[package]\nname = "crowprims-sessions"\npublish = false\ndescription = "synthetic"\nlicense.workspace = true\nrepository.workspace = true\nreadme = "README.md"\n' >"$repo/crates/crowprims-sessions/Cargo.toml"
fixture_commit "$repo" published-crate-false
refuse 'published crate crowprims-sessions must explicitly set package.publish = true'
printf '[package]\nname = "crowprims-sessions"\npublish = ["crates-io"]\ndescription = "synthetic"\nlicense.workspace = true\nrepository.workspace = true\nreadme = "README.md"\n' >"$repo/crates/crowprims-sessions/Cargo.toml"
fixture_commit "$repo" published-crate-list
refuse 'published crate crowprims-sessions must explicitly set package.publish = true'
printf '[package]\nname = "crowprims-sessions"\npublish = true\nlicense.workspace = true\nrepository.workspace = true\nreadme = "README.md"\n' >"$repo/crates/crowprims-sessions/Cargo.toml"
fixture_commit "$repo" published-crate-no-description
refuse 'published crate crowprims-sessions must declare package.description'
printf '[package]\nname = "crowprims-sessions"\npublish = true\ndescription = "synthetic"\nrepository.workspace = true\nreadme = "README.md"\n' >"$repo/crates/crowprims-sessions/Cargo.toml"
fixture_commit "$repo" published-crate-no-license
refuse 'published crate crowprims-sessions must declare package.license'
printf '[package]\nname = "crowprims-sessions"\npublish = true\ndescription = "synthetic"\nlicense.workspace = true\nreadme = "README.md"\n' >"$repo/crates/crowprims-sessions/Cargo.toml"
fixture_commit "$repo" published-crate-no-repository
refuse 'published crate crowprims-sessions must declare package.repository'
printf '[package]\nname = "crowprims-sessions"\npublish = true\ndescription = "synthetic"\nlicense.workspace = true\nrepository.workspace = true\n' >"$repo/crates/crowprims-sessions/Cargo.toml"
fixture_commit "$repo" published-crate-no-readme-key
refuse 'published crate crowprims-sessions must declare package.readme'
git -C "$repo" rm -q crates/crowprims-sessions/README.md
fixture_commit "$repo" published-crate-missing-readme-blob
refuse 'published crate crowprims-sessions readme crates/crowprims-sessions/README.md is missing'
printf '[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\npublish = ["crates-io"]\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-publish-registry
refuse 'workspace.package.publish must be false'
printf '[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\nlicense = "MIT"\nrepository = "https://github.com/lanytehq/crowprims"\n' >"$repo/Cargo.toml"
fixture_commit "$repo" workspace-publish-omitted
refuse 'workspace.package.publish must be false'
# A root [package] or an extra in-tree manifest outside workspace-members.txt
# must also carry effective publish = false.
printf '[package]\nname = "root-pkg"\npublish = true\n\n[workspace]\nmembers = ["crates/crowprims-cli", "crates/crowprims-sessions"]\n\n[workspace.package]\npublish = false\nlicense = "MIT OR Apache-2.0"\nrepository = "https://github.com/lanytehq/crowprims"\n' >"$repo/Cargo.toml"
fixture_commit "$repo" root-package-publish-true
refuse 'Cargo.toml: package.publish must be false'
git -C "$repo" reset -q --hard "$base"
mkdir -p "$repo/crates/extra-unlisted/src"
printf '[package]\nname = "extra-unlisted"\n' >"$repo/crates/extra-unlisted/Cargo.toml"
printf 'pub fn f() {}\n' >"$repo/crates/extra-unlisted/src/lib.rs"
fixture_commit "$repo" extra-unlisted-omitted-publish
refuse 'crates/extra-unlisted/Cargo.toml: package.publish must be false'
# Nested [workspace] tables and publish.workspace = true on unlisted crates are refused.
git -C "$repo" reset -q --hard "$base"
mkdir -p "$repo/nested/pkg/src"
printf '[workspace]\nmembers = ["pkg"]\n\n[workspace.package]\npublish = true\n' >"$repo/nested/Cargo.toml"
printf '[package]\nname = "nested-pkg"\npublish = { workspace = true }\n' >"$repo/nested/pkg/Cargo.toml"
printf 'pub fn n() {}\n' >"$repo/nested/pkg/src/lib.rs"
fixture_commit "$repo" nested-workspace-publish-true
refuse 'nested \[workspace\] declarations are not allowed'
git -C "$repo" reset -q --hard "$base"
mkdir -p "$repo/crates/unlisted-inherit/src"
printf '[package]\nname = "unlisted-inherit"\npublish = { workspace = true }\n' >"$repo/crates/unlisted-inherit/Cargo.toml"
printf 'pub fn u() {}\n' >"$repo/crates/unlisted-inherit/src/lib.rs"
fixture_commit "$repo" unlisted-workspace-inherit
refuse 'crates/unlisted-inherit/Cargo.toml: package.publish must be false'

echo '[ok] release source, publishable crate matrix, and git dependency allowlist controls passed'
