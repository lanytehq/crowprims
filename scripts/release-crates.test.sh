#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# The ordered crate plan: order, publishability, predecessors, tier0,
# path-only dev-dependency stripping rule, and the release version.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
python3 -B - "$fixture_root/scripts" "$fixture_dir" <<'PY'
import importlib.util
import pathlib
import sys
spec = importlib.util.spec_from_file_location('rc', pathlib.Path(sys.argv[1]) / 'release-crates.py')
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

def dep_entry(name, kind=None, req='^0.6.0'):
    return {'name': name, 'kind': kind, 'req': req}

def pkg(name, deps=(), publish=None):
    return {
        'name': name,
        'publish': publish,
        'dependencies': [d if isinstance(d, dict) else dep_entry(d) for d in deps],
    }

def manifests(names, flag=True):
    return {n: {'package': {'publish': flag}} for n in names}

order = [
    'crowprims-store',
    'crowprims-controllers',
    'crowprims-sessions',
    'crowprims',
    'crowprims-transcripts',
]
graph = [
    pkg('crowprims-store'),
    pkg('crowprims-controllers'),
    pkg('crowprims-sessions', [
        dep_entry('crowprims-store'),
        dep_entry('crowprims-testkit', kind='dev', req='*'),
    ]),
    pkg('crowprims', ['crowprims-sessions']),
    pkg('crowprims-transcripts', [
        dep_entry('crowprims-store'),
        dep_entry('crowprims-sessions'),
        dep_entry('crowprims-testkit', kind='dev', req='*'),
    ]),
    pkg('crowprims-testkit', publish=[]),
    pkg('crowprims-cli', ['crowprims-sessions', 'crowprims-transcripts'], publish=[]),
]
rc.validate(graph, order, manifests(order))
assert rc.tier0(graph, order) == ['crowprims-store', 'crowprims-controllers']
assert rc.predecessors(graph, order, 'crowprims-store') == []
assert rc.predecessors(graph, order, 'crowprims-controllers') == []
assert rc.predecessors(graph, order, 'crowprims-sessions') == ['crowprims-store']
assert rc.predecessors(graph, order, 'crowprims') == ['crowprims-store', 'crowprims-sessions']
assert rc.predecessors(graph, order, 'crowprims-transcripts') == ['crowprims-store', 'crowprims-sessions']

def rejects(packages, names, mans, needle):
    try:
        rc.validate(packages, names, mans)
    except ValueError as error:
        assert needle in str(error), (needle, str(error))
        return
    raise SystemExit(f'expected rejection: {needle}')

rejects(graph, order + ['crowprims-extra'], manifests(order + ['crowprims-extra']), 'not in this workspace: crowprims-extra')
swapped = ['crowprims-sessions', 'crowprims-store', 'crowprims-controllers', 'crowprims', 'crowprims-transcripts']
rejects(graph, swapped, manifests(swapped), 'crowprims-sessions must follow crowprims-store')
rejects(graph, order[:-1], manifests(order[:-1]), 'missing from the list: crowprims-transcripts')
rejects(graph, order, {**manifests(order), 'crowprims-store': {'package': {'publish': False}}}, 'explicitly set publish = true')
leaky = graph[:-1] + [pkg('crowprims-cli', ['crowprims-sessions'])]
rejects(leaky, order, manifests(order), 'missing from the list: crowprims-cli')
# Normal dependency on unpublished crate is rejected.
normal_unpub = [
    p if p['name'] != 'crowprims-sessions'
    else pkg('crowprims-sessions', ['crowprims-store', 'crowprims-testkit'])
    for p in graph
]
rejects(normal_unpub, order, manifests(order), 'depends on unpublished workspace crate crowprims-testkit')
# Versioned dev-dependency on unpublished crate is also rejected (Cargo will not strip it).
versioned_dev_unpub = [
    p if p['name'] != 'crowprims-sessions'
    else pkg('crowprims-sessions', [dep_entry('crowprims-store'), dep_entry('crowprims-testkit', kind='dev', req='^0.6.0')])
    for p in graph
]
rejects(versioned_dev_unpub, order, manifests(order), 'depends on unpublished workspace crate crowprims-testkit')

plan = pathlib.Path(sys.argv[1]).parent / 'config/release/publishable-crates.txt'
names = rc.read_plan(plan)
assert names == order, names
for bad in ('crowprims-store\n\ncrowprims\n', 'crowprims\ncrowprims\n', ' crowprims\n', 'other-crate\n', '# comment\ncrowprims\n'):
    tmp = pathlib.Path(sys.argv[2]) / 'plan'
    try:
        tmp.write_text(bad, encoding='utf-8')
        try:
            rc.read_plan(tmp)
        except ValueError:
            continue
        raise SystemExit(f'expected plan rejection for {bad!r}')
    finally:
        tmp.unlink(missing_ok=True)
PY

# A tagged tree whose crate version differs from VERSION is refused.
src="$fixture_dir/source"
mkdir -p "$src/crates" "$src/config/release"
cp "$fixture_root/Cargo.toml" "$fixture_root/Cargo.lock" "$fixture_root/VERSION" "$src/"
cp -R "$fixture_root/crates/." "$src/crates/"
cp -R "$fixture_root/scripts" "$src/scripts"
cp "$fixture_root/config/release/publishable-crates.txt" "$src/config/release/"
PYTHONDONTWRITEBYTECODE=1 python3 "$src/scripts/release-crates.py" --source-root "$src" check
[[ "$(PYTHONDONTWRITEBYTECODE=1 python3 "$src/scripts/release-crates.py" --source-root "$src" tier0 | tr '\n' ' ')" == "crowprims-store crowprims-controllers " ]]
[[ "$(PYTHONDONTWRITEBYTECODE=1 python3 "$src/scripts/release-crates.py" --source-root "$src" predecessors crowprims-transcripts | tr '\n' ' ')" == "crowprims-store crowprims-sessions " ]]
printf '9.9.9\n' >"$src/VERSION"
expect_fail_with 'crate version differs from VERSION 9.9.9' \
	env PYTHONDONTWRITEBYTECODE=1 python3 "$src/scripts/release-crates.py" --source-root "$src" check
echo '[ok] crate plan controls passed'
