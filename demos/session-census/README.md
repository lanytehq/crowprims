# Session census demo

This is the live-host operator check: it proves crowprims can discover real
local coding-harness sessions and perform safeguarded lookup and identity
matching. It is not the deterministic release evidence; that is `make
demo-release` (fixed synthetic fixtures, stable assertions, primary). Keep
this demo's raw JSON local.

Run from the repository root:

```bash
make demo-session-census
```

The command emits `crowprims/session-discovery-report/v0` JSON. A useful run:

- returns at least one installed harness driver;
- emits only normalized metadata described by
  `schemas/crowprims/v0/session-record.schema.json`;
- reports malformed or unavailable sources in `warnings` without suppressing
  healthy drivers; and
- treats `observed_live` as positive process evidence, never proof that a
  non-observed session has stopped.

Use one returned harness and session ID to exercise exact lookup:

```bash
cargo run --locked -p crowprims-cli -- \
  get opencode SESSION_ID --since-hours 168 --json
```

Identity search accepts labeled exact markers, scans at most 1 MiB per session
by default, and emits labels rather than values or source excerpts:

```bash
cargo run --locked -p crowprims-cli -- search \
  --since-hours 168 \
  --marker 'role=EXAMPLE_ROLE=example-role' \
  --max-sessions 1000 \
  --json
```

Configured marker values are locally sensitive input. Do not use secrets as
markers. A `scan_truncated` result is positive evidence for emitted labels;
truncated scans without a match appear under `inconclusive` and are not
negative evidence.

The complete JSON report is also locally sensitive. Session IDs, paths,
timestamps, process IDs, and warnings can reveal host activity. Keep demo
output local unless it has been deliberately reviewed and redacted.

This demo is run by crowprims maintainers for each release cut. It does not
make downstream projects responsible for proving the library works.
