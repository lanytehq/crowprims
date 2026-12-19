# crowprims - AI Agent Guide

crowprims is a Rust library and CLI for read-only discovery of coding-harness
sessions through `list`, `get`, and `search`. A separately governed controller
crate boundary is accepted in `docs/decisions/ADR-0001-controller-crate-boundary.md`.

## Rules

- Session discovery (`crowprims`, `crowprims-sessions`, the CLI) is
  observation only. Do not launch, resume, adopt, signal, or terminate a
  harness process from those crates, and never turn a discovery result into a
  control grant.
- Native control lives only in the controller crate under ADR-0001. Census
  crates do not depend on it.
- Discovery never reads transcript/message content. Exact-marker search may
  inspect a bounded source representation only for case-sensitive equality;
  it never returns marker values, snippets, or surrounding content.
- Keep harness-specific parsing behind `SessionDriver` implementations.
- Reuse `sysprims-proc` for process inspection and bounded root-contained
  traversal for file discovery; do not add platform process FFI here.
- Machine JSON goes to stdout. Diagnostics go to stderr.
- Keep dependencies permissively licensed and run `cargo deny check`.
- Do not put private planning references, local paths, or credentials in
  tracked files or durable git surfaces.
- Never push without explicit maintainer approval.

## Checks

```bash
make check
make demo-release
make demo-session-census
```
