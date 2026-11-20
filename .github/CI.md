# CI note

The required PR gate is `fast` on `ubuntu-latest`. Hosted smokes are
three cells on every push/PR. arm64 labs are two more cells, same-repo
only, and must not be marked required. Fork PRs therefore see three
native smokes, not five.

## Jobs

| Job | When | Role |
| --- | --- | --- |
| `format` | every push/PR | actionlint only, inside the pinned goneat tools image (no cargo/rustc there) |
| `fast` | every push/PR (**required**) | `cargo fmt` check, clippy `-D warnings`, `cargo test --workspace --locked`, `make demo-release`, MSRV 1.89.0 |
| `platform-smoke-hosted` | every push/PR | three native cells; clippy + locked tests; `fail-fast: false` |
| `platform-smoke-arm64` | same-repo only | two native cells; clippy + locked tests; `fail-fast: false`; not a required gate |

`.github/actionlint.yaml` lists the custom runner labels so actionlint
does not treat them as unknown. That file does not deploy a runner.

## Hosted smokes (every push/PR)

| `runs-on` | rustc host |
| --- | --- |
| `ubuntu-latest` | `x86_64-unknown-linux-gnu` |
| `macos-15` | `aarch64-apple-darwin` |
| `windows-latest` | `x86_64-pc-windows-msvc` |

## arm64 labs (same-repo only)

| `runs-on` | rustc host |
| --- | --- |
| `ubuntu-latest-arm64-s` | `aarch64-unknown-linux-gnu` |
| `windows-latest-arm64-s` | `aarch64-pc-windows-msvc` |

No musl, no macOS Intel. Windows steps use `shell: bash`. Checkouts
use `persist-credentials: false`. The five native cells exist as a
matrix; they are not one required 5-wide gate, and fork PRs do not run
the arm64 pair.
