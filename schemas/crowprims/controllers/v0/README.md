# crowprims/controllers/v0 — Controller Contract Schema Family

JSON Schema 2020-12 contracts, synthetic-normative fixtures, semantic validation
manifest, and frozen `packet-v1` input packet for `crowprims-controllers`,
governed by [ADR-0001](../../../docs/decisions/ADR-0001-controller-crate-boundary.md).

## Schemas

| Schema | `$id` | Purpose |
| --- | --- | --- |
| [`attachment-handle.schema.json`](attachment-handle.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/attachment-handle.schema.json` | Opaque host-supplied Class 1/2 attachment handle binding one explicitly owned target session or thread. |
| [`operation-request.schema.json`](operation-request.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/operation-request.schema.json` | Bounded Class 3 session operation (`start-turn`, `queue-turn`, `modify-in-progress-turn`, `interrupt`, `reconcile-target-state`, `rejoin-owned-attachment`) with narrow host-built input and single-use durable authorization fence. |
| [`operation-outcome.schema.json`](operation-outcome.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/operation-outcome.schema.json` | Four-valued dispatch outcome (`not-sent`, `native-rejected`, `accepted`, `unknown`) with correlation and reconciliation snapshot. |
| [`observation-record.schema.json`](observation-record.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/observation-record.schema.json` | Content-free Class 4 event-stream observation metadata and explicit coverage gaps. |
| [`callback-request.schema.json`](callback-request.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/callback-request.schema.json` | Class 4 harness-originated permission, approval, file, MCP, or clarification callback with deadline and cancellation token. |
| [`callback-answer.schema.json`](callback-answer.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/callback-answer.schema.json` | Class 4 authorized callback answer, late-answer rejection (without native I/O), or absent-handler refusal receipt (`confirmed-denial` vs `unknown`). |
| [`capability-report.schema.json`](capability-report.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/capability-report.schema.json` | Adapter capability report using the pinned [`3leaps/crucible` `v0.2.7` vocabulary](../../../docs/contracts/crucible-agent-interface-pin.md) and native surface stability (`stable` / `experimental`). |
| [`evidence-export.schema.json`](evidence-export.schema.json) | `https://schemas.lanyte.dev/crowprims/controllers/v0/evidence-export.schema.json` | Test-driver seam evidence export for external wire-exerciser scenario verification. |

## Validation

```bash
make check-controllers-v0
# or directly:
python3 -I tools/validate-controllers-v0.py
cargo test --locked -p crowprims-controllers
```
