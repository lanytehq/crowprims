# crowprims-controllers documentation (`controllers/v0`)

Separately governed controller contract and feature-gated native protocol
adapter crate, established under
[ADR-0001](../../../docs/decisions/ADR-0001-controller-crate-boundary.md).

The existing `crowprims`, `crowprims-sessions`, and CLI crates remain
observation-only and take no dependency on `crowprims-controllers`.

## Documents

- [`contract-v0.md`](contract-v0.md): Normative `controllers/v0` specification
  (four seat-action classes, host-supplied attachment, single-use durable
  authorization fence, distinct Class 3 session operations, Class 4 observation
  and mandatory permission-callback seam, categorical confidence, and
  credential/content non-retention rules).
- [`semantic-validation.md`](semantic-validation.md): Versioned semantic layer
  (`controllers/v0-semantics` `0.1.0`, rules `SEM-C01`..`SEM-C10`) for cross-field
  and cross-record invariants beyond JSON Schema 2020-12.
- [`driver-seam.md`](driver-seam.md): Test-driver seam specification for
  external wire-exerciser scenario execution and bounded evidence export.
- [`schemas/crowprims/controllers/v0/`](../../../schemas/crowprims/controllers/v0/):
  Canonical JSON Schema 2020-12 contracts, sterile fixtures, semantic manifest,
  and [`packet-v1`](../../../schemas/crowprims/controllers/v0/packet-v1/).
