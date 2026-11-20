# Controller Test-Driver Seam (`controllers/v0`)

The test-driver seam allows an external wire exerciser to drive a
controller-under-test against a fake or recorded harness peer and export bounded
scenario evidence without the exerciser importing controller internals or asking
the controller for expected answers.

## Seam Principles

1. **One-way scenario execution:** The exerciser supplies a scenario identifier
   (`scenario_id` matching `^fixture-[a-z0-9-]+$`), a synthetic host-supplied
   attachment ([`attachment-handle.schema.json`](../../../schemas/crowprims/controllers/v0/attachment-handle.schema.json)),
   and an ordered list of Class 3 operation requests or Class 4 callback
   responses.
2. **Oracle independence:** The controller-under-test never evaluates whether a
   scenario passed. It emits an
   [`evidence-export.schema.json`](../../../schemas/crowprims/controllers/v0/evidence-export.schema.json)
   document containing only what it observed and emitted (`requests_issued`,
   `outcomes_recorded` with `native_method`/`target_id`/`client_correlation_id`,
   `callbacks_recorded` with `turn_id`/`native_request_id`,
   `observations_recorded`, `observation_events`, `coverage_gaps`,
   `content_retained: false`, `credentials_retained: false`). The exerciser
   compares that export against its own independent oracle and the
   [`controllers/v0-semantics`](semantic-validation.md) rules.
3. **Zero content or credential retention:** Exported evidence is content-free
   and credential-free (`content_retained: false`, `credentials_retained: false`).
