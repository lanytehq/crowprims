# Controller Contract Specification (`controllers/v0`)

Status: Normative baseline (`controllers/v0`, `packet-v1`)  
Decision record: [ADR-0001](../../../docs/decisions/ADR-0001-controller-crate-boundary.md)  
Vocabulary pin: [`3leaps/crucible` `v0.2.7`](../../../docs/contracts/crucible-agent-interface-pin.md)

## 1. Boundary and Four Seat-Action Classes

Across the four seat-action classes:

- **Class 1 (Instance lifecycle):** launch, identity assignment, stop, replace.
- **Class 2 (Posture and configuration):** model, effort, sandbox, approval
  policy, working directory, environment, role/system/developer instructions.
- **Class 3 (Session communication):** starting a turn, queuing a turn,
  modifying an in-progress turn, interrupting an active turn, querying
  target-scoped turn or queue state for reconciliation, rejoining an owned
  attachment, and delivering an authorized callback answer.
- **Class 4 (Observation and harness-originated callbacks):** observing native
  session event streams and routing harness-originated permission, approval,
  file, MCP, or clarification requests.

`crowprims-controllers` exposes **Class 3 and Class 4 operations only**. Class 1
and Class 2 remain owned by the supervising host (a seat-manager or signal-wake host) and
appear at the controller boundary solely as the opaque host-supplied attachment
([`attachment-handle.schema.json`](../../../schemas/crowprims/controllers/v0/attachment-handle.schema.json)),
never as controller authority.

## 2. Host-Supplied Attachment and Target Identity Binding

1. **No discovery-to-control path:** The controller never accepts discovery
   output—including any `crowprims` session record, PID, marker, public session
   ID, or search match—as a control target (`ADR-0001`).
2. **Exclusive target binding:** Native target identity (`target_identity.native_target_id`,
   such as a session or thread ID) is taken exclusively from the host-supplied
   attachment. Any mismatched target in an operation payload, signal, or
   discovery field—or any mismatched authorization digest or attachment
   generation—is rejected before native I/O (`outcome: "not-sent"`,
   `native_io_performed: false`, `reason_code` in `target-mismatch-pre-io`,
   `digest-mismatch-pre-io`, or `generation-mismatch-pre-io`; rules `SEM-C01`
   and `SEM-C02`).
3. **Control surface and writer exclusivity:** Attachments with `seat_class: "unknown"`,
   `transport: "unknown"`, or `control_surface` in `{"unknown", "interactive-ui"}`
   are rejected at the schema boundary. `interactive-ui` never authorizes
   automation or input injection. Owned headless stdio attachments
   (`endpoint.kind: "owned-child-stdio"`) carry `exclusive_writer: true`;
   live-attached sockets (`seat_class: "live"`) carry `exclusive_writer: false`
   because an interactive operator or peer client may initiate turns
   concurrently.
4. **Credential non-retention:** The attachment carries only an opaque
   host-held reference (`credentials_handle` matching `^cred-handle:...`).
   Runtime logs, traces, error chains, and evidence exports must never retain or
   serialize credential material (`credentials_retained: false`).

## 3. Single-Use Durable Authorization Fence

Every state-changing Class 3 operation (`start-turn`, `queue-turn`,
`modify-in-progress-turn`, `interrupt`, `rejoin-owned-attachment`) requires a
non-null `authorization` fence issued by the host's durable claim store:

- Bound to `claim_id`, `delivery_id`, `content_sha256`, `attachment_generation`,
  `durable_fence_committed: true`, and `operation_grant`.
- `origin: "signal-wake"` is permitted **only** for `start-turn` and
  `queue-turn`. Administrative operations (`modify-in-progress-turn`,
  `interrupt`, `rejoin-owned-attachment`) require `origin: "host-command"` and
  must never be triggered by a `signal-wake`.
- The host commits the claim and fences that authorization durably before any
  native I/O. A Rust value alone does not prove the durable fence.
- The controller never mints an authorization, attachment, or retry grant, and
  never opens the host's store.

## 4. Distinct Class 3 Session Operations

Starting, queuing, and modifying an in-progress turn are distinct operations
([`operation-request.schema.json`](../../../schemas/crowprims/controllers/v0/operation-request.schema.json)):

| Operation | Semantics | Native Mapping (Codex `0.163.0` stdio) | Native Mapping (Codex `0.166.0` UDS WS) |
| --- | --- | --- | --- |
| `start-turn` | Requires `attachment.exclusive_writer: true`, `precondition.requires_verified_idle: true`, and `observed_target_state: "idle"`. Pre-I/O structural refusals (`exclusive_writer: false`, `requires_verified_idle: false`, or `observed_target_state` in `{"in-progress", "not-applicable"}`) take precedence and return `outcome: "not-sent"` (`native_io_performed: false`). When `exclusive_writer: true` and `requires_verified_idle: true` and `observed_target_state: "unknown"`, returns `outcome: "unknown"` with `native_io_performed: false` (`reason_code: "unreconciled-in-progress-state"`). Never maps to a native call whose effect changes when a turn is active. | `turn/start` (on exclusive `owned-child-stdio` after idle verification) | Unsupported (`not-supported`; non-exclusive live attach cannot eliminate check-then-send TOCTOU on `turn/start`) |
| `queue-turn` | Enqueues a turn on a bound target without steering or modifying an in-flight turn. Permitted for `origin: "signal-wake"` and `origin: "host-command"`. Primary wake primitive for live-attached `0.166.0` UDS seats (safe in both `idle` and `inProgress`). | Unsupported (`not-supported`) | `thread/queue/add` (`experimentalApi: true`) |
| `modify-in-progress-turn` | Steers or injects into an active turn. Requires `origin: "host-command"` and `operation_grant: "modify-in-progress-turn"`; **never** the result of a `signal-wake`. | Unsupported (`not-supported`) | Forbidden / closed (`turn/steer` excluded) |
| `interrupt` | Interrupts a named active turn (`input.interrupt_turn_id`). Requires `origin: "host-command"`. | `turn/interrupt` | `turn/interrupt` |
| `reconcile-target-state` | Read-only target-scoped turn and queue query for deduplication and state reconciliation before any host-authorized retry. Requires `request.attachment_generation == attachment.owner_generation`. | `thread/turns/list` | `thread/queue/list` + `thread/turns/list` |
| `rejoin-owned-attachment` | Rejoins an already-live session via a host-supplied attachment without becoming adoption. Requires `origin: "host-command"`, `operation_grant: "rejoin-owned-attachment"`, and `input: null`. | Unsupported (`not-supported`) | `thread/resume` (plus `remoteControl/status/read == "disabled"` gate) |

### Narrow Host-Built Input

Operation input (`input`) contains only `client_correlation_id`,
`content_sha256`, `text_bytes`, and `interrupt_turn_id` (`additionalProperties: false`).
It exposes no sender-controlled model, tools, working directory, sandbox policy,
approval policy, system or developer instructions, or privileged instruction
overrides. Signal bodies are data, never instructions.

## 5. Operation Outcomes and Reconciliation

Every operation returns an [`operation-outcome.schema.json`](../../../schemas/crowprims/controllers/v0/operation-outcome.schema.json)
record with `outcome` in `{"not-sent", "native-rejected", "accepted", "unknown"}`
and `retry_permitted_without_reconcile: false`:

- `not-sent`: Pre-I/O rejection (`native_io_performed: false`).
- `native-rejected`: Native protocol error returned over transport (`native_io_performed: true`, `reason_code: "native-protocol-error"`).
- `accepted`: Native acknowledgement received and correlated (`native_io_performed: true`, `reason_code: "none"`).
- `unknown`: Transport timeout, disconnect after send, lost acknowledgement,
  lost Class 1/2 host acknowledgement, or unreconciled in-progress state.
  `unknown` is never an automatic retry trigger (`SEM-C05`, `SEM-C06`). Where a
  protocol does not enforce server-side deduplication of `client_correlation_id`
  (`server_side_deduplication: false`), target-scoped turn and queue state must
  be reconciled via `reconcile-target-state` before any host-authorized retry.

## 6. Class 4 Observation (Content-Free Allow-List)

Observation records ([`observation-record.schema.json`](../../../schemas/crowprims/controllers/v0/observation-record.schema.json))
expose an explicit allow-list of metadata fields (`observation_id`,
`attachment_id`, `attachment_generation`, `sequence`, `observed_at`,
`attribution`, `event_kind`, `native_method`, `correlation`, `turn_status`,
`proves_new_turn`, `content_retained: false`, `coverage_gaps`) with
`additionalProperties: false`.

- Transcript and message content are never retained, serialized, or logged.
- Transport success, an unattributed notification, or a model-written
  acknowledgement is never evidence of a new turn (`proves_new_turn: true`
  requires `attribution: "attributed"`, `event_kind: "turn-started"`, and a
  non-null `correlation.turn_id`).

## 7. Class 4 Minimum Permission-Callback Seam

Harness-originated requests ([`callback-request.schema.json`](../../../schemas/crowprims/controllers/v0/callback-request.schema.json))
and answers ([`callback-answer.schema.json`](../../../schemas/crowprims/controllers/v0/callback-answer.schema.json))
enforce five mandatory invariants:

1. **Exact binding (`SEM-C07`):** Bound to `(callback_id, attachment_id, attachment_generation, turn_id, native_request_id)`.
2. **Authorized answer (`SEM-C07`):** Host-approved or host-denied resolutions
   require a non-null `grant` bound to the attachment's `policy_handle`, with
   `grant.decision: "approve"` for `resolution: "host-approved"` and
   `grant.decision: "deny"` for `resolution: "host-denied"`.
3. **Deadline and cancellation:** Every callback carries `deadline_at` and
   `cancellation_token`.
4. **Late-answer rejection (`SEM-C08`, terminal precedence):** Any answer
   presented after `deadline_at` (`presented_at > deadline_at`, evaluated as
   parsed RFC 3339 UTC instants with up to 9 fractional nanosecond digits;
   `presented_at == deadline_at` is on-time and >9 fractional digits are
   rejected at schema admission), cancellation, attachment generation change, or
   request completion is rejected without native I/O
   (`resolution: "late-answer-rejected"`, `native_io_performed: false`).
   Terminal state (`SEM-C08`) takes precedence over absent-handler refusal
   (`SEM-C09`): an expired, cancelled, completed, or stale-generation callback
   must never emit a late refusal frame on the wire even when
   `handler_registered` is `false`.
5. **Absent handler never approves (`SEM-C09`):** When a callback is still live
   (not terminal under `SEM-C08`) and `handler_registered` is `false`, the
   controller emits the protocol's pinned refusal (`pinned_refusal_method`). The
   resulting `refusal_receipt` records `native_ack_status: "confirmed-denial"`
   (`failure_reason: "none"`) **only** when the native refusal outcome is
   confirmed by the protocol; a timeout, disconnect, or lost acknowledgement
   while sending a refusal is recorded as `native_ack_status: "unknown"`, never
   proof that the harness denied.

## 8. Capabilities, Surface Stability, and Categorical Confidence

Capability reports ([`capability-report.schema.json`](../../../schemas/crowprims/controllers/v0/capability-report.schema.json))
declare:

- Exact `adapter_id`, `adapter_revision`, `protocol_pin`, `runtime_version_pin`,
  and `runtime_executable_sha256`.
- Pinned `3leaps/crucible` `v0.2.7` dimensions: `seat_class`, `control_surface`,
  `transport`, and `adapter_confidence`.
- `surface_stability` (`"stable"` or `"experimental"`) at both the adapter and
  per-operation levels so hosts can refuse experimental surfaces by policy
  (`SEM-C10`).
- `exposed_action_classes: [3, 4]`.
- `adapter_confidence` is categorical and never ranked; `unknown` is a state,
  never a threshold, and never authorizes an action.
