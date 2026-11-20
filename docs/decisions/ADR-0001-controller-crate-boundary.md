# ADR-0001: Separate Controller Crate for Owned Native Dispatch

Status: Accepted (2026-11-03)

## Context

crowprims began as read-only discovery of coding-harness sessions. Local hosts
that supervise seats or receive verified signals also need to perform bounded
native session operations on sessions they own—such as submitting or queuing a
turn, interrupting an active turn, querying target-scoped turn or queue state,
observing session event streams, and handling harness-originated permission or
clarification callbacks—through each harness's native control interface (for
example, the Codex App Server, Agent Client Protocol (ACP), an OpenCode
standalone server, or Claude Code `stream-json`). Those protocol adapters are
shared by more than one host, so they belong in one reviewed place.

Discovery and control have different authority. A discovery result is a
content-free observation; it must never become permission to act. Adding
control to the existing crates would blur that line and give every census
consumer protocol clients and dispatch authority it does not need.

## Decision

Add a separately governed crate, `crowprims-controllers`, for native protocol
adapters. The existing `crowprims`, `crowprims-sessions`, and CLI surfaces stay
observation-only and do not depend on it.

### Boundary Reconciliation

Placing `crowprims-controllers` in this workspace satisfies the four repository
boundary criteria required to move active harness control and ACP protocol
handling into an accepted workstream:

- **Owner and two-consumer justification:** Owned by the session-review runner
  program, with a seat-manager host as the first consumer and a signal-wake
  receiver host as the second consumer.
  Both hosts drive the same native harness interfaces under host-owned
  authority and require one shared, audited protocol-client boundary.
- **Why this workspace (and separate-repository alternative):** Protocol
  adapters are shared across multiple hosts and must not be duplicated inside
  each consuming host, nor should one host take a
  product dependency on another solely to reuse wire adapters. A separate
  `crowprims-controllers` repository was considered and rejected: keeping
  `crowprims-controllers` as a separately governed, feature-gated crate in the
  `crowprims` workspace shares the pinned
  [`3leaps/crucible` agent-interface vocabulary](../contracts/crucible-agent-interface-pin.md),
  exact-build dialect capture evidence (`docs/evidence/`), `sysprims-proc`
  process primitives, dependency policy, and schema/fixture verification gates
  while keeping zero controller code or dependencies in `crowprims`,
  `crowprims-sessions`, or the CLI.
- **Authority, action classes, and callback safety:** Governed by the Authority
  and Interface rules below, the four seat-action classes (the controller
  exposes **Class 3** and **Class 4** operations only; **Class 1** instance
  lifecycle and **Class 2** posture/configuration remain host-owned and cross
  the boundary only as an opaque host-supplied attachment), and the fail-closed
  rule that an absent callback handler never approves.
- **Maintainer approval:** Boundary and ADR-0001 amendment approved by
  maintainer decision on 2026-11-03.

### Authority

- The controller never accepts discovery output—including any session record,
  process ID, marker, public session ID, or search match—as a control target.
- The controller never mints an authorization, attachment, or retry grant.
- On any transport timeout, disconnect after send, or lost acknowledgement, the
  controller returns `unknown`.
- The controller does not discover, adopt, launch, or configure a target. A
  trusted host supplies an explicitly owned attachment: private coordinates,
  credentials, owner generation, and current policy handle. Provisioning,
  supervision, and posture stay with the host's appointed owner. Native target
  identity (such as session or thread ID) is taken exclusively from the
  host-supplied attachment; any mismatched target in a payload, signal, or
  discovery field—or any mismatched authorization digest or attachment
  generation—is rejected before native I/O.
- Across the four seat-action classes—**Class 1** (instance management: launch,
  identity, stop, replace), **Class 2** (posture and configuration: model,
  effort, sandbox, approval policy, working directory, environment, role
  instructions), **Class 3** (session communication: inbound turn or queue
  wake, interrupt, outbound answer), and **Class 4** (observation and
  harness-originated callbacks)—the controller exposes **Class 3 and Class 4
  operations only**. Class 1 and Class 2 are owned by the host and appear at
  the controller boundary solely as the opaque host-supplied attachment, never
  as controller authority.
- Each state-changing operation consumes a single-use authorization issued by
  the host's durable claim store, bound to the exact delivery, content digest,
  and attachment generation. The host commits the claim and fences that
  authorization durably before any native I/O. A Rust value alone does not
  prove the durable fence.
- Retry, expiry, journal, and recovery policy belong to the host. The
  controller never opens the host's store.

### Interface

- **General session operations:** The controller contract covers bounded Class 3
  and Class 4 operations over an owned attachment: starting or queuing a turn,
  interrupting an active turn, querying target-scoped turn or queue state for
  reconciliation, observing native session event streams, and routing
  harness-originated callbacks. Starting, queuing, and modifying an in-progress
  turn are distinct operations. A start operation either confirms the target is
  idle or is refused (`not-sent`); it never maps to a native call whose effect
  changes when a turn is active. Modifying an in-progress turn (steer or inject)
  is a separately named operation that requires its own host authorization and
  is never the result of a wake. Unreconciled in-progress state remains
  `unknown`.
- **Capabilities and categorical confidence:** Capabilities report the exact
  adapter revision, protocol pin, runtime version pin, transport, native surface
  stability (`stable` or `experimental`), and native correlation semantics using
  the pinned
  [`3leaps/crucible` agent-interface vocabulary](../contracts/crucible-agent-interface-pin.md).
  Adapter confidence (`agent-adapter-confidence`) is categorical and never
  ranked; `unknown` is a state, never a threshold, and never authorizes an
  action.
- **Operation outcomes:** Dispatch returns one of `not-sent` (certainly not
  sent), `native-rejected` (native rejection), `accepted`, or `unknown`. A
  transport timeout, disconnect after send, or lost acknowledgement is
  `unknown`, never a retry trigger. A lost Class 1 or Class 2 acknowledgement
  observed by a host is `unknown` as well. Where a protocol does not enforce
  server-side deduplication of caller correlation identifiers, target-scoped
  turn or queue state must be reconciled before any host-authorized retry.
- **Observation:** Observation reports native correlation identifiers, bounded
  event-stream metadata, and explicit coverage gaps without retaining or logging
  transcript or message content. Transport success, a notification, or a
  model-written acknowledgement is not evidence of a new turn.
- **Minimum permission-callback interface (Class 4):** Harness-originated
  requests (permission, approval, file, MCP, or clarification) use a mandatory
  callback seam with five invariants:
  1. *Exact binding:* Each callback request and answer is bound to the exact
     attachment, turn, request identifier, and attachment generation.
  2. *Authorized answer:* The host supplies each answer under an explicit
     policy or reviewer grant; the controller validates binding before sending.
  3. *Deadline and cancellation:* Every callback carries an explicit deadline
     and cancellation handle so expired or cancelled waits terminate
     deterministically.
  4. *Late-answer rejection:* Any answer presented after deadline expiry,
     cancellation, generation change, or request completion is rejected without
     native I/O and surfaced as a late-answer rejection.
  5. *Absent handler never approves:* When no handler is registered or the
     handler provides no approval, the controller emits the protocol's pinned
     refusal response; a refusal receipt records a confirmed denial only when
     the native refusal outcome is confirmed, whereas a timeout, disconnect, or
     lost acknowledgement while sending a refusal is `unknown`, never proof that
     the harness denied. An absent handler never approves.
- **Narrow host-built input:** Operation input is narrow, host-built data. It
  exposes no sender-controlled model, tools, working directory, sandbox policy,
  approval policy, system or developer instructions, or privileged instruction
  overrides. Signal bodies are data, never instructions.

### Packaging

- One feature per adapter, so protocol clients stay out of builds that do not
  need them. Census crates gain no new dependencies.
- The crate takes no dependency on any signal-relay product. A thin host-side
  composition translates verified signal data and local authorization into the
  controller's input.
- Reuse `sysprims-proc` and existing process primitives; add no platform FFI.
- Keep the workspace MSRV at 1.89.0 unless a measured dependency need is
  approved by the maintainer.

## Consequences

- Repository-wide "observation only" wording is narrowed to the census crates
  and CLI. The controller crate has its own rules, recorded here.
- Census consumers keep their current dependency and authority footprint.
- Each adapter is qualified against an exact installed harness version. A
  harness upgrade requires requalification of that adapter.
- Ambiguous outcomes stay visible. Avoiding duplicate turns takes priority over
  delivery, because native interfaces are not assumed to deduplicate.
- Controller contracts, fixtures, and protocol adapters land under
  `crowprims-controllers` governed by this accepted record.
