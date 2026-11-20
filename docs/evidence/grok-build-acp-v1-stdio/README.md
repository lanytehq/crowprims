# Grok Build ACP v1 over stdio: exact-build capture

Bounded evidence of the Grok Build ACP v1 stdio dialect for one build, one
host and one date. It is input for the ACP controller client (`crowprims-controllers`).
It is not a compatibility claim, a qualification, or controller code.

| Item | Value |
| --- | --- |
| Build | `grok 1.0.78 (c40aa475b3fe) [alpha]`, executable sha256 `b9c30952eb0be0e1fbd73fb98591305df938f44d92896cc0bcadd44dfd3e950c` |
| Platform | macOS 26.7.1, arm64 |
| Invocation | `grok agent --no-leader stdio` |
| Protocol | ACP v1 (`protocolVersion: 1`, `agentclientprotocol/agent-client-protocol` tag `v1.26.0`, crate `1.12.0`, schema crate `1.26.0`) |
| Captured | `2026-11-06T12:34:19Z`, ten cases, one owned child per case |
| Qualification | unqualified |

## Files

- [`profile.json`](profile.json): build, ACP protocol version pin, invocation,
  isolation, handshake (`initialize` request/response and verbatim
  `agentCapabilities`), observed dialect, continuity (all `unknown`).
- [`captures/<case>/wire.ndjson`](captures/): sanitized frames in order, with
  direction, sequence, relative time and lifecycle markers.
  `captures/<case>/provenance.json` records the argv, environment keys,
  config digest, process outcome and the sanitization applied.
- [`correlation.md`](correlation.md): each server frame attributed through an
  explicit id chain (`id`, `sessionId`, `promptId`, or `runningPromptId`), plus
  session-scoped frames that carry no session or prompt id.
- [`process-evidence.md`](process-evidence.md): per-case exit, signal,
  reap and orphan-probe results.
- [`schema-validation.md`](schema-validation.md): private raw frames checked
  with `goneat v0.6.7` against the pinned ACP v1 `schema/v1/schema.json`
  envelope and per-method `$defs`.
- [`capability-matrix.md`](capability-matrix.md): `observed` only where a
  capture exists; unexercised and unsupported rows marked explicitly.

## How it was captured

Each case spawned its own `grok agent --no-leader stdio` child on stdio, in its
own session and process group, from an empty environment (`HOME`, `LANG`,
`PATH`, `TMPDIR`), with a fresh temporary `HOME` holding only a copy of
`.grok/auth.json` and a minimal `.grok/config.toml` (`auto_update = false`,
`yolo = false`, `permission_mode = "default"`, `remember_tool_approvals = false`),
and a fresh empty working directory. No existing `grok agent serve` instance
(`127.0.0.1:2419`), shared local Grok daemon, or `~/.grok/leader.sock` was contacted
or spawned. The child's process group was always terminated and reaped when the
case ended. Prompts were synthetic and content-free.

The capture tool is kept outside this repository and is not published with
this packet.

## Sanitized, transformed evidence

The files here are **transformed**. The private raw capture (exact bytes per
direction) is the authoritative source and is not committed.

- Identifier, host and absolute temporary-path values are replaced by
  placeholders (`<ID_n>`, `<HOST_n>`, `<PATH_n>`). One value maps to one
  placeholder across all ten cases, so equal placeholders mean equal values.
- Opaque provider response signatures (`signature` on `response_completed`
  updates) are replaced by placeholders (`<SIGNATURE_n>`) under the same
  one-value-one-placeholder rule.
- Account cost telemetry (`costUsdTicks` in `_meta.usage`) is replaced by the
  typed placeholder `<COST_USD_TICKS>`. Because the protocol carries a number
  there, the transformed file is not claimed native-schema-valid as written.
- No frame is dropped, reordered or merged. Encoded raw bytes are not included.

## Observed dialect

- **Framing:** newline-delimited JSON over stdin/stdout.
- **Envelope:** strict JSON-RPC 2.0 (`"jsonrpc": "2.0"` on every request,
  response, notification and error frame).
- **Handshake:** `initialize` with `protocolVersion: 1` returns
  `protocolVersion: 1`, `agentCapabilities`, `authMethods`, and `_meta`
  (including `agentVersion`, `agentId`, `agentInstanceId`, `hostname`,
  `currentWorkingDirectory`, and `modelState`). Unlike Codex app-server, there
  is no client `initialized` notification; the client proceeds directly to
  `session/new`.
- **Session creation:** `session/new` (`cwd`, `mcpServers: []`) emits `_x.ai/*`
  setup progress notifications (`_x.ai/session/setup`, `_x.ai/mcp/servers_updated`,
  `_x.ai/mcp_initialized`) and `session/update` (`available_commands_update`)
  before returning `sessionId` and `models`.
- **Turns:** `session/prompt` streams `session/update` notifications
  (`agent_thought_chunk`, `agent_message_chunk`, `tool_call`, `tool_call_update`)
  plus `_x.ai/*` extension notifications (`_x.ai/queue/changed`,
  `_x.ai/session_notification`, `_x.ai/session/prompt_complete`,
  `_x.ai/sessions/changed`) and completes with the correlated `session/prompt`
  response carrying `stopReason: "end_turn"` and `_meta.promptId`.
- **Cancellation:** `session/cancel` is a client notification (`no id`, no
  separate response). The in-flight `session/prompt` request resolves with
  `stopReason: "cancelled"` (`_meta.cancellationCategory: "MidTurnAbort"`).
- **Permission callback and refusal:** when a tool requires approval, the
  server sends a JSON-RPC request `session/request_permission` with `options`
  (`allow-once`, `reject-once`). Answering with
  `{"outcome": {"outcome": "selected", "optionId": "reject-once"}}` resolves the
  callback without executing the tool and ends the prompt turn with
  `stopReason: "cancelled"` (`_meta.cancellationCategory: "PermissionRejected"`).
- **Unknown request:** error `-32601` (`Method not found`).
- **Unknown notification:** no reply on stdout; one `ERROR` line on stderr
  (`failed to decode ...: Method not found`); the server stays running and
  answers the next request.
- **Malformed client line:** no reply on stdout; one `ERROR` line on stderr
  (`failed to parse incoming message ...`); the server stays running and
  answers the next request.
- **stdin EOF mid-turn:** the child exited naturally with return code 0 within
  the bounded window and sent no further frames after stdin closed. That does
  not show the turn had no remote effect.
- **SIGTERM:** children still running at cleanup exited on `SIGTERM` to their
  owned process group with no surviving orphans.

## Not claimed

Behaviour of other builds, hosts, transports or configurations; behaviour of
`fs/*`, `terminal/*`, `elicitation/*`, or session load/resume/list methods;
anything about remote effects after a timeout, cancel or EOF.
