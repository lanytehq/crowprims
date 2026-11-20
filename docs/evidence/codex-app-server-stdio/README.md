# Codex app-server over stdio: exact-build capture

Bounded evidence of the Codex app-server stdio dialect for one build, one
host and one date. It is input for a later controller contract. It is not a
compatibility claim, a qualification, or controller code.

| Item | Value |
| --- | --- |
| Build | `codex-cli 0.163.0`, executable sha256 `8813367285524ac798dd96d1b071aea30d58708c7226fd236cd275cf1cfdee31` |
| Platform | macOS 26.7.1, arm64 |
| Invocation | `codex app-server` (stdio is the default transport per `--help`) |
| Captured | 2026-10-17T02:25Z, eight cases, one owned child per case |
| Qualification | unqualified |

## Files

- [`profile.json`](profile.json): build, invocation, isolation, handshake,
  observed dialect, continuity (all `unknown`).
- [`captures/<case>/wire.ndjson`](captures/): sanitized frames in order, with
  direction, sequence, relative time and lifecycle markers.
  `captures/<case>/provenance.json` records the argv, environment keys,
  config digest, process outcome and the sanitization applied.
- [`correlation.md`](correlation.md): each server frame attributed through an
  explicit id chain, plus session-scoped frames that carry no thread or turn
  id.
- [`process-evidence.md`](process-evidence.md): per-case exit, signal,
  reap and orphan-probe results.
- [`schema-validation.md`](schema-validation.md): raw frames checked
  against the build's own generated protocol schema.
- [`capability-matrix.md`](capability-matrix.md): `observed` only where a
  capture exists.

## How it was captured

Each case spawned its own `codex app-server` child on stdio, in its own
session and process group, from an empty environment, with a fresh temporary
home holding only a copy of the login and a minimal config (approval policy
`never`, read-only sandbox, analytics off, no configured MCP servers), and a
fresh empty working directory. No existing app-server, control socket, proxy
or desktop application was contacted. The child's process group was always
terminated and reaped when the case ended. Prompts were synthetic and
content-free.

The capture tool is kept outside this repository and is not published with
this packet.

## Sanitized, transformed evidence

The files here are **transformed**. The private raw capture (exact bytes per
direction) is the authoritative source and is not committed.

- Identifier, host and absolute temporary-path values are replaced by
  placeholders (`<ID_n>`, `<HOST_n>`, `<PATH_n>`). One value maps to one
  placeholder across all eight cases, so equal placeholders mean equal
  values.
- Account usage values (credit balance, usage percent, reset time, limit id,
  plan type) are replaced by typed placeholders such as `<CREDIT_BALANCE>`.
  Where the protocol carries a number, the placeholder is a string, so these
  frames are not schema-valid as written.
- No frame is dropped, reordered or merged. Encoded raw bytes are not
  included.

## Observed dialect

- **Framing:** newline-delimited JSON.
- **Envelope:** JSON-RPC-shaped requests, responses and notifications with
  **no `jsonrpc` member**, both in the build's generated schema and in every
  observed frame. This is not strict JSON-RPC 2.0.
- **Handshake:** `initialize` then the `initialized` notification. The
  response reports user agent, platform and Codex home; it declares no
  capabilities object.
- **Turns:** `turn/start` returns the turn id; the terminal state is the
  `turn/completed` notification's `turn.status` (`completed`, or
  `interrupted` after `turn/interrupt`). The `turn/interrupt` response is
  separate from that terminal notification.
- **Unsolicited notifications:** `remoteControl/status/changed`,
  `account/updated`, `account/rateLimits/updated`, `thread/status/changed`,
  `thread/tokenUsage/updated` and `mcpServer/startupStatus/updated`.
- **MCP:** a built-in MCP server, `codex_apps`, starts on every thread even
  though the config defines none.
- **`thread.source`:** the server reports `vscode` for threads started by
  this client.
- **Unknown method:** error `-32600` listing the valid methods.
- **Malformed client line:** no reply on stdout; one `ERROR` line on stderr
  (`Failed to deserialize JSONRPCMessage`); the server keeps running and
  answers the next request.
- **stdin EOF mid-turn:** the child exited on its own with return code 0 and
  sent no further frames within the bounded window. That does not show the
  turn had no effect.
- **SIGTERM:** children still running at cleanup exited with return code 0.

## Not claimed

Strict JSON-RPC 2.0 conformance; per-method result-schema validity of
responses (only envelopes were checked); absence of MCP; behaviour of other
builds, hosts, transports or configurations; anything about remote effects
after a timeout, interrupt or EOF.
