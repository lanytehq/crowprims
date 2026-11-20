# OpenCode v2.2.5 HTTP `/api/*` + `/api/event` SSE: exact-build capture

Bounded evidence of the `opencode v2.2.5` HTTP `/api/*` and `/api/event` Server-Sent Events
surface for one build, one host, and one date. It is input for the OpenCode HTTP controller
client (`crowprims-controllers`). It is not a compatibility claim, a qualification,
or controller code.

| Item | Value |
| --- | --- |
| Build | `opencode v2.2.5`, executable sha256 `abe4d88594bffb12b364375b8a6732d2d1f7a977195ed1a35c5c76f8e89c9e0e` |
| Platform | macOS 26.7.1, arm64 |
| Invocation | `opencode serve --hostname 127.0.0.1 --port 0` |
| OpenAPI contract | `GET /openapi.json` (`350,880` bytes, sha256 `f5c4571bf7e9afc22a440875a746f593f988c4c31bf824f602601c04b20e6c8e`) |
| Captured | `2026-11-06T20:27:18Z`, seven cases, one owned child per case |
| Qualification | unqualified |

## Files

- [`profile.json`](profile.json): build, OpenAPI contract digest, invocation, listener PID
  ownership proof, XDG/credential isolation posture, auth surface, observed dialect, and
  continuity.
- [`openapi.v2.2.5.summary.json`](openapi.v2.2.5.summary.json): path/method/response inventory
  and controller-relevant component schemas extracted from `/openapi.json`.
- [`captures/<case>/wire.ndjson`](captures/): sanitized HTTP request/response and `/api/event`
  SSE frames in chronological order, plus `captures/<case>/provenance.json`.
- [`correlation.md`](correlation.md): per-frame correlation through `req_id`, `sessionID`,
  `inboxID` (`msg_*`), `assistantMessageID`, and `requestID` (`per_*`).
- [`process-evidence.md`](process-evidence.md): per-case `--port 0` + `listener_pid == child.pid`
  verification before first credential transmission, `SIGTERM` teardown, and orphan probe results.
- [`schema-validation.md`](schema-validation.md): validation of captured HTTP responses and
  SSE frames against `/openapi.json`.
- [`capability-matrix.md`](capability-matrix.md): `observed` only where a capture exists;
  unexercised and unsupported rows marked explicitly.

## How it was captured

Each case spawned its own `opencode serve --hostname 127.0.0.1 --port 0` child in its own
session and process group, with fresh temporary `HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`,
`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and working directory, plus a per-spawn random
`OPENCODE_SERVER_PASSWORD`. Before sending any HTTP request carrying the real
`Authorization: Basic ...` header, the harness inspected the OS socket table
(`lsof -a -p <child.pid> -iTCP -sTCP:LISTEN -nP` and `lsof -nP -iTCP@127.0.0.1:<port> -sTCP:LISTEN`)
and verified that the single process listening on `127.0.0.1:<port>` had `PID == child.pid`.
The operator's `~/.local/share/opencode/auth.json` was never copied or symlinked into the
temporary directories; for the four prompt cases (`03`–`06`), only the scoped
`DEEPINFRA_API_KEY` environment variable was passed to the child process.

## Sanitized, transformed evidence

- Session, message, event, permission, project, and tool-call identifiers (`ses_*`, `msg_*`,
  `evt_*`, `per_*`, `chatcmpl-*`, 40-hex project digests), pagination cursors, and temporary
  filesystem paths are replaced by bijective placeholders (`<ID_n>`, `<CURSOR_n>`, `<PATH_n>`)
  shared across all seven cases.
- `Authorization: Basic ...` header values are replaced by `Basic <REDACTED_AUTH_1>` (and
  `Basic <WRONG_AUTH>` on negative probes).
- Provider cost telemetry (`cost`) is replaced by `<COST_USD>`.
