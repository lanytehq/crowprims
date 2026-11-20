# Schema validation

Scope: each **private raw** frame (not the sanitized files in `captures/`) was validated offline
with goneat v0.6.7 (`goneat schema validate-data`) against the pinned ACP v1 schema
(`schema/v1/schema.json` from `agentclientprotocol/agent-client-protocol` tag `v1.26.0`,
peeled commit `e2d83349bc9e28a4059ea3acefa1c91c966f74e2`). The sanitized frames replace numeric
`costUsdTicks` values with `<COST_USD_TICKS>`, so they are transformed evidence and are not
themselves claimed native-schema-valid.

| Item | Value |
| --- | --- |
| Upstream repo | `https://github.com/agentclientprotocol/agent-client-protocol` |
| Tag / commit | `v1.26.0` / `e2d83349bc9e28a4059ea3acefa1c91c966f74e2` |
| Three ACP version numbers | crate `agent-client-protocol = 1.12.0`; schema `agent-client-protocol-schema = 1.26.0` (git tag `v1.26.0`); wire `protocolVersion = 1` (`meta.json: {"version": 1}`) |
| `schema/v1/schema.json` (`255,170` bytes) | `4bcd1d2051ff7ed379bd9b234fb9b09c5ab9245478698e9fab805bd9b52a33a6` |
| `schema/v1/meta.json` (`4,536` bytes) | `061edb6efa8fb2aa2792459a86ec7268de5fe665bba48b2ffe7939df01481f88` |

Validation rules per frame:

1. Every JSON frame must carry `"jsonrpc": "2.0"` and validate against the top-level
   `schema/v1/schema.json` envelope.
2. Because top-level `ClientRequest`, `ClientNotification`, `AgentRequest`, `AgentNotification`,
   and `AgentResponse` in `schema/v1/schema.json` include unconstrained `ExtRequest` /
   `ExtNotification` / `ExtResponse` (`{}`) branches in their `anyOf`, every standard ACP
   method's `params`, `result`, or `error` is additionally validated against its specific named
   `$defs` entry (`InitializeRequest`, `InitializeResponse`, `NewSessionRequest`,
   `NewSessionResponse`, `PromptRequest`, `PromptResponse`, `CancelNotification`,
   `RequestPermissionRequest`, `RequestPermissionResponse`, `SessionNotification`, `Error`).
   Vendor extension notifications prefixed with `_` (`_x.ai/*`, per the ACP extensibility spec)
   are validated as `_`-prefixed `ExtNotification` frames.

The validator was negative-controlled before use: an `InitializeRequest` with a string
`protocolVersion`, a `PromptResponse` with an invalid `stopReason`, and a `SessionNotification`
with a numeric `sessionId` were all rejected.

## Results

254 frames: 249 valid, 4 invalid, 1 not JSON.

| direction | kind | schema | valid | invalid | not JSON |
| --- | --- | --- | ---: | ---: | ---: |
| c2s | non-json | `-` | 0 | 0 | 1 |
| c2s | notification | `CancelNotification ($defs)` | 1 | 0 | 0 |
| c2s | notification | `ClientNotification ($defs per-method)` | 0 | 1 | 0 |
| c2s | request | `ClientRequest ($defs per-method)` | 0 | 3 | 0 |
| c2s | request | `InitializeRequest ($defs)` | 10 | 0 | 0 |
| c2s | request | `NewSessionRequest ($defs)` | 6 | 0 | 0 |
| c2s | request | `PromptRequest ($defs)` | 6 | 0 | 0 |
| c2s | response | `RequestPermissionResponse ($defs)` | 1 | 0 | 0 |
| s2c | error | `Error ($defs)` | 3 | 0 | 0 |
| s2c | notification | `ExtNotification (`_`-prefixed)` | 173 | 0 | 0 |
| s2c | notification | `SessionNotification ($defs)` | 26 | 0 | 0 |
| s2c | request | `RequestPermissionRequest ($defs)` | 1 | 0 | 0 |
| s2c | response | `InitializeResponse ($defs)` | 10 | 0 | 0 |
| s2c | response | `NewSessionResponse ($defs)` | 6 | 0 | 0 |
| s2c | response | `PromptResponse ($defs)` | 6 | 0 | 0 |

Every server-originated frame validated against both the JSON-RPC 2.0 envelope and its
per-method `$defs` schema (or `_`-prefixed `ExtNotification` for `_x.ai/*` extension
notifications). The five non-valid frames are the deliberate negative client inputs:

- `malformed-frame`: the line `{not json` (not JSON)
- `unknown-request`, `unknown-notification`, and `malformed-frame`: three requests for
  `capture/doesNotExist` and one notification for `capture/doesNotExistNotify` (neither a
  defined ACP v1 method nor `_`-prefixed)

These are expected rejects, not server defects. Lifecycle events (`stdin_eof`, `stdout_eof`) are
harness markers, not wire frames, and are not counted.
