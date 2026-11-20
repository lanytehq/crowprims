# Schema validation

Scope: each **private raw** frame (not the sanitized files in `captures/`) was validated offline with
goneat v0.6.4 against the protocol schema this exact build generates with
`codex app-server generate-json-schema`. The sanitized frames replace some numeric account values
with string placeholders, so they are transformed evidence and are not themselves schema-valid wire frames.

| Item | Value |
| --- | --- |
| Generator | `codex app-server generate-json-schema` (codex-cli 0.163.0) |
| Bundle | 318 files; sha256 of the sorted `shasum -a 256` listing: `d2de996e17e62ce5559c5bd9616e9e82443c1fd143e4c65b17c2eae45e8832e6` |
| `codex_app_server_protocol.schemas.json` | `408e09849d5d4931992a4227a7f3eb80b15d24901f84aca0562e816634651a82` |
| `codex_app_server_protocol.v2.schemas.json` | `d204b96d8560d56600127423b89df9db471b3e22338e8809bb91d5a952998978` |

Schema per frame kind:

- client request → `ClientRequest.json`; client notification → `ClientNotification.json`
- server notification → `ServerNotification.json`; server request → `ServerRequest.json`
- response → `JSONRPCResponse.json`; error → `JSONRPCError.json`

**Responses are checked at the envelope level only** (`id` + `result`). Per-method result schemas
(for example the `thread/start` response type) were not applied.

The validator was negative-controlled before use: a `turn/completed` notification with a
wrong-typed `turn.status`, and one missing a required field, were both rejected.

## Results

125 frames: 122 valid, 2 invalid, 1 not JSON.

| direction | kind | schema | valid | invalid | not JSON |
| --- | --- | --- | ---: | ---: | ---: |
| c2s | non-json | `-` | 0 | 0 | 1 |
| c2s | notification | `ClientNotification.json` | 8 | 0 | 0 |
| c2s | request | `ClientRequest.json` | 19 | 2 | 0 |
| s2c | error | `JSONRPCError.json` | 2 | 0 | 0 |
| s2c | notification | `ServerNotification.json` | 74 | 0 | 0 |
| s2c | response | `JSONRPCResponse.json` | 19 | 0 | 0 |

Every server-originated frame validated against its schema (envelope level for responses).
The three non-valid frames are the deliberate client inputs:

- `malformed-frame`: the line `{not json` (not JSON)
- `unknown-method` and `malformed-frame`: requests for an undefined method, which `ClientRequest.json` rejects

These are expected rejects, not server defects. Lifecycle events (`stdin_eof`, `stdout_eof`) are
harness markers, not wire frames, and are not counted.
