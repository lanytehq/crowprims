# Schema validation

Scope: every private raw HTTP response and `/api/event` SSE event frame across all seven
cases was checked against the OpenAPI 3.1.0 contract served by the same `opencode v2.2.5`
binary (`GET /openapi.json`, `350,880` bytes, SHA-256
`f5c4571bf7e9afc22a440875a746f593f988c4c31bf824f602601c04b20e6c8e`).

| Item | Value |
| --- | --- |
| Build | `opencode v2.2.5` (`abe4d88594bffb12b364375b8a6732d2d1f7a977195ed1a35c5c76f8e89c9e0e`) |
| `/openapi.json` SHA-256 | `f5c4571bf7e9afc22a440875a746f593f988c4c31bf824f602601c04b20e6c8e` (`350,880` bytes) |
| OpenAPI `info` | `{"title": "opencode HttpApi", "version": "0.0.1"}` |
| HTTP response frames checked | 40 |
| `/api/event` SSE frames checked | 135 |
| Summary inventory | [`openapi.v2.2.5.summary.json`](openapi.v2.2.5.summary.json) |

## Per-surface validation summary

| surface | method / event | status / schema | count | result |
| --- | --- | --- | ---: | --- |
| `/api/*` & `/openapi.json` (unauthenticated / wrong password) | `GET` | `401 UnauthorizedErrorEncoded` | 6 | valid |
| `/` (static SPA shell) | `GET` | `200 text/html` (`9,571` bytes, no session data) | 2 | valid (non-API static shell) |
| `/session` (non-`/api` route) | `POST` | `405 Method Not Allowed` | 3 | valid (expected reject) |
| `/api/does-not-exist` | `GET` | `404 Not Found` | 1 | valid (expected reject) |
| `/api/session` (malformed JSON body) | `POST` | `400 Bad Request` | 1 | valid (expected reject) |
| `/api/session` | `GET` | `200 session.list` | 3 | valid |
| `/api/session/active` | `GET` | `200 session.active` | 1 | valid |
| `/api/session` | `POST` | `200 session.create` | 5 | valid |
| `/api/session/{sessionID}` | `GET` | `200 session.get` | 1 | valid |
| `/api/session/{sessionID}/prompt` | `POST` | `200 Session.Inbox.User` | 5 | valid |
| `/api/session/{sessionID}/interrupt` | `POST` | `200 SessionInterruptResponse` | 1 | valid |
| `/api/session/{sessionID}/permission` | `GET` | `200 Permission.Request[]` | 1 | valid |
| `/api/session/{sessionID}/permission/{requestID}/reply` | `POST` | `204 No Content` | 1 | valid |
| `/api/experimental/session/{sessionID}/wait` | `POST` | `204 No Content` | 5 | valid |
| `/api/session/{sessionID}/message` | `GET` | `200 SessionMessagesResponse` | 4 | valid |
| `/api/event` | `SSE` | `server.connected` + typed `evt_*` envelopes | 135 | valid |
