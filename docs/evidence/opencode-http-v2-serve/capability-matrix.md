# Capability matrix stub: opencode v2.2.5, HTTP `/api/*` + `/api/event` SSE

`observed` means a capture file exists for that operation on this build, host, and date.
It is not a compatibility or qualification claim. Operations not exercised in this capture
are `unexercised`; capabilities outside the controller profile are marked
`unsupported by this adapter`.

| operation | status | capture |
| --- | --- | --- |
| `--port 0` spawn + `listener_pid == child.pid` socket proof before sending Basic Auth | observed | `captures/01-auth-gate-and-readiness/` |
| Basic Auth enforcement (`401` on `/api/session`, `/api/event`, `/openapi.json`) | observed | `captures/01-auth-gate-and-readiness/` |
| `GET /api/session` and `GET /api/session/active` readiness check | observed | `captures/01-auth-gate-and-readiness/` |
| `POST /api/session` session creation + `session.created` SSE | observed | `captures/02-session-create/` |
| `POST /api/session/{id}/prompt` to completion (`Session.Inbox.User` + `session.inbox.enqueued`/`delivered` + `session.execution.succeeded`) | observed | `captures/03-prompt-to-completion/` |
| `POST /api/session/{id}/interrupt` mid-turn (`{"interrupted": true}` + `session.execution.interrupted`) | observed | `captures/04-prompt-interrupt/` |
| `permission.asked` SSE + `POST /api/session/{id}/permission/{requestID}/reply` (`decision: "reject"` -> `204` + `session.tool.failed`) | observed | `captures/05-permission-or-tool-refusal/` |
| second `POST /api/session/{id}/prompt` turn on the same `sessionID` (`order=asc` message continuity) | observed | `captures/06-second-turn-continuity/` |
| non-`/api` route (`POST /session` -> `405`), unknown `/api/*` route (`404`), malformed JSON (`400`) | observed | `captures/07-unknown-endpoint-and-non-api-path/` |
| `delivery: "queue"` mid-turn inbox queueing | unexercised | - |
| `DELETE /api/session/{id}` session deletion | unexercised | - |
| cross-process session resume after server restart | unexercised | - |
| SSE reconnect / cursor replay | unexercised | - |
| shared `opencode service` daemon attachment | unsupported by this adapter (refused by policy) | - |
| `/api/pty/*` / `/api/shell/*` / `/api/experimental/fs/*` | unsupported by this adapter | - |
