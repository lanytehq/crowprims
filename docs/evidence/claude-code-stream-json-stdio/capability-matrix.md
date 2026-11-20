# Capability matrix stub: 2.1.318 (Claude Code), `stream-json` over stdio

`observed` means a capture file exists for that operation on this build, host, and date.
It is not a compatibility or qualification claim. Operations not exercised in this capture
are `unexercised`; capabilities outside the controller profile are marked
`unsupported by this adapter`.

| operation | status | capture |
| --- | --- | --- |
| isolated launch (`--safe-mode --setting-sources "" --no-session-persistence --strict-mcp-config`) verified via `system/init` | observed | `captures/01a-first-turn-with-replay-user-messages/` |
| first turn with `--replay-user-messages` (`command_lifecycle` + echoed `user` with `isReplay: true` + `result`) | observed | `captures/01a-first-turn-with-replay-user-messages/` |
| first turn without `--replay-user-messages` (`command_lifecycle` + `result.user_message_uuid`) | observed | `captures/01b-first-turn-without-replay-user-messages/` |
| second turn on the same open `stdio` stream (`session_id` stability + context retention) | observed | `captures/02-second-turn-continuity/` |
| `control_request` (`subtype: "interrupt"`) mid-turn (`control_response` + `result: error_during_execution`) | observed | `captures/03-turn-interrupt/` |
| `control_request` (`subtype: "can_use_tool"`) answered with pinned refusal (`behavior: "deny"`) | observed | `captures/04-permission-callback-refusal/` |
| unknown `control_request` subtype (`control_response` `subtype: "error"`, process stays alive) | observed | `captures/05-unknown-control-request-and-malformed-frame/` |
| malformed client JSON line (stderr `SyntaxError` + immediate exit code `1`) | observed | `captures/05-unknown-control-request-and-malformed-frame/` |
| `stdin` EOF after turn completion (natural exit code `0`, zero orphans) | observed | `captures/06-stdin-eof-teardown/` |
| queued `user` frame while a turn is in flight (`command_lifecycle: queued` -> `still_queued`) | unexercised | - |
| cross-process `-r <session_id>` resume | unexercised | - |
| interactive TTY / `--bg` background daemon attachment | unsupported by this adapter | - |
| MCP tool routing (`--strict-mcp-config` with empty `mcpServers`) | unsupported by this adapter | - |
