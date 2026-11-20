# Capability matrix stub: grok 1.0.78 (c40aa475b3fe) [alpha], ACP v1 over stdio

`observed` means a capture file exists for that operation on this build, host and date. It is not a
compatibility or qualification claim. Operations not exercised in this capture are `unexercised`;
capabilities outside the first-cut controller profile are marked `unsupported by this adapter`.

| operation | status | capture |
| --- | --- | --- |
| initialize (`protocolVersion: 1`) | observed | `captures/initialize/` |
| `session/new` (`cwd`, `mcpServers: []`) | observed | `captures/session-new/` |
| `session/prompt` to completion (`stopReason: "end_turn"`, streaming `session/update`) | observed | `captures/prompt-complete/` |
| `session/cancel` notification mid-turn (correlated `session/prompt` response `stopReason: "cancelled"`) | observed | `captures/prompt-cancel/` |
| `session/request_permission` answered with pinned refusal (`reject-once`) | observed | `captures/permission-refusal/` |
| second `session/prompt` turn on the same `sessionId` | observed | `captures/second-turn/` |
| stdin EOF mid-turn (child exits naturally; bounded observation) | observed | `captures/stdin-eof/` |
| unknown JSON-RPC request (`-32601` `Method not found`) | observed | `captures/unknown-request/` |
| unknown JSON-RPC notification (no stdout reply; server stays alive) | observed | `captures/unknown-notification/` |
| malformed client frame (no stdout reply; server stays alive) | observed | `captures/malformed-frame/` |
| `session/close` | unexercised | - |
| `session/set_mode` / `session/set_config_option` | unexercised | - |
| restart recovery | unexercised | - |
| live UI attachment | unexercised | - |
| `fs/read_text_file` / `fs/write_text_file` | unsupported by this adapter (`clientCapabilities.fs` = false) | - |
| `terminal/*` | unsupported by this adapter (`clientCapabilities.terminal` = false) | - |
| `elicitation/*` | unsupported by this adapter | - |
| `session/load` / `session/resume` / `session/list` / `session/delete` | unsupported by this adapter | - |
