# Correlation table

Placeholders (`<ID_n>`) are stable across all cases: equal placeholders mean equal values.
A row is attributed only through an explicit id chain (`id`, `sessionId`, `promptId`, or
`runningPromptId`); notifications that carry no session or prompt id are listed as
unattributed (session-scoped).
Attributed rows without an id chain: **0**.

## initialize

Requests: #1 `initialize` (seq 1)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |

Unattributed (session-scoped): `_x.ai/mcp/servers_updated` (seq 3)

## session-new

Requests: #1 `initialize` (seq 1), #2 `session/new` (seq 3)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 10 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 11 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 12 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 13 | `_x.ai/mcp_initialized` | session <ID_4> (session/new #2) |
| 14 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 15 | `session/update[available_commands_update]` | session <ID_4> (session/new #2) |
| 16 | `session/update[available_commands_update]` | session <ID_4> (session/new #2) |
| 17 | `_x.ai/session_notification[model_changed]` | session <ID_4> (session/new #2) |
| 18 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 19 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 20 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |
| 21 | `response #2` | request #2 session/new |
| 22 | `_x.ai/session/setup` | session <ID_4> (session/new #2) |

Unattributed (session-scoped): `_x.ai/session/setup` (seq 4), `_x.ai/session/setup` (seq 5), `_x.ai/session/setup` (seq 6), `_x.ai/session/setup` (seq 7), `_x.ai/session/setup` (seq 8), `_x.ai/mcp/servers_updated` (seq 9)

## prompt-complete

Requests: #1 `initialize` (seq 1), #2 `session/new` (seq 3), #3 `session/prompt` (seq 26)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 10 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 11 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 12 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 13 | `_x.ai/mcp_initialized` | session <ID_8> (session/new #2) |
| 18 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 19 | `session/update[available_commands_update]` | session <ID_8> (session/new #2) |
| 20 | `session/update[available_commands_update]` | session <ID_8> (session/new #2) |
| 21 | `_x.ai/session_notification[model_changed]` | session <ID_8> (session/new #2) |
| 22 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 23 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 24 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 25 | `response #2` | request #2 session/new |
| 27 | `_x.ai/session/setup` | session <ID_8> (session/new #2) |
| 28 | `_x.ai/sessions/changed` | session <ID_8> (session/new #2) |
| 29 | `_x.ai/queue/changed` | prompt <ID_11> (session/prompt #3) |
| 30 | `_x.ai/queue/changed` | prompt <ID_11> (session/prompt #3) |
| 33 | `session/update[agent_message_chunk]` | session <ID_8> (session/new #2) |
| 34 | `session/update[available_commands_update]` | session <ID_8> (session/new #2) |
| 35 | `_x.ai/session_notification[response_completed]` | session <ID_8> (session/new #2) |
| 36 | `_x.ai/queue/changed` | session <ID_8> (session/new #2) |
| 37 | `_x.ai/session_notification[turn_completed]` | prompt <ID_11> (session/prompt #3) |
| 38 | `_x.ai/session/prompt_complete` | prompt <ID_11> (session/prompt #3) |
| 39 | `_x.ai/sessions/changed` | session <ID_8> (session/new #2) |
| 40 | `response #3[end_turn]` | request #3 session/prompt |

Unattributed (session-scoped): `_x.ai/session/setup` (seq 4), `_x.ai/session/setup` (seq 5), `_x.ai/session/setup` (seq 6), `_x.ai/session/setup` (seq 7), `_x.ai/session/setup` (seq 8), `_x.ai/mcp/servers_updated` (seq 9), `_x.ai/models/update` (seq 14), `_x.ai/settings/update` (seq 15), `_x.ai/announcements/update` (seq 16), `_x.ai/announcements/update` (seq 17), `_x.ai/models/update` (seq 31), `_x.ai/announcements/update` (seq 32)

## prompt-cancel

Requests: #1 `initialize` (seq 1), #2 `session/new` (seq 3), #3 `session/prompt` (seq 22)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 10 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 11 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 12 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 13 | `_x.ai/mcp_initialized` | session <ID_16> (session/new #2) |
| 14 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 15 | `session/update[available_commands_update]` | session <ID_16> (session/new #2) |
| 16 | `session/update[available_commands_update]` | session <ID_16> (session/new #2) |
| 17 | `_x.ai/session_notification[model_changed]` | session <ID_16> (session/new #2) |
| 18 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 19 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 20 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 21 | `response #2` | request #2 session/new |
| 23 | `_x.ai/session/setup` | session <ID_16> (session/new #2) |
| 24 | `_x.ai/sessions/changed` | session <ID_16> (session/new #2) |
| 25 | `_x.ai/queue/changed` | prompt <ID_19> (session/prompt #3) |
| 26 | `_x.ai/queue/changed` | prompt <ID_19> (session/prompt #3) |
| 33 | `session/update[agent_thought_chunk]` | session <ID_16> (session/new #2) |
| 35 | `session/update[agent_thought_chunk]` | session <ID_16> (session/new #2) |
| 36 | `_x.ai/session_notification[turn_completed]` | prompt <ID_19> (session/prompt #3) |
| 37 | `_x.ai/session/prompt_complete` | prompt <ID_19> (session/prompt #3) |
| 38 | `_x.ai/sessions/changed` | session <ID_16> (session/new #2) |
| 39 | `response #3[cancelled]` | request #3 session/prompt |

Unattributed (session-scoped): `_x.ai/session/setup` (seq 4), `_x.ai/session/setup` (seq 5), `_x.ai/session/setup` (seq 6), `_x.ai/session/setup` (seq 7), `_x.ai/session/setup` (seq 8), `_x.ai/mcp/servers_updated` (seq 9), `_x.ai/models/update` (seq 27), `_x.ai/settings/update` (seq 28), `_x.ai/announcements/update` (seq 29), `_x.ai/announcements/update` (seq 30), `_x.ai/announcements/update` (seq 31), `_x.ai/models/update` (seq 32)

## permission-refusal

Requests: #1 `initialize` (seq 1), #2 `session/new` (seq 3), #3 `session/prompt` (seq 26)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 10 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 11 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 12 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 13 | `_x.ai/mcp_initialized` | session <ID_24> (session/new #2) |
| 14 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 15 | `session/update[available_commands_update]` | session <ID_24> (session/new #2) |
| 16 | `session/update[available_commands_update]` | session <ID_24> (session/new #2) |
| 17 | `_x.ai/session_notification[model_changed]` | session <ID_24> (session/new #2) |
| 18 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 19 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 20 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 25 | `response #2` | request #2 session/new |
| 27 | `_x.ai/session/setup` | session <ID_24> (session/new #2) |
| 28 | `_x.ai/sessions/changed` | session <ID_24> (session/new #2) |
| 29 | `_x.ai/queue/changed` | prompt <ID_27> (session/prompt #3) |
| 30 | `_x.ai/queue/changed` | prompt <ID_27> (session/prompt #3) |
| 33 | `session/update[agent_thought_chunk]` | session <ID_24> (session/new #2) |
| 34 | `_x.ai/session_notification[tool_call_delta_chunk]` | session <ID_24> (session/new #2) |
| 35 | `_x.ai/session_notification[tool_call_delta_chunk]` | session <ID_24> (session/new #2) |
| 36 | `session/update[available_commands_update]` | session <ID_24> (session/new #2) |
| 37 | `_x.ai/session_notification[response_completed]` | session <ID_24> (session/new #2) |
| 38 | `session/update[tool_call]` | session <ID_24> (session/new #2) |
| 39 | `_x.ai/session_notification[pending_interaction]` | session <ID_24> (session/new #2) |
| 40 | `session/update[tool_call_update]` | session <ID_24> (session/new #2) |
| 41 | `request #0 session/request_permission` | session <ID_24> (session/new #2) |
| 43 | `_x.ai/session_notification[interaction_resolved]` | session <ID_24> (session/new #2) |
| 44 | `session/update[tool_call_update]` | session <ID_24> (session/new #2) |
| 45 | `_x.ai/session_notification[session_summary_generated]` | session <ID_24> (session/new #2) |
| 46 | `session/update[session_info_update]` | session <ID_24> (session/new #2) |
| 47 | `_x.ai/queue/changed` | session <ID_24> (session/new #2) |
| 48 | `_x.ai/session_notification[turn_completed]` | prompt <ID_27> (session/prompt #3) |
| 49 | `_x.ai/session/prompt_complete` | prompt <ID_27> (session/prompt #3) |
| 50 | `_x.ai/sessions/changed` | session <ID_24> (session/new #2) |
| 51 | `response #3[cancelled]` | request #3 session/prompt |

Unattributed (session-scoped): `_x.ai/session/setup` (seq 4), `_x.ai/session/setup` (seq 5), `_x.ai/session/setup` (seq 6), `_x.ai/session/setup` (seq 7), `_x.ai/session/setup` (seq 8), `_x.ai/mcp/servers_updated` (seq 9), `_x.ai/models/update` (seq 21), `_x.ai/settings/update` (seq 22), `_x.ai/announcements/update` (seq 23), `_x.ai/announcements/update` (seq 24), `_x.ai/announcements/update` (seq 31), `_x.ai/models/update` (seq 32)

## second-turn

Requests: #1 `initialize` (seq 1), #2 `session/new` (seq 3), #3 `session/prompt` (seq 22), #4 `session/prompt` (seq 41)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 10 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 11 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 12 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 13 | `_x.ai/mcp_initialized` | session <ID_36> (session/new #2) |
| 14 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 15 | `session/update[available_commands_update]` | session <ID_36> (session/new #2) |
| 16 | `session/update[available_commands_update]` | session <ID_36> (session/new #2) |
| 17 | `_x.ai/session_notification[model_changed]` | session <ID_36> (session/new #2) |
| 18 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 19 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 20 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 21 | `response #2` | request #2 session/new |
| 23 | `_x.ai/session/setup` | session <ID_36> (session/new #2) |
| 24 | `_x.ai/sessions/changed` | session <ID_36> (session/new #2) |
| 25 | `_x.ai/queue/changed` | prompt <ID_39> (session/prompt #3) |
| 26 | `_x.ai/queue/changed` | prompt <ID_39> (session/prompt #3) |
| 33 | `session/update[agent_message_chunk]` | session <ID_36> (session/new #2) |
| 34 | `session/update[available_commands_update]` | session <ID_36> (session/new #2) |
| 35 | `_x.ai/session_notification[response_completed]` | session <ID_36> (session/new #2) |
| 36 | `_x.ai/queue/changed` | session <ID_36> (session/new #2) |
| 37 | `_x.ai/session_notification[turn_completed]` | prompt <ID_39> (session/prompt #3) |
| 38 | `_x.ai/session/prompt_complete` | prompt <ID_39> (session/prompt #3) |
| 39 | `_x.ai/sessions/changed` | session <ID_36> (session/new #2) |
| 40 | `response #3[end_turn]` | request #3 session/prompt |
| 42 | `_x.ai/sessions/changed` | session <ID_36> (session/new #2) |
| 43 | `_x.ai/queue/changed` | prompt <ID_43> (session/prompt #4) |
| 44 | `_x.ai/queue/changed` | prompt <ID_43> (session/prompt #4) |
| 45 | `session/update[agent_message_chunk]` | session <ID_36> (session/new #2) |
| 46 | `session/update[available_commands_update]` | session <ID_36> (session/new #2) |
| 47 | `_x.ai/session_notification[response_completed]` | session <ID_36> (session/new #2) |
| 48 | `_x.ai/queue/changed` | session <ID_36> (session/new #2) |
| 49 | `_x.ai/session_notification[turn_completed]` | prompt <ID_43> (session/prompt #4) |
| 50 | `_x.ai/session/prompt_complete` | prompt <ID_43> (session/prompt #4) |
| 51 | `_x.ai/sessions/changed` | session <ID_36> (session/new #2) |
| 52 | `response #4[end_turn]` | request #4 session/prompt |

Unattributed (session-scoped): `_x.ai/session/setup` (seq 4), `_x.ai/session/setup` (seq 5), `_x.ai/session/setup` (seq 6), `_x.ai/session/setup` (seq 7), `_x.ai/session/setup` (seq 8), `_x.ai/mcp/servers_updated` (seq 9), `_x.ai/models/update` (seq 27), `_x.ai/settings/update` (seq 28), `_x.ai/announcements/update` (seq 29), `_x.ai/announcements/update` (seq 30), `_x.ai/announcements/update` (seq 31), `_x.ai/models/update` (seq 32)

## stdin-eof

Requests: #1 `initialize` (seq 1), #2 `session/new` (seq 3), #3 `session/prompt` (seq 22)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 10 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 11 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 12 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 13 | `_x.ai/mcp_initialized` | session <ID_48> (session/new #2) |
| 14 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 15 | `session/update[available_commands_update]` | session <ID_48> (session/new #2) |
| 16 | `session/update[available_commands_update]` | session <ID_48> (session/new #2) |
| 17 | `_x.ai/session_notification[model_changed]` | session <ID_48> (session/new #2) |
| 18 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 19 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 20 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 21 | `response #2` | request #2 session/new |
| 23 | `_x.ai/session/setup` | session <ID_48> (session/new #2) |
| 24 | `_x.ai/sessions/changed` | session <ID_48> (session/new #2) |
| 25 | `_x.ai/queue/changed` | prompt <ID_51> (session/prompt #3) |
| 26 | `_x.ai/queue/changed` | prompt <ID_51> (session/prompt #3) |
| 28 | `_x.ai/session_notification[turn_completed]` | prompt <ID_51> (session/prompt #3) |
| 29 | `_x.ai/session/prompt_complete` | prompt <ID_51> (session/prompt #3) |
| 30 | `_x.ai/sessions/changed` | session <ID_48> (session/new #2) |
| 31 | `response #3[cancelled]` | request #3 session/prompt |

Unattributed (session-scoped): `_x.ai/session/setup` (seq 4), `_x.ai/session/setup` (seq 5), `_x.ai/session/setup` (seq 6), `_x.ai/session/setup` (seq 7), `_x.ai/session/setup` (seq 8), `_x.ai/mcp/servers_updated` (seq 9)

## unknown-request

Requests: #1 `initialize` (seq 1), #2 `capture/doesNotExist` (seq 3)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 4 | `error #2` | request #2 capture/doesNotExist |

Unattributed (session-scoped): `_x.ai/mcp/servers_updated` (seq 5)

## unknown-notification

Requests: #1 `initialize` (seq 1), #2 `capture/doesNotExist` (seq 4)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 5 | `error #2` | request #2 capture/doesNotExist |

Unattributed (session-scoped): `_x.ai/mcp/servers_updated` (seq 6)

## malformed-frame

Requests: #1 `initialize` (seq 1), #2 `capture/doesNotExist` (seq 4)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 5 | `error #2` | request #2 capture/doesNotExist |

Unattributed (session-scoped): `_x.ai/mcp/servers_updated` (seq 6)
