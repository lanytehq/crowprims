# Correlation table

Placeholders (`<ID_n>`, `<PATH_n>`, `<CURSOR_n>`) are bijective across all seven cases:
equal placeholders mean equal underlying values.

In `opencode v2.2.5`, turn correlation has an explicit three-step chain:
1. `POST /api/session/{sessionID}/prompt` accepts caller `metadata` (`{"client_correlation": "..."}`)
   and returns `data.id` (`msg_...`) alongside the echoed `data.payload.metadata` and `data.payload.text`.
2. `GET /api/event` SSE emits `session.inbox.enqueued` carrying `data.inboxID == data.id` and
   `data.item.payload.metadata`, followed by `session.inbox.delivered` carrying `data.inboxID == data.id`
   when the session execution loop pops that specific inbox item.
3. `session.step.started` binds the turn's assistant response `assistantMessageID` (`msg_...`) on
   `sessionID`, which then links every `session.text.*`, `session.tool.*`, `permission.asked`
   (`source.messageID`), and `session.step.ended` / `session.step.failed` event.

## 01-auth-gate-and-readiness

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `http_request` | `GET /api/session` (`auth=none`) | `req_id=1` |
| 2 | `http_response` | `GET /api/session -> 401` | `req_id=1` (`status=401`) |
| 3 | `http_request` | `GET /api/session` (`auth=wrong`) | `req_id=2` |
| 4 | `http_response` | `GET /api/session -> 401` | `req_id=2` (`status=401`) |
| 5 | `http_request` | `GET /api/event` (`auth=none`) | `req_id=3` |
| 6 | `http_response` | `GET /api/event -> 401` | `req_id=3` (`status=401`) |
| 7 | `http_request` | `GET /api/event` (`auth=wrong`) | `req_id=4` |
| 8 | `http_response` | `GET /api/event -> 401` | `req_id=4` (`status=401`) |
| 9 | `http_request` | `GET /openapi.json` (`auth=none`) | `req_id=5` |
| 10 | `http_response` | `GET /openapi.json -> 401` | `req_id=5` (`status=401`) |
| 11 | `http_request` | `GET /openapi.json` (`auth=wrong`) | `req_id=6` |
| 12 | `http_response` | `GET /openapi.json -> 401` | `req_id=6` (`status=401`) |
| 13 | `http_request` | `GET /` (`auth=none`) | `req_id=7` |
| 14 | `http_response` | `GET / -> 200` | `req_id=7` (`status=200`) |
| 15 | `http_request` | `GET /` (`auth=wrong`) | `req_id=8` |
| 16 | `http_response` | `GET / -> 200` | `req_id=8` (`status=200`) |
| 17 | `http_request` | `POST /session` (`auth=none`) | `req_id=9` |
| 18 | `http_response` | `POST /session -> 405` | `req_id=9` (`status=405`) |
| 19 | `http_request` | `POST /session` (`auth=wrong`) | `req_id=10` |
| 20 | `http_response` | `POST /session -> 405` | `req_id=10` (`status=405`) |
| 21 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 22 | `http_request` | `GET /api/session` (`auth=valid`) | `req_id=11` |
| 23 | `http_response` | `GET /api/session -> 200` | `req_id=11` (`status=200`) |
| 24 | `http_request` | `GET /api/session/active` (`auth=valid`) | `req_id=12` |
| 25 | `http_response` | `GET /api/session/active -> 200` | `req_id=12` (`status=200`) |
| 26 | `lifecycle` | `process_group_terminated` | local harness marker |

## 02-session-create

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 2 | `http_request` | `GET /api/event` (`auth=valid`) | `req_id=1` |
| 3 | `sse_event` | `server.connected` | `event.id=<ID_1>` |
| 4 | `http_request` | `POST /api/session` (`auth=valid`) | `req_id=2` |
| 5 | `http_response` | `POST /api/session -> 200` | `req_id=2` (`status=200`), `id=<ID_2>` |
| 6 | `http_request` | `GET /api/session` (`auth=valid`) | `req_id=3` |
| 7 | `sse_event` | `session.created` | `event.id=<ID_4>`, `sessionID=<ID_2>` |
| 8 | `http_response` | `GET /api/session -> 200` | `req_id=3` (`status=200`) |
| 9 | `http_request` | `GET /api/session/<ID_2>` (`auth=valid`) | `req_id=4` |
| 10 | `http_response` | `GET /api/session/<ID_2> -> 200` | `req_id=4` (`status=200`), `id=<ID_2>` |
| 11 | `lifecycle` | `process_group_terminated` | local harness marker |

## 03-prompt-to-completion

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 2 | `http_request` | `GET /api/event` (`auth=valid`) | `req_id=1` |
| 3 | `sse_event` | `server.connected` | `event.id=<ID_5>` |
| 4 | `http_request` | `POST /api/session` (`auth=valid`) | `req_id=2` |
| 5 | `http_response` | `POST /api/session -> 200` | `req_id=2` (`status=200`), `id=<ID_6>` |
| 6 | `http_request` | `POST /api/session/<ID_6>/prompt` (`auth=valid`) | `req_id=3` |
| 7 | `sse_event` | `session.created` | `event.id=<ID_8>`, `sessionID=<ID_6>` |
| 8 | `sse_event` | `project.updated` | `event.id=<ID_9>`, `id=<ID_7>` |
| 9 | `http_response` | `POST /api/session/<ID_6>/prompt -> 200` | `req_id=3` (`status=200`), `id=<ID_10>`, `sessionID=<ID_6>` |
| 10 | `http_request` | `POST /api/experimental/session/<ID_6>/wait` (`auth=valid`) | `req_id=4` |
| 11 | `sse_event` | `integration.updated` | `event.id=<ID_11>` |
| 12 | `sse_event` | `provider.updated` | `event.id=<ID_12>` |
| 13 | `sse_event` | `model.updated` | `event.id=<ID_13>` |
| 14 | `sse_event` | `agent.updated` | `event.id=<ID_14>` |
| 15 | `sse_event` | `command.updated` | `event.id=<ID_15>` |
| 16 | `sse_event` | `skill.updated` | `event.id=<ID_16>` |
| 17 | `sse_event` | `websearch.updated` | `event.id=<ID_17>` |
| 18 | `sse_event` | `reference.updated` | `event.id=<ID_18>` |
| 19 | `sse_event` | `plugin.updated` | `event.id=<ID_19>` |
| 20 | `sse_event` | `session.inbox.enqueued` | `event.id=<ID_20>`, `sessionID=<ID_6>`, `inboxID=<ID_10>` |
| 21 | `sse_event` | `session.execution.started` | `event.id=<ID_21>`, `sessionID=<ID_6>` |
| 22 | `sse_event` | `session.instructions.updated` | `event.id=<ID_22>`, `sessionID=<ID_6>` |
| 23 | `sse_event` | `session.inbox.delivered` | `event.id=<ID_23>`, `sessionID=<ID_6>`, `inboxID=<ID_10>` |
| 24 | `http_response` | `POST /api/experimental/session/<ID_6>/wait -> 204` | `req_id=4` (`status=204`) |
| 25 | `sse_event` | `models-dev.refreshed` | `event.id=<ID_24>` |
| 26 | `sse_event` | `integration.updated` | `event.id=<ID_25>` |
| 27 | `sse_event` | `provider.updated` | `event.id=<ID_26>` |
| 28 | `sse_event` | `model.updated` | `event.id=<ID_27>` |
| 29 | `sse_event` | `session.usage.updated` | `event.id=<ID_28>`, `sessionID=<ID_6>` |
| 30 | `sse_event` | `session.renamed` | `event.id=<ID_29>`, `sessionID=<ID_6>` |
| 31 | `sse_event` | `session.step.started` | `event.id=<ID_30>`, `sessionID=<ID_6>`, `assistantMessageID=<ID_31>` |
| 32 | `sse_event` | `session.text.started` | `event.id=<ID_32>`, `sessionID=<ID_6>`, `assistantMessageID=<ID_31>` |
| 33 | `sse_event` | `session.text.delta` | `event.id=<ID_33>`, `sessionID=<ID_6>`, `assistantMessageID=<ID_31>` |
| 34 | `sse_event` | `session.text.ended` | `event.id=<ID_34>`, `sessionID=<ID_6>`, `assistantMessageID=<ID_31>` |
| 35 | `sse_event` | `session.step.streamed` | `event.id=<ID_35>`, `sessionID=<ID_6>`, `assistantMessageID=<ID_31>` |
| 36 | `sse_event` | `session.step.ended` | `event.id=<ID_36>`, `sessionID=<ID_6>`, `assistantMessageID=<ID_31>` |
| 37 | `sse_event` | `session.usage.updated` | `event.id=<ID_37>`, `sessionID=<ID_6>` |
| 38 | `sse_event` | `session.execution.succeeded` | `event.id=<ID_38>`, `sessionID=<ID_6>` |
| 39 | `http_request` | `GET /api/session/<ID_6>/message?order=asc` (`auth=valid`) | `req_id=5` |
| 40 | `http_response` | `GET /api/session/<ID_6>/message?order=asc -> 200` | `req_id=5` (`status=200`) |
| 41 | `lifecycle` | `process_group_terminated` | local harness marker |

## 04-prompt-interrupt

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 2 | `http_request` | `GET /api/event` (`auth=valid`) | `req_id=1` |
| 3 | `sse_event` | `server.connected` | `event.id=<ID_40>` |
| 4 | `http_request` | `POST /api/session` (`auth=valid`) | `req_id=2` |
| 5 | `http_response` | `POST /api/session -> 200` | `req_id=2` (`status=200`), `id=<ID_41>` |
| 6 | `http_request` | `POST /api/session/<ID_41>/prompt` (`auth=valid`) | `req_id=3` |
| 7 | `sse_event` | `session.created` | `event.id=<ID_43>`, `sessionID=<ID_41>` |
| 8 | `sse_event` | `project.updated` | `event.id=<ID_44>`, `id=<ID_42>` |
| 9 | `http_response` | `POST /api/session/<ID_41>/prompt -> 200` | `req_id=3` (`status=200`), `id=<ID_45>`, `sessionID=<ID_41>` |
| 10 | `sse_event` | `integration.updated` | `event.id=<ID_46>` |
| 11 | `sse_event` | `provider.updated` | `event.id=<ID_47>` |
| 12 | `sse_event` | `model.updated` | `event.id=<ID_48>` |
| 13 | `sse_event` | `agent.updated` | `event.id=<ID_49>` |
| 14 | `sse_event` | `command.updated` | `event.id=<ID_50>` |
| 15 | `sse_event` | `skill.updated` | `event.id=<ID_51>` |
| 16 | `sse_event` | `websearch.updated` | `event.id=<ID_52>` |
| 17 | `sse_event` | `reference.updated` | `event.id=<ID_53>` |
| 18 | `sse_event` | `plugin.updated` | `event.id=<ID_54>` |
| 19 | `sse_event` | `session.inbox.enqueued` | `event.id=<ID_55>`, `sessionID=<ID_41>`, `inboxID=<ID_45>` |
| 20 | `sse_event` | `session.execution.started` | `event.id=<ID_56>`, `sessionID=<ID_41>` |
| 21 | `sse_event` | `session.instructions.updated` | `event.id=<ID_57>`, `sessionID=<ID_41>` |
| 22 | `sse_event` | `session.inbox.delivered` | `event.id=<ID_58>`, `sessionID=<ID_41>`, `inboxID=<ID_45>` |
| 23 | `http_request` | `POST /api/session/<ID_41>/interrupt` (`auth=valid`) | `req_id=4` |
| 24 | `http_response` | `POST /api/session/<ID_41>/interrupt -> 200` | `req_id=4` (`status=200`) |
| 25 | `http_request` | `POST /api/experimental/session/<ID_41>/wait` (`auth=valid`) | `req_id=5` |
| 26 | `sse_event` | `session.step.started` | `event.id=<ID_59>`, `sessionID=<ID_41>`, `assistantMessageID=<ID_60>` |
| 27 | `sse_event` | `session.step.failed` | `event.id=<ID_61>`, `sessionID=<ID_41>`, `assistantMessageID=<ID_60>` |
| 28 | `sse_event` | `session.execution.interrupted` | `event.id=<ID_62>`, `sessionID=<ID_41>` |
| 29 | `http_response` | `POST /api/experimental/session/<ID_41>/wait -> 204` | `req_id=5` (`status=204`) |
| 30 | `http_request` | `GET /api/session/<ID_41>/message?order=asc` (`auth=valid`) | `req_id=6` |
| 31 | `http_response` | `GET /api/session/<ID_41>/message?order=asc -> 200` | `req_id=6` (`status=200`) |
| 32 | `lifecycle` | `process_group_terminated` | local harness marker |

## 05-permission-or-tool-refusal

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 2 | `http_request` | `GET /api/event` (`auth=valid`) | `req_id=1` |
| 3 | `sse_event` | `server.connected` | `event.id=<ID_64>` |
| 4 | `http_request` | `POST /api/session` (`auth=valid`) | `req_id=2` |
| 5 | `http_response` | `POST /api/session -> 200` | `req_id=2` (`status=200`), `id=<ID_65>` |
| 6 | `http_request` | `POST /api/session/<ID_65>/prompt` (`auth=valid`) | `req_id=3` |
| 7 | `sse_event` | `session.created` | `event.id=<ID_67>`, `sessionID=<ID_65>` |
| 8 | `sse_event` | `project.updated` | `event.id=<ID_68>`, `id=<ID_66>` |
| 9 | `http_response` | `POST /api/session/<ID_65>/prompt -> 200` | `req_id=3` (`status=200`), `id=<ID_69>`, `sessionID=<ID_65>` |
| 10 | `sse_event` | `integration.updated` | `event.id=<ID_70>` |
| 11 | `sse_event` | `provider.updated` | `event.id=<ID_71>` |
| 12 | `sse_event` | `model.updated` | `event.id=<ID_72>` |
| 13 | `sse_event` | `agent.updated` | `event.id=<ID_73>` |
| 14 | `sse_event` | `command.updated` | `event.id=<ID_74>` |
| 15 | `sse_event` | `skill.updated` | `event.id=<ID_75>` |
| 16 | `sse_event` | `websearch.updated` | `event.id=<ID_76>` |
| 17 | `sse_event` | `reference.updated` | `event.id=<ID_77>` |
| 18 | `sse_event` | `plugin.updated` | `event.id=<ID_78>` |
| 19 | `sse_event` | `session.inbox.enqueued` | `event.id=<ID_79>`, `sessionID=<ID_65>`, `inboxID=<ID_69>` |
| 20 | `sse_event` | `session.execution.started` | `event.id=<ID_80>`, `sessionID=<ID_65>` |
| 21 | `sse_event` | `session.instructions.updated` | `event.id=<ID_81>`, `sessionID=<ID_65>` |
| 22 | `sse_event` | `session.inbox.delivered` | `event.id=<ID_82>`, `sessionID=<ID_65>`, `inboxID=<ID_69>` |
| 23 | `sse_event` | `models-dev.refreshed` | `event.id=<ID_83>` |
| 24 | `sse_event` | `integration.updated` | `event.id=<ID_84>` |
| 25 | `sse_event` | `provider.updated` | `event.id=<ID_85>` |
| 26 | `sse_event` | `model.updated` | `event.id=<ID_86>` |
| 27 | `sse_event` | `session.step.started` | `event.id=<ID_87>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>` |
| 28 | `sse_event` | `session.tool.input.started` | `event.id=<ID_89>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>`, `id=<ID_90>` |
| 29 | `sse_event` | `session.tool.input.ended` | `event.id=<ID_91>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>`, `id=<ID_90>` |
| 30 | `sse_event` | `session.tool.called` | `event.id=<ID_92>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>`, `id=<ID_90>` |
| 31 | `sse_event` | `session.step.streamed` | `event.id=<ID_93>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>` |
| 32 | `sse_event` | `permission.asked` | `event.id=<ID_94>`, `sessionID=<ID_65>`, `id=<ID_95>` |
| 33 | `http_request` | `GET /api/session/<ID_65>/permission` (`auth=valid`) | `req_id=4` |
| 34 | `http_response` | `GET /api/session/<ID_65>/permission -> 200` | `req_id=4` (`status=200`) |
| 35 | `http_request` | `POST /api/session/<ID_65>/permission/<ID_95>/reply` (`auth=valid`) | `req_id=5` |
| 36 | `http_response` | `POST /api/session/<ID_65>/permission/<ID_95>/reply -> 204` | `req_id=5` (`status=204`) |
| 37 | `http_request` | `POST /api/experimental/session/<ID_65>/wait` (`auth=valid`) | `req_id=6` |
| 38 | `sse_event` | `permission.replied` | `event.id=<ID_96>`, `sessionID=<ID_65>`, `requestID=<ID_95>` |
| 39 | `sse_event` | `session.tool.failed` | `event.id=<ID_97>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>`, `id=<ID_90>` |
| 40 | `sse_event` | `session.step.ended` | `event.id=<ID_98>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_88>` |
| 41 | `sse_event` | `session.usage.updated` | `event.id=<ID_99>`, `sessionID=<ID_65>` |
| 42 | `sse_event` | `session.usage.updated` | `event.id=<ID_100>`, `sessionID=<ID_65>` |
| 43 | `sse_event` | `session.renamed` | `event.id=<ID_101>`, `sessionID=<ID_65>` |
| 44 | `sse_event` | `session.step.started` | `event.id=<ID_102>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 45 | `sse_event` | `session.text.started` | `event.id=<ID_104>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 46 | `sse_event` | `session.text.delta` | `event.id=<ID_105>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 47 | `sse_event` | `session.text.delta` | `event.id=<ID_106>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 48 | `sse_event` | `session.text.delta` | `event.id=<ID_107>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 49 | `sse_event` | `session.text.delta` | `event.id=<ID_108>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 50 | `http_response` | `POST /api/experimental/session/<ID_65>/wait -> 204` | `req_id=6` (`status=204`) |
| 51 | `sse_event` | `session.text.ended` | `event.id=<ID_109>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 52 | `sse_event` | `session.step.streamed` | `event.id=<ID_110>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 53 | `sse_event` | `session.step.ended` | `event.id=<ID_111>`, `sessionID=<ID_65>`, `assistantMessageID=<ID_103>` |
| 54 | `sse_event` | `session.usage.updated` | `event.id=<ID_112>`, `sessionID=<ID_65>` |
| 55 | `sse_event` | `session.execution.succeeded` | `event.id=<ID_113>`, `sessionID=<ID_65>` |
| 56 | `http_request` | `GET /api/session/<ID_65>/message?order=asc` (`auth=valid`) | `req_id=7` |
| 57 | `http_response` | `GET /api/session/<ID_65>/message?order=asc -> 200` | `req_id=7` (`status=200`) |
| 58 | `lifecycle` | `process_group_terminated` | local harness marker |

## 06-second-turn-continuity

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 2 | `http_request` | `GET /api/event` (`auth=valid`) | `req_id=1` |
| 3 | `sse_event` | `server.connected` | `event.id=<ID_115>` |
| 4 | `http_request` | `POST /api/session` (`auth=valid`) | `req_id=2` |
| 5 | `http_response` | `POST /api/session -> 200` | `req_id=2` (`status=200`), `id=<ID_116>` |
| 6 | `http_request` | `POST /api/session/<ID_116>/prompt` (`auth=valid`) | `req_id=3` |
| 7 | `sse_event` | `session.created` | `event.id=<ID_118>`, `sessionID=<ID_116>` |
| 8 | `sse_event` | `project.updated` | `event.id=<ID_119>`, `id=<ID_117>` |
| 9 | `http_response` | `POST /api/session/<ID_116>/prompt -> 200` | `req_id=3` (`status=200`), `id=<ID_120>`, `sessionID=<ID_116>` |
| 10 | `http_request` | `POST /api/experimental/session/<ID_116>/wait` (`auth=valid`) | `req_id=4` |
| 11 | `sse_event` | `integration.updated` | `event.id=<ID_121>` |
| 12 | `sse_event` | `provider.updated` | `event.id=<ID_122>` |
| 13 | `sse_event` | `model.updated` | `event.id=<ID_123>` |
| 14 | `sse_event` | `agent.updated` | `event.id=<ID_124>` |
| 15 | `sse_event` | `command.updated` | `event.id=<ID_125>` |
| 16 | `sse_event` | `skill.updated` | `event.id=<ID_126>` |
| 17 | `sse_event` | `websearch.updated` | `event.id=<ID_127>` |
| 18 | `sse_event` | `reference.updated` | `event.id=<ID_128>` |
| 19 | `sse_event` | `plugin.updated` | `event.id=<ID_129>` |
| 20 | `sse_event` | `session.inbox.enqueued` | `event.id=<ID_130>`, `sessionID=<ID_116>`, `inboxID=<ID_120>` |
| 21 | `sse_event` | `session.execution.started` | `event.id=<ID_131>`, `sessionID=<ID_116>` |
| 22 | `sse_event` | `session.instructions.updated` | `event.id=<ID_132>`, `sessionID=<ID_116>` |
| 23 | `sse_event` | `session.inbox.delivered` | `event.id=<ID_133>`, `sessionID=<ID_116>`, `inboxID=<ID_120>` |
| 24 | `sse_event` | `session.usage.updated` | `event.id=<ID_134>`, `sessionID=<ID_116>` |
| 25 | `sse_event` | `session.renamed` | `event.id=<ID_135>`, `sessionID=<ID_116>` |
| 26 | `http_response` | `POST /api/experimental/session/<ID_116>/wait -> 204` | `req_id=4` (`status=204`) |
| 27 | `http_request` | `POST /api/session/<ID_116>/prompt` (`auth=valid`) | `req_id=5` |
| 28 | `sse_event` | `models-dev.refreshed` | `event.id=<ID_136>` |
| 29 | `sse_event` | `integration.updated` | `event.id=<ID_137>` |
| 30 | `sse_event` | `provider.updated` | `event.id=<ID_138>` |
| 31 | `sse_event` | `model.updated` | `event.id=<ID_139>` |
| 32 | `sse_event` | `session.step.started` | `event.id=<ID_140>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_141>` |
| 33 | `sse_event` | `session.text.started` | `event.id=<ID_142>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_141>` |
| 34 | `sse_event` | `session.text.delta` | `event.id=<ID_143>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_141>` |
| 35 | `sse_event` | `session.text.ended` | `event.id=<ID_144>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_141>` |
| 36 | `sse_event` | `session.step.streamed` | `event.id=<ID_145>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_141>` |
| 37 | `sse_event` | `session.step.ended` | `event.id=<ID_146>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_141>` |
| 38 | `sse_event` | `session.usage.updated` | `event.id=<ID_147>`, `sessionID=<ID_116>` |
| 39 | `sse_event` | `session.execution.succeeded` | `event.id=<ID_148>`, `sessionID=<ID_116>` |
| 40 | `http_response` | `POST /api/session/<ID_116>/prompt -> 200` | `req_id=5` (`status=200`), `id=<ID_149>`, `sessionID=<ID_116>` |
| 41 | `http_request` | `POST /api/experimental/session/<ID_116>/wait` (`auth=valid`) | `req_id=6` |
| 42 | `sse_event` | `session.inbox.enqueued` | `event.id=<ID_150>`, `sessionID=<ID_116>`, `inboxID=<ID_149>` |
| 43 | `sse_event` | `session.execution.started` | `event.id=<ID_151>`, `sessionID=<ID_116>` |
| 44 | `sse_event` | `session.inbox.delivered` | `event.id=<ID_152>`, `sessionID=<ID_116>`, `inboxID=<ID_149>` |
| 45 | `sse_event` | `session.step.started` | `event.id=<ID_153>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_154>` |
| 46 | `sse_event` | `session.text.started` | `event.id=<ID_155>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_154>` |
| 47 | `http_response` | `POST /api/experimental/session/<ID_116>/wait -> 204` | `req_id=6` (`status=204`) |
| 48 | `sse_event` | `session.text.delta` | `event.id=<ID_156>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_154>` |
| 49 | `sse_event` | `session.text.ended` | `event.id=<ID_157>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_154>` |
| 50 | `sse_event` | `session.step.streamed` | `event.id=<ID_158>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_154>` |
| 51 | `sse_event` | `session.step.ended` | `event.id=<ID_159>`, `sessionID=<ID_116>`, `assistantMessageID=<ID_154>` |
| 52 | `sse_event` | `session.usage.updated` | `event.id=<ID_160>`, `sessionID=<ID_116>` |
| 53 | `sse_event` | `session.execution.succeeded` | `event.id=<ID_161>`, `sessionID=<ID_116>` |
| 54 | `http_request` | `GET /api/session/<ID_116>/message?order=asc` (`auth=valid`) | `req_id=7` |
| 55 | `http_response` | `GET /api/session/<ID_116>/message?order=asc -> 200` | `req_id=7` (`status=200`) |
| 56 | `lifecycle` | `process_group_terminated` | local harness marker |

## 07-unknown-endpoint-and-non-api-path

| seq | kind | frame | correlation chain |
| ---: | --- | --- | --- |
| 1 | `lifecycle` | `listener_pid_verified` | local harness marker |
| 2 | `http_request` | `POST /session` (`auth=valid`) | `req_id=1` |
| 3 | `http_response` | `POST /session -> 405` | `req_id=1` (`status=405`) |
| 4 | `http_request` | `GET /api/does-not-exist` (`auth=valid`) | `req_id=2` |
| 5 | `http_response` | `GET /api/does-not-exist -> 404` | `req_id=2` (`status=404`) |
| 6 | `http_request` | `POST /api/session` (`auth=valid`) | `req_id=3` |
| 7 | `http_response` | `POST /api/session -> 400` | `req_id=3` (`status=400`) |
| 8 | `http_request` | `GET /api/session` (`auth=valid`) | `req_id=4` |
| 9 | `http_response` | `GET /api/session -> 200` | `req_id=4` (`status=200`) |
| 10 | `lifecycle` | `process_group_terminated` | local harness marker |
