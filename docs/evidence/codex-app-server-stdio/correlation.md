# Correlation table

Placeholders (`<ID_n>`) are stable across all cases: equal placeholders mean equal values.
A row is attributed only through an explicit id chain; notifications that carry no thread
or turn id are listed as unattributed (session-scoped).
Attributed rows without an id chain: **0**.


## initialize

Requests: #1 `initialize` (seq 1)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 4), `account/updated` (seq 5)

## thread-start

Requests: #1 `initialize` (seq 1), #2 `thread/start` (seq 4)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 7 | `response #2` | request #2 thread/start |
| 8 | `thread/started` | thread <ID_17> (thread/start #2) |
| 9 | `mcpServer/startupStatus/updated` | thread <ID_17> (thread/start #2) |
| 10 | `mcpServer/startupStatus/updated` | thread <ID_17> (thread/start #2) |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 5), `account/updated` (seq 6)

## turn-complete

Requests: #1 `initialize` (seq 1), #2 `thread/start` (seq 4), #3 `turn/start` (seq 7)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 6 | `response #2` | request #2 thread/start |
| 8 | `thread/started` | thread <ID_19> (thread/start #2) |
| 9 | `mcpServer/startupStatus/updated` | thread <ID_19> (thread/start #2) |
| 10 | `response #3` | request #3 turn/start |
| 11 | `thread/status/changed` | thread <ID_19> (thread/start #2) |
| 12 | `turn/started[inProgress]` | turn <ID_20> (turn/start #3) |
| 14 | `mcpServer/startupStatus/updated` | thread <ID_19> (thread/start #2) |
| 15 | `item/started` | turn <ID_20> (turn/start #3) |
| 16 | `item/completed` | turn <ID_20> (turn/start #3) |
| 17 | `item/started` | turn <ID_20> (turn/start #3) |
| 18 | `item/agentMessage/delta` | turn <ID_20> (turn/start #3) |
| 19 | `item/completed` | turn <ID_20> (turn/start #3) |
| 20 | `thread/tokenUsage/updated` | turn <ID_20> (turn/start #3) |
| 22 | `thread/status/changed` | thread <ID_19> (thread/start #2) |
| 23 | `turn/completed[completed]` | turn <ID_20> (turn/start #3) |
| 24 | `mcpServer/startupStatus/updated` | thread <ID_19> (thread/start #2) |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 5), `account/updated` (seq 13), `account/rateLimits/updated` (seq 21)

## turn-interrupt

Requests: #1 `initialize` (seq 1), #2 `thread/start` (seq 4), #3 `turn/start` (seq 8), #4 `turn/interrupt` (seq 16)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 7 | `response #2` | request #2 thread/start |
| 9 | `thread/started` | thread <ID_24> (thread/start #2) |
| 10 | `mcpServer/startupStatus/updated` | thread <ID_24> (thread/start #2) |
| 11 | `response #3` | request #3 turn/start |
| 12 | `thread/status/changed` | thread <ID_24> (thread/start #2) |
| 13 | `turn/started[inProgress]` | turn <ID_25> (turn/start #3) |
| 14 | `mcpServer/startupStatus/updated` | thread <ID_24> (thread/start #2) |
| 15 | `item/started` | turn <ID_25> (turn/start #3) |
| 17 | `item/completed` | turn <ID_25> (turn/start #3) |
| 18 | `response #4` | request #4 turn/interrupt |
| 19 | `thread/status/changed` | thread <ID_24> (thread/start #2) |
| 20 | `turn/completed[interrupted]` | turn <ID_25> (turn/start #3) |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 5), `account/updated` (seq 6)

## second-turn

Requests: #1 `initialize` (seq 1), #2 `thread/start` (seq 5), #3 `turn/start` (seq 8), #4 `turn/start` (seq 24)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 7 | `response #2` | request #2 thread/start |
| 9 | `thread/started` | thread <ID_4> (thread/start #2) |
| 10 | `mcpServer/startupStatus/updated` | thread <ID_4> (thread/start #2) |
| 11 | `response #3` | request #3 turn/start |
| 12 | `thread/status/changed` | thread <ID_4> (thread/start #2) |
| 13 | `turn/started[inProgress]` | turn <ID_6> (turn/start #3) |
| 14 | `mcpServer/startupStatus/updated` | thread <ID_4> (thread/start #2) |
| 15 | `item/started` | turn <ID_6> (turn/start #3) |
| 16 | `item/completed` | turn <ID_6> (turn/start #3) |
| 17 | `item/started` | turn <ID_6> (turn/start #3) |
| 18 | `item/agentMessage/delta` | turn <ID_6> (turn/start #3) |
| 19 | `item/completed` | turn <ID_6> (turn/start #3) |
| 20 | `thread/tokenUsage/updated` | turn <ID_6> (turn/start #3) |
| 22 | `thread/status/changed` | thread <ID_4> (thread/start #2) |
| 23 | `turn/completed[completed]` | turn <ID_6> (turn/start #3) |
| 25 | `response #4` | request #4 turn/start |
| 26 | `thread/status/changed` | thread <ID_4> (thread/start #2) |
| 27 | `turn/started[inProgress]` | turn <ID_9> (turn/start #4) |
| 28 | `item/started` | turn <ID_9> (turn/start #4) |
| 29 | `item/completed` | turn <ID_9> (turn/start #4) |
| 30 | `item/started` | turn <ID_9> (turn/start #4) |
| 31 | `item/agentMessage/delta` | turn <ID_9> (turn/start #4) |
| 32 | `item/completed` | turn <ID_9> (turn/start #4) |
| 33 | `thread/tokenUsage/updated` | turn <ID_9> (turn/start #4) |
| 35 | `thread/status/changed` | thread <ID_4> (thread/start #2) |
| 36 | `turn/completed[completed]` | turn <ID_9> (turn/start #4) |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 3), `account/updated` (seq 6), `account/rateLimits/updated` (seq 21), `account/rateLimits/updated` (seq 34)

## stdin-eof

Requests: #1 `initialize` (seq 1), #2 `thread/start` (seq 5), #3 `turn/start` (seq 8)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 7 | `response #2` | request #2 thread/start |
| 9 | `thread/started` | thread <ID_13> (thread/start #2) |
| 10 | `mcpServer/startupStatus/updated` | thread <ID_13> (thread/start #2) |
| 11 | `response #3` | request #3 turn/start |
| 12 | `thread/status/changed` | thread <ID_13> (thread/start #2) |
| 13 | `turn/started[inProgress]` | turn <ID_14> (turn/start #3) |
| 14 | `mcpServer/startupStatus/updated` | thread <ID_13> (thread/start #2) |
| 15 | `item/started` | turn <ID_14> (turn/start #3) |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 3), `account/updated` (seq 6)

## unknown-method

Requests: #1 `initialize` (seq 1), #2 `capture/doesNotExist` (seq 5)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 6 | `error #2` | request #2 capture/doesNotExist |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 3), `account/updated` (seq 7)

## malformed-frame

Requests: #1 `initialize` (seq 1), #3 `capture/doesNotExist` (seq 7)

| seq | server frame | attributed to |
| ---: | --- | --- |
| 2 | `response #1` | request #1 initialize |
| 8 | `error #3` | request #3 capture/doesNotExist |

Unattributed (session-scoped): `remoteControl/status/changed` (seq 5), `account/updated` (seq 6)
