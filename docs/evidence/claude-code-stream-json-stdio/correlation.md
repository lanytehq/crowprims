# Correlation table

Placeholders (`<ID_n>`, `<PATH_n>`, `<SIGNATURE_n>`) are bijective across all seven cases:
equal placeholders mean equal underlying values.

## Primary correlation in `2.1.318 (Claude Code)`

When the client sends a `user` frame carrying a caller-generated `uuid` (`<USER_UUID>`):
1. `command_lifecycle` frames (`state: "queued"`, `"started"`, `"completed"`) carry
   `command_uuid == <USER_UUID>` both with (`01a`) and without (`01b`) `--replay-user-messages`.
2. With `--replay-user-messages` enabled (`01a`, `02`, `03`, `04`, `06`), the server also
   echoes a `user` frame on stdout with `uuid == <USER_UUID>`, `isReplay: true`, and the
   exact `message.content` text.
3. `system` (`init`, `status`, `thinking_tokens`) and terminal `result` frames carry
   `user_message_uuid == <USER_UUID>` / `user_message_uuids: [<USER_UUID>]`.
4. `assistant` and `stream_event` frames carry the API message ID (`message.id` / `api_message_id`
   `msg_*`) and `session_id`.

## 01a-first-turn-with-replay-user-messages

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `user` | `uuid=<ID_1>` |
| 2 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_2>`, `command_uuid=<ID_1>`, `session_id=<ID_3>` |
| 3 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_4>`, `command_uuid=<ID_1>`, `session_id=<ID_3>` |
| 4 | `s2c` | `system[init]` | `uuid=<ID_5>`, `session_id=<ID_3>` |
| 5 | `s2c` | `user` | `uuid=<ID_1>`, `session_id=<ID_3>` |
| 6 | `s2c` | `assistant` | `uuid=<ID_7>`, `user_message_uuid=<ID_1>`, `session_id=<ID_3>`, `request_id=<ID_8>`, `message.id=<ID_6>` |
| 7 | `s2c` | `rate_limit_event` | `uuid=<ID_9>`, `session_id=<ID_3>` |
| 8 | `s2c` | `result[success]` | `uuid=<ID_10>`, `user_message_uuid=<ID_1>`, `session_id=<ID_3>` |
| 9 | `s2c` | `command_lifecycle[completed]` | `uuid=<ID_11>`, `command_uuid=<ID_1>`, `session_id=<ID_3>` |

## 01b-first-turn-without-replay-user-messages

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `user` | `uuid=<ID_12>` |
| 2 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_13>`, `command_uuid=<ID_12>`, `session_id=<ID_14>` |
| 3 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_15>`, `command_uuid=<ID_12>`, `session_id=<ID_14>` |
| 4 | `s2c` | `system[init]` | `uuid=<ID_16>`, `session_id=<ID_14>` |
| 5 | `s2c` | `assistant` | `uuid=<ID_18>`, `user_message_uuid=<ID_12>`, `session_id=<ID_14>`, `request_id=<ID_19>`, `message.id=<ID_17>` |
| 6 | `s2c` | `rate_limit_event` | `uuid=<ID_20>`, `session_id=<ID_14>` |
| 7 | `s2c` | `result[success]` | `uuid=<ID_21>`, `user_message_uuid=<ID_12>`, `session_id=<ID_14>` |
| 8 | `s2c` | `command_lifecycle[completed]` | `uuid=<ID_22>`, `command_uuid=<ID_12>`, `session_id=<ID_14>` |

## 02-second-turn-continuity

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `user` | `uuid=<ID_23>` |
| 2 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_24>`, `command_uuid=<ID_23>`, `session_id=<ID_25>` |
| 3 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_26>`, `command_uuid=<ID_23>`, `session_id=<ID_25>` |
| 4 | `s2c` | `system[init]` | `uuid=<ID_27>`, `session_id=<ID_25>` |
| 5 | `s2c` | `user` | `uuid=<ID_23>`, `session_id=<ID_25>` |
| 6 | `s2c` | `assistant` | `uuid=<ID_29>`, `user_message_uuid=<ID_23>`, `session_id=<ID_25>`, `request_id=<ID_30>`, `message.id=<ID_28>` |
| 7 | `s2c` | `rate_limit_event` | `uuid=<ID_31>`, `session_id=<ID_25>` |
| 8 | `s2c` | `result[success]` | `uuid=<ID_32>`, `user_message_uuid=<ID_23>`, `session_id=<ID_25>` |
| 9 | `s2c` | `command_lifecycle[completed]` | `uuid=<ID_33>`, `command_uuid=<ID_23>`, `session_id=<ID_25>` |
| 10 | `c2s` | `user` | `uuid=<ID_34>` |
| 11 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_35>`, `command_uuid=<ID_34>`, `session_id=<ID_25>` |
| 12 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_36>`, `command_uuid=<ID_34>`, `session_id=<ID_25>` |
| 13 | `s2c` | `system[init]` | `uuid=<ID_37>`, `session_id=<ID_25>` |
| 14 | `s2c` | `user` | `uuid=<ID_34>`, `session_id=<ID_25>` |
| 15 | `s2c` | `assistant` | `uuid=<ID_39>`, `user_message_uuid=<ID_34>`, `session_id=<ID_25>`, `request_id=<ID_40>`, `message.id=<ID_38>` |
| 16 | `s2c` | `result[success]` | `uuid=<ID_41>`, `user_message_uuid=<ID_34>`, `session_id=<ID_25>` |
| 17 | `s2c` | `command_lifecycle[completed]` | `uuid=<ID_42>`, `command_uuid=<ID_34>`, `session_id=<ID_25>` |

## 03-turn-interrupt

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `user` | `uuid=<ID_43>` |
| 2 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_44>`, `command_uuid=<ID_43>`, `session_id=<ID_45>` |
| 3 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_46>`, `command_uuid=<ID_43>`, `session_id=<ID_45>` |
| 4 | `s2c` | `system[init]` | `uuid=<ID_47>`, `session_id=<ID_45>` |
| 5 | `s2c` | `system[status]` | `uuid=<ID_48>`, `session_id=<ID_45>` |
| 6 | `s2c` | `user` | `uuid=<ID_43>`, `session_id=<ID_45>` |
| 7 | `s2c` | `stream_event` | `uuid=<ID_50>`, `user_message_uuid=<ID_43>`, `session_id=<ID_45>`, `api_message_id=<ID_49>` |
| 8 | `c2s` | `control_request` | `request_id=<ID_51>` |
| 9 | `s2c` | `stream_event` | `uuid=<ID_52>`, `session_id=<ID_45>`, `api_message_id=<ID_49>` |
| 10 | `s2c` | `control_response` | `request_id=<ID_51>` |
| 11 | `s2c` | `user` | `uuid=<ID_53>`, `session_id=<ID_45>` |
| 12 | `s2c` | `stream_event` | `uuid=<ID_54>`, `session_id=<ID_45>`, `api_message_id=<ID_49>` |
| 13 | `s2c` | `stream_event` | `uuid=<ID_55>`, `session_id=<ID_45>`, `api_message_id=<ID_49>` |
| 14 | `s2c` | `stream_event` | `uuid=<ID_56>`, `session_id=<ID_45>`, `api_message_id=<ID_49>` |
| 15 | `s2c` | `result[error_during_execution]` | `uuid=<ID_57>`, `user_message_uuid=<ID_43>`, `session_id=<ID_45>` |
| 16 | `s2c` | `command_lifecycle[cancelled]` | `uuid=<ID_58>`, `command_uuid=<ID_43>`, `session_id=<ID_45>` |

## 04-permission-callback-refusal

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `user` | `uuid=<ID_59>` |
| 2 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_60>`, `command_uuid=<ID_59>`, `session_id=<ID_61>` |
| 3 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_62>`, `command_uuid=<ID_59>`, `session_id=<ID_61>` |
| 4 | `s2c` | `system[init]` | `uuid=<ID_63>`, `session_id=<ID_61>` |
| 5 | `s2c` | `user` | `uuid=<ID_59>`, `session_id=<ID_61>` |
| 6 | `s2c` | `assistant` | `uuid=<ID_66>`, `user_message_uuid=<ID_59>`, `session_id=<ID_61>`, `request_id=<ID_67>`, `message.id=<ID_64>` |
| 7 | `s2c` | `control_request` | `request_id=<ID_68>` |
| 8 | `c2s` | `control_response` | `request_id=<ID_68>` |
| 9 | `s2c` | `rate_limit_event` | `uuid=<ID_69>`, `session_id=<ID_61>` |
| 10 | `s2c` | `control_response` | `request_id=<ID_68>` |
| 11 | `s2c` | `user` | `uuid=<ID_70>`, `session_id=<ID_61>` |
| 12 | `s2c` | `system[thinking_tokens]` | `uuid=<ID_71>`, `user_message_uuid=<ID_59>`, `session_id=<ID_61>` |
| 13 | `s2c` | `system[thinking_tokens]` | `uuid=<ID_72>`, `user_message_uuid=<ID_59>`, `session_id=<ID_61>` |
| 14 | `s2c` | `assistant` | `uuid=<ID_74>`, `session_id=<ID_61>`, `request_id=<ID_75>`, `message.id=<ID_73>` |
| 15 | `s2c` | `assistant` | `uuid=<ID_76>`, `session_id=<ID_61>`, `request_id=<ID_75>`, `message.id=<ID_73>` |
| 16 | `s2c` | `result[success]` | `uuid=<ID_77>`, `user_message_uuid=<ID_59>`, `session_id=<ID_61>` |
| 17 | `s2c` | `command_lifecycle[completed]` | `uuid=<ID_78>`, `command_uuid=<ID_59>`, `session_id=<ID_61>` |

## 05-unknown-control-request-and-malformed-frame

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `control_request` | `request_id=<ID_79>` |
| 2 | `s2c` | `control_response` | `request_id=<ID_79>` |
| 3 | `c2s` | `non-json` | deliberate malformed input |
| 4 | `local` | `lifecycle:stdout_eof` | harness marker |

## 06-stdin-eof-teardown

| seq | dir | frame | correlation fields |
| ---: | --- | --- | --- |
| 1 | `c2s` | `user` | `uuid=<ID_80>` |
| 2 | `s2c` | `command_lifecycle[queued]` | `uuid=<ID_81>`, `command_uuid=<ID_80>`, `session_id=<ID_82>` |
| 3 | `s2c` | `command_lifecycle[started]` | `uuid=<ID_83>`, `command_uuid=<ID_80>`, `session_id=<ID_82>` |
| 4 | `s2c` | `system[init]` | `uuid=<ID_84>`, `session_id=<ID_82>` |
| 5 | `s2c` | `user` | `uuid=<ID_80>`, `session_id=<ID_82>` |
| 6 | `s2c` | `assistant` | `uuid=<ID_86>`, `user_message_uuid=<ID_80>`, `session_id=<ID_82>`, `request_id=<ID_87>`, `message.id=<ID_85>` |
| 7 | `s2c` | `rate_limit_event` | `uuid=<ID_88>`, `session_id=<ID_82>` |
| 8 | `s2c` | `result[success]` | `uuid=<ID_89>`, `user_message_uuid=<ID_80>`, `session_id=<ID_82>` |
| 9 | `s2c` | `command_lifecycle[completed]` | `uuid=<ID_90>`, `command_uuid=<ID_80>`, `session_id=<ID_82>` |
| 10 | `local` | `lifecycle:stdin_eof` | harness marker |
| 11 | `local` | `lifecycle:stdout_eof` | harness marker |
