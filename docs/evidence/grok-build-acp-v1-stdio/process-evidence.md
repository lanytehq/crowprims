# Process evidence

One owned child per case, `grok agent --no-leader stdio`, its own session and process group.
`exit` is the state observed when cleanup began: `natural` means the child had already exited;
`running at cleanup` means it was still running and was sent SIGTERM (return code 143 or -15
is SIGTERM termination of the owned process group). The orphan probe distinguishes `probe failed`
from `no orphans observed`.

| case | exit at cleanup | SIGTERM | final group kill | per-pid fallback | return code | drained | orphan probe | errors |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- |
| initialize | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| session-new | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| prompt-complete | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| prompt-cancel | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| permission-refusal | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| second-turn | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| stdin-eof | natural | no such group | no such group | [] | 0 | True | no orphans observed | 0 |
| unknown-request | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| unknown-notification | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |
| malformed-frame | running at cleanup | sent | no such group | [] | 143 | True | no orphans observed | 0 |

Lifecycle markers per case (from `wire.ndjson` events):

- initialize: stdout_eof
- session-new: stdout_eof
- prompt-complete: stdout_eof
- prompt-cancel: stdout_eof
- permission-refusal: stdout_eof
- second-turn: stdout_eof
- stdin-eof: stdin_eof, stdout_eof
- unknown-request: stdout_eof
- unknown-notification: stdout_eof
- malformed-frame: stdout_eof

`stdin-eof`: no server frame arrived after stdin closed within the bounded window, and the
child exited naturally with return code 0. That is a bounded observation, not proof the turn
had no remote effect.
