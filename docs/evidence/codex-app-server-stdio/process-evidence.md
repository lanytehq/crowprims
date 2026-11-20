# Process evidence

One owned child per case, `codex app-server` on stdio, its own session and process group.
`exit` is the state observed when cleanup began: `natural` means the child had already exited;
`running at cleanup` means it was still running and was sent SIGTERM (return code 0 there is a
graceful SIGTERM shutdown, not a failed kill). The orphan probe distinguishes `probe failed`
from `no orphans observed`.

| case | exit at cleanup | SIGTERM | final group kill | per-pid fallback | return code | drained | orphan probe | errors |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- |
| initialize | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |
| thread-start | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |
| turn-complete | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |
| turn-interrupt | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |
| second-turn | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |
| stdin-eof | natural | no such group | no such group | [] | 0 | True | no orphans observed | 0 |
| unknown-method | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |
| malformed-frame | running at cleanup | sent | no such group | [] | 0 | True | no orphans observed | 0 |

Lifecycle markers per case (from `wire.ndjson` events):

- initialize: stdout_eof
- thread-start: stdout_eof
- turn-complete: stdout_eof
- turn-interrupt: stdout_eof
- second-turn: stdout_eof
- stdin-eof: stdin_eof, stdout_eof
- unknown-method: stdout_eof
- malformed-frame: stdout_eof

`stdin-eof`: no server frame arrived after stdin closed within the bounded window. That is a
bounded observation, not proof the turn had no effect.
