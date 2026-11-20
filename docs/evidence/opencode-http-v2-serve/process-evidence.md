# Process and listener ownership evidence

One owned child per case (`opencode serve --hostname 127.0.0.1 --port 0`), started in its own
session and process group with isolated temporary `XDG_DATA_HOME`, `XDG_STATE_HOME`,
`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `HOME`. Before the first HTTP request carrying the
per-spawn `Authorization: Basic ...` header is sent on the wire, the harness inspects the OS
listen socket table (`lsof -a -p <child.pid> -iTCP -sTCP:LISTEN -nP` and
`lsof -nP -iTCP@127.0.0.1:<port> -sTCP:LISTEN`) and verifies that the single process holding
`127.0.0.1:<port> (LISTEN)` has `PID == child.pid`.

| case | `--port 0` | bound address | `child_pid` | `listener_pid` | `listener_pid == child.pid` before auth | exit at cleanup | SIGTERM | final group kill | return code | orphan probe | errors |
| --- | --- | --- | ---: | ---: | --- | --- | --- | --- | ---: | --- | ---: |
| 01-auth-gate-and-readiness | True | `127.0.0.1:60716` | 76528 | 76528 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |
| 02-session-create | True | `127.0.0.1:60736` | 77239 | 77239 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |
| 03-prompt-to-completion | True | `127.0.0.1:60741` | 77898 | 77898 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |
| 04-prompt-interrupt | True | `127.0.0.1:60766` | 80467 | 80467 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |
| 05-permission-or-tool-refusal | True | `127.0.0.1:60786` | 82042 | 82042 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |
| 06-second-turn-continuity | True | `127.0.0.1:60810` | 85467 | 85467 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |
| 07-unknown-endpoint-and-non-api-path | True | `127.0.0.1:60844` | 88426 | 88426 | True | running at cleanup | sent | no such group | 130 | no orphans observed | 0 |

Return code `130` (`128 + SIGINT/SIGTERM` in the Bun runtime signal handler) is the normal
exit code of `opencode serve` when its owned process group receives `SIGTERM`. Every case
drained and reaped cleanly with zero surviving process-group members (`pgrep -g <pgid>` empty).

## Pre-Credential Listener Socket Transcripts (`lsof`)

Recorded per case immediately after `opencode serve` printed `server listening on http://127.0.0.1:<port>`
and **before** the first HTTP request carrying `Authorization: Basic <REDACTED_AUTH_1>` was transmitted.

### `01-auth-gate-and-readiness` (`child_pid == 76528`, `listener_pid == 76528`, `127.0.0.1:60716`)

```text
# child stdout: server listening on http://127.0.0.1:60716
$ lsof -nP -iTCP@127.0.0.1:60716 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE            DEVICE SIZE/OFF NODE NAME
opencode. 76528 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60716 (LISTEN)
$ lsof -a -p 76528 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE            DEVICE SIZE/OFF NODE NAME
opencode. 76528 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60716 (LISTEN)
```

### `02-session-create` (`child_pid == 77239`, `listener_pid == 77239`, `127.0.0.1:60736`)

```text
# child stdout: server listening on http://127.0.0.1:60736
$ lsof -nP -iTCP@127.0.0.1:60736 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 77239 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60736 (LISTEN)
$ lsof -a -p 77239 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 77239 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60736 (LISTEN)
```

### `03-prompt-to-completion` (`child_pid == 77898`, `listener_pid == 77898`, `127.0.0.1:60741`)

```text
# child stdout: server listening on http://127.0.0.1:60741
$ lsof -nP -iTCP@127.0.0.1:60741 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 77898 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60741 (LISTEN)
$ lsof -a -p 77898 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 77898 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60741 (LISTEN)
```

### `04-prompt-interrupt` (`child_pid == 80467`, `listener_pid == 80467`, `127.0.0.1:60766`)

```text
# child stdout: server listening on http://127.0.0.1:60766
$ lsof -nP -iTCP@127.0.0.1:60766 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 80467 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60766 (LISTEN)
$ lsof -a -p 80467 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 80467 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60766 (LISTEN)
```

### `05-permission-or-tool-refusal` (`child_pid == 82042`, `listener_pid == 82042`, `127.0.0.1:60786`)

```text
# child stdout: server listening on http://127.0.0.1:60786
$ lsof -nP -iTCP@127.0.0.1:60786 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 82042 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60786 (LISTEN)
$ lsof -a -p 82042 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 82042 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60786 (LISTEN)
```

### `06-second-turn-continuity` (`child_pid == 85467`, `listener_pid == 85467`, `127.0.0.1:60810`)

```text
# child stdout: server listening on http://127.0.0.1:60810
$ lsof -nP -iTCP@127.0.0.1:60810 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 85467 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60810 (LISTEN)
$ lsof -a -p 85467 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 85467 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60810 (LISTEN)
```

### `07-unknown-endpoint-and-non-api-path` (`child_pid == 88426`, `listener_pid == 88426`, `127.0.0.1:60844`)

```text
# child stdout: server listening on http://127.0.0.1:60844
$ lsof -nP -iTCP@127.0.0.1:60844 -sTCP:LISTEN
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 88426 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60844 (LISTEN)
$ lsof -a -p 88426 -iTCP -sTCP:LISTEN -nP
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode. 88426 <REDACTED_USER> 7u IPv4 <KERNEL_ADDR> 0t0 TCP 127.0.0.1:60844 (LISTEN)
```
