# Capability matrix stub: codex-cli 0.163.0, app-server over stdio

`observed` means a capture file exists for that operation on this build, host and date. It is not a
compatibility or qualification claim. Every other row is `unexercised`.

| operation | status | capture |
| --- | --- | --- |
| initialize / initialized | observed | `captures/initialize/` |
| thread/start | observed | `captures/thread-start/` |
| turn/start to completion | observed | `captures/turn-complete/` |
| turn/interrupt mid-turn (terminal status `interrupted`) | observed | `captures/turn-interrupt/` |
| second turn on the same thread | observed | `captures/second-turn/` |
| stdin EOF mid-turn (child exits; bounded observation) | observed | `captures/stdin-eof/` |
| unknown method error | observed | `captures/unknown-method/` |
| malformed client frame | observed | `captures/malformed-frame/` |
| queue/defer of input while a turn runs | unexercised | - |
| restart recovery | unexercised | - |
| live UI attachment | unexercised | - |
| unix socket transport | unexercised | - |
| thread/resume | unexercised | - |
| turn-state query | unexercised | - |
| server-initiated approval requests | unexercised (approval policy `never`) | - |
