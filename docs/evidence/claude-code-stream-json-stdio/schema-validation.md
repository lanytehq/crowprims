# Envelope and schema validation

Claude Code's `stream-json` stdio surface is not JSON-RPC 2.0 and does not publish a
standalone JSON Schema file in the binary; every frame is a newline-delimited JSON object
discriminated by top-level `"type"` (and optional `"subtype"` / `"state"`).

All private raw frames across the seven cases were validated against structural envelope
rules before value sanitization:

| direction | type / subtype | count | structural check |
| --- | --- | ---: | --- |
| `c2s` | `control_request` (`-`) | 2 | valid typed JSON envelope |
| `c2s` | `control_response` (`-`) | 1 | valid typed JSON envelope |
| `c2s` | `non-json` (`-`) | 1 | expected negative input (`{not valid json`) |
| `c2s` | `user` (`-`) | 7 | valid typed JSON envelope |
| `s2c` | `assistant` (`-`) | 8 | valid typed JSON envelope |
| `s2c` | `command_lifecycle` (`cancelled`) | 1 | valid typed JSON envelope |
| `s2c` | `command_lifecycle` (`completed`) | 6 | valid typed JSON envelope |
| `s2c` | `command_lifecycle` (`queued`) | 7 | valid typed JSON envelope |
| `s2c` | `command_lifecycle` (`started`) | 7 | valid typed JSON envelope |
| `s2c` | `control_request` (`-`) | 1 | valid typed JSON envelope |
| `s2c` | `control_response` (`-`) | 3 | valid typed JSON envelope |
| `s2c` | `rate_limit_event` (`-`) | 5 | valid typed JSON envelope |
| `s2c` | `result` (`error_during_execution`) | 1 | valid typed JSON envelope |
| `s2c` | `result` (`success`) | 6 | valid typed JSON envelope |
| `s2c` | `stream_event` (`-`) | 5 | valid typed JSON envelope |
| `s2c` | `system` (`init`) | 7 | valid typed JSON envelope |
| `s2c` | `system` (`status`) | 1 | valid typed JSON envelope |
| `s2c` | `system` (`thinking_tokens`) | 2 | valid typed JSON envelope |
| `s2c` | `user` (`-`) | 8 | valid typed JSON envelope |

Total wire frames checked: **79** (78 valid JSON envelopes,
1 deliberate non-JSON negative input in `05-unknown-control-request-and-malformed-frame`).
