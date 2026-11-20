# Claude Code 2.1.318 `stream-json` over stdio: exact-build capture

Bounded evidence of the `2.1.318 (Claude Code)` bidirectional `stream-json` stdio surface
for one build, one host, and one date. It is input for the Claude Code `stream-json`
controller client (`crowprims-controllers`). It is not a compatibility claim,
a qualification, or controller code.

| Item | Value |
| --- | --- |
| Build | `2.1.318 (Claude Code)`, executable sha256 `677a2ea7bf576cedd20e191d973914ed8a41796f53a63b1923381ddc4d5b5e7d` |
| Platform | macOS 26.7.1, arm64 |
| Invocation | `claude -p --input-format stream-json --output-format stream-json --verbose --model haiku --safe-mode --setting-sources "" --settings '{"hooks":{},"mcpServers":{}}' --strict-mcp-config --mcp-config '{"mcpServers":{}}' --disable-slash-commands --no-chrome --no-session-persistence --permission-mode manual --permission-prompts host --permission-prompt-tool stdio [--replay-user-messages]` |
| Captured | `2026-11-06T20:18:33Z`, seven cases, one owned child per case |
| Qualification | unqualified |

## Files

- [`profile.json`](profile.json): build, invocation, isolation verification (`system/init`
  proof and host managed-policy check), observed `stream-json` dialect, and continuity.
- [`captures/<case>/wire.ndjson`](captures/): sanitized frames in chronological order, plus
  `captures/<case>/provenance.json`.
- [`correlation.md`](correlation.md): per-frame correlation through `command_uuid`,
  echoed `user.uuid` (`isReplay: true`), `user_message_uuid`, `session_id`, `message.id`,
  and `request_id`.
- [`process-evidence.md`](process-evidence.md): per-case `system/init` isolation check,
  `~/.claude/projects` non-modification check, process teardown, and orphan probe results.
- [`schema-validation.md`](schema-validation.md): envelope validation across all captured frames.
- [`capability-matrix.md`](capability-matrix.md): `observed` only where a capture exists;
  unexercised and unsupported rows marked explicitly.

## How it was captured

Each case spawned its own `claude` child on `stdio` in its own session and process group,
with a fresh empty temporary working directory and explicit CLI isolation flags
(`--safe-mode`, `--setting-sources ""`, `--settings '{"hooks":{},"mcpServers":{}}'`,
`--strict-mcp-config`, `--mcp-config '{"mcpServers":{}}'`, `--disable-slash-commands`,
`--no-chrome`, `--no-session-persistence`, `--permission-mode manual`,
`--permission-prompts host`, `--permission-prompt-tool stdio`). Every `system/init` frame
was checked to verify `mcp_servers == []`, `skills == []`, `slash_commands == []`, and only
compiled-in `builtin` plugins, and `~/.claude/projects` was checked before and after the
run to confirm zero session files were written.

## Sanitized, transformed evidence

- UUIDs (`session_id`, `uuid`, `command_uuid`, `user_message_uuid`, `request_id`), API
  message/tool IDs (`msg_*`, `toolu_*`), thinking signatures, and temporary paths are
  replaced by bijective placeholders (`<ID_n>`, `<SIGNATURE_n>`, `<PATH_n>`) shared across
  all seven cases.
- Account cost, rate-limit, and credential-expiry fields (`total_cost_usd`, `costUSD`,
  `utilization`, `resetsAt`, `overageResetsAt`, `credential_expires_at`) are replaced by
  typed placeholders.
