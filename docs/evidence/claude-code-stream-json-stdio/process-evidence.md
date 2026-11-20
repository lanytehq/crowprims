# Process and isolation evidence

One owned child per case (`2.1.318 (Claude Code)`), started in its own session and process
group with `--safe-mode --setting-sources "" --settings '{"hooks":{},"mcpServers":{}}'
--strict-mcp-config --mcp-config '{"mcpServers":{}}' --disable-slash-commands --no-chrome
--no-session-persistence --permission-mode manual --permission-prompts host
--permission-prompt-tool stdio`. Before and after the capture run, `~/.claude/projects`
was checked to verify zero session files or directories were written.

| case | `system/init` isolated | `~/.claude/projects` untouched | exit at cleanup | SIGTERM | final group kill | return code | orphan probe |
| --- | --- | --- | --- | --- | --- | ---: | --- |
| 01a-first-turn-with-replay-user-messages | True | True | running at cleanup | sent | no such group | 143 | no orphans observed |
| 01b-first-turn-without-replay-user-messages | True | True | running at cleanup | sent | no such group | 143 | no orphans observed |
| 02-second-turn-continuity | True | True | running at cleanup | sent | no such group | 143 | no orphans observed |
| 03-turn-interrupt | True | True | running at cleanup | sent | no such group | 143 | no orphans observed |
| 04-permission-callback-refusal | True | True | running at cleanup | sent | no such group | 143 | no orphans observed |
| 05-unknown-control-request-and-malformed-frame | True | True | natural | not needed | no such group | 1 | no orphans observed |
| 06-stdin-eof-teardown | True | True | natural | not needed | no such group | 0 | no orphans observed |

- `05-unknown-control-request-and-malformed-frame`: after answering the unknown
  `control_request` subtype with `subtype: "error"`, the child received the deliberate
  malformed line `{not valid json`, wrote `Error parsing streaming input line (type=unknown, 15 chars): SyntaxError`
  on stderr, and exited naturally with return code `1`.
- `06-stdin-eof-teardown`: closing `stdin` after `command_lifecycle: completed` caused the
  child to exit naturally with return code `0` and zero surviving processes.
- `--no-session-persistence` verification: `os.listdir("~/.claude/projects")` was snapshotted
  before and after the 7-case capture run (`entry_count_before == 104`,
  `entry_count_after == 104`, sorted-listing SHA-256 before and after equal to
  `27990425641e934a55609f51648de6d7b7f26ca66b4476b463878f4f21881213`, and zero entries
  created for any temporary working directory).
- `--permission-mode manual` wire note (`04-permission-callback-refusal`): when invoked with
  `--permission-mode manual --permission-prompts host --permission-prompt-tool stdio`,
  `2.1.318` still serializes `"permissionMode": "default"` inside the `system/init` frame
  while routing tool permission checks through `control_request` (`subtype: "can_use_tool"`)
  on `stdio` (`analytics_disabled: false` is also reported in `system/init` for built-in
  product telemetry).
