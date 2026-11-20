# crowprims/controllers/v0/packet-v1 — Frozen Input Packet

`packet-v1` freezes the `controllers/v0` schemas, sterile fixtures, semantic
manifest (`controllers/v0-semantics` `0.1.0`), dialect pins, and test-driver
seam so downstream adapter implementations and external wire exercisers build against one
verified baseline.

## Contents

- [`PACKET-MANIFEST.json`](PACKET-MANIFEST.json): SHA-256 manifest of all 8
  `controllers/v0` schemas, conforming and negative schema fixtures,
  `expected.json` mappings, semantic fixtures (`SEM-C01`..`SEM-C10`),
  dialect pins, and the normative `crates/crowprims-controllers/docs/*.md`
  specifications.
- [`dialect-pins/codex-app-server-stdio-0.163.0.json`](dialect-pins/codex-app-server-stdio-0.163.0.json):
  Pinned `codex-cli 0.163.0` owned-child `stdio://` NDJSON dialect.
- [`dialect-pins/codex-app-server-uds-0.166.0.json`](dialect-pins/codex-app-server-uds-0.166.0.json):
  Pinned `codex-cli 0.166.0` `unix://` RFC 6455 WebSocket-over-UDS dialect
  with `experimentalApi: true` queue operations and `remoteControl/status/read`
  gate.
- [`dialect-pins/grok-acp-v1-schema-1.26.0.json`](dialect-pins/grok-acp-v1-schema-1.26.0.json):
  Pinned Grok ACP v1 (`acp-schema-v1.26.0`) callback dialect.
- [`dialect-pins/opencode-http-v2-2.2.5.json`](dialect-pins/opencode-http-v2-2.2.5.json):
  Pinned `opencode v2.2.5` owned-child loopback HTTP `/api/*` + `/api/event` SSE dialect.
- [`dialect-pins/claude-stream-json-2.1.318.json`](dialect-pins/claude-stream-json-2.1.318.json):
  Pinned `2.1.318 (Claude Code)` owned-child `stdio://` `stream-json` NDJSON dialect.
- Contract and driver-seam documentation:
  [`crates/crowprims-controllers/docs/`](../../../../../crates/crowprims-controllers/docs/).
