# Reference Sample Connector

Minimal runnable reference connector built on `@mnevie/connector-kit`.

## Features Demonstrated
- Single-instance lock (`acquireSingleInstanceLock`) acquired before opening local SQLite storage
- Encrypted ChaCha20 SQLite store (`EncryptedConnectorStore`) keyed by OS `safeStorage` (or in-memory secret store in headless mode)
- `ConnectorLifecycleRuntime` wiring:
  - 7-day / byte-capped offline outbound spool and strict FIFO drainer
  - `ETag` / `304` policy polling and local excluded-chat pre-filtering
  - Status heartbeats (`PUT /v1/connector/installation/status`)
  - Leased pull-command inbox polling (`stop`, `config_changed`, `disconnect`, `purge`, `takeover`)
  - Central `401` / `403` / `426` error reactions and complete local wipe

## Run Locally

```bash
pnpm run build
pnpm run sample:electron -- --smoke-mode --user-data-dir=./.data/sample-profile
# Or via the Node launcher:
node examples/reference-connector/run.mjs --smoke-mode --in-memory-secrets --user-data-dir=./.data/sample-profile
```
