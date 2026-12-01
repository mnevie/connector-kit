# Mnevie Connector Kit

Shared, Windows-ready Electron runtime kit and Universal Ingestion API client lifecycle for Mnevie desktop channel connectors ([mnevie.com](https://mnevie.com)).

## Architecture Role & Untrusted-Client Posture

`mnevie/connector-kit` provides the common foundation used by desktop connectors (`mnevie/whatsapp-connector`, `mnevie/texting-connector`):
- **Single OS platform module (`src/platform/`):** Isolates all OS-specific code (`process.platform` / `os.platform()` banned elsewhere by ESLint).
- **Untrusted-client API posture:** Communicates exclusively over HTTPS with the Mnevie Universal Ingestion API (`https://ingest.mnevie.com/v1`) using `@mnevie/ingestion-protocol` (`schemaVersion: "2.0"`) and `@mnevie/ingestion-client`. Mnevie servers enforce tenant isolation, generation fencing, and filtering policy authoritatively.
- **Channel-neutral:** Contains zero WhatsApp/channel-transport dependencies.

## Platform Support Matrix

| Platform | Status | CI Runner |
|---|---|---|
| macOS 14+ (`arm64` / `x64`) | Supported | `macos-latest` |
| Windows 10 (22H2+) / Windows 11 (`x64`) | Windows-ready from commit 1 | `windows-latest` |

## Local Quickstart

```bash
pnpm install --frozen-lockfile
pnpm run lint
pnpm run typecheck
pnpm run test
pnpm run package:smoke
pnpm run smoke:electron
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) and [SECURITY.md](SECURITY.md).
