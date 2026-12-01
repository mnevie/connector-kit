import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { app } from "electron";
import { INGESTION_SCHEMA_VERSION } from "@mnevie/ingestion-protocol";
import {
  ElectronSafeStorageSecretStore,
  SecretStoreUnavailableError,
  createDirectoryAppPaths,
  createElectronPlatformAdapters,
  createInMemorySecretStore,
  getPlatformKind,
} from "./platform/index.js";
import { EncryptedConnectorStore, EncryptedDatabaseError } from "./storage/index.js";

async function runElectronSmokeChecks(): Promise<{
  ok: true;
  app: string;
  platform: string;
  electron: string | undefined;
  protocolVersion: string;
  safeStorageAvailable: boolean;
  safeStorageChecked: boolean;
  sqliteEncryptedOk: boolean;
  sqliteWrongKeyRejected: boolean;
}> {
  const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-electron-smoke-"));
  try {
    const adapters = createElectronPlatformAdapters({
      appSubdir: "mnevie-smoke",
      clientVersion: "0.1.0",
    });

    const paths = createDirectoryAppPaths(tempDir);
    const osSecretStore = new ElectronSafeStorageSecretStore({
      secretsDir: paths.secretsDir,
    });

    let safeStorageAvailable = false;
    try {
      await osSecretStore.setSecret("smoke_key", "smoke_value_1");
      const readBack = await osSecretStore.getSecret("smoke_key");
      assert.equal(readBack, "smoke_value_1");
      await osSecretStore.clearAll();
      safeStorageAvailable = true;
    } catch (err) {
      if (!(err instanceof SecretStoreUnavailableError)) {
        throw err;
      }
      safeStorageAvailable = false;
    }

    const dbSecretStore = createInMemorySecretStore();
    const store = await EncryptedConnectorStore.open({
      dbPath: paths.dbPath,
      secretStore: dbSecretStore,
    });
    store.enqueueSpoolEvent({
      sourceEventId: "evt_electron_smoke_1",
      kind: "message.created",
      payloadJson: JSON.stringify({ smoke: true }),
    });
    assert.equal(store.getSpoolStats().count, 1);
    store.close();

    const wrongKeyStore = createInMemorySecretStore({
      sqlite_dek_v1: "ee".repeat(32),
    });
    let wrongKeyRejected = false;
    try {
      await EncryptedConnectorStore.open({
        dbPath: paths.dbPath,
        secretStore: wrongKeyStore,
      });
    } catch (err) {
      if (err instanceof EncryptedDatabaseError && err.sqliteCode === "SQLITE_NOTADB") {
        wrongKeyRejected = true;
      } else {
        throw err;
      }
    }
    assert.equal(wrongKeyRejected, true, "Expected wrong SQLite key to fail closed with SQLITE_NOTADB");

    const reopened = await EncryptedConnectorStore.open({
      dbPath: paths.dbPath,
      secretStore: dbSecretStore,
    });
    assert.equal(reopened.getSpoolStats().count, 1);
    await reopened.wipeLocalState();
    assert.equal(fs.existsSync(paths.dbPath), false);

    return {
      ok: true,
      app: "@mnevie/connector-kit",
      platform: adapters.info.platform || getPlatformKind(),
      electron: process.versions.electron,
      protocolVersion: INGESTION_SCHEMA_VERSION,
      safeStorageAvailable,
      safeStorageChecked: true,
      sqliteEncryptedOk: true,
      sqliteWrongKeyRejected: wrongKeyRejected,
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

if (process.env.MNEVIE_ELECTRON_SMOKE === "1") {
  const timeout = setTimeout(() => {
    console.error("Electron smoke timed out waiting for app.whenReady() / checks");
    app.exit(1);
  }, 20_000);

  void app
    .whenReady()
    .then(() => runElectronSmokeChecks())
    .then((summary) => {
      clearTimeout(timeout);
      console.log(JSON.stringify(summary));
      app.exit(0);
    })
    .catch((err) => {
      clearTimeout(timeout);
      console.error("Electron smoke failed:", err);
      app.exit(1);
    });
}
