import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { app } from "electron";
import { INGESTION_SCHEMA_VERSION } from "@mnevie/ingestion-protocol";
import {
  ElectronSafeStorageSecretStore,
  SecretStoreUnavailableError,
  acquireSingleInstanceLock,
  configureElectronUserDataPath,
  createDirectoryAppPaths,
  createElectronPlatformAdapters,
  createInMemorySecretStore,
  getPlatformKind,
} from "./platform/index.js";
import { EncryptedConnectorStore, EncryptedDatabaseError } from "./storage/index.js";

async function exerciseSafeStorageAndEncryptedDbWipe(baseDir: string): Promise<{
  safeStorageAvailable: boolean;
  wrongKeyRejected: boolean;
}> {
  const paths = createDirectoryAppPaths(baseDir);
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

  const dbSecretStore = safeStorageAvailable ? osSecretStore : createInMemorySecretStore();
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
  assert.equal(fs.existsSync(`${paths.dbPath}-wal`), false);
  assert.equal(fs.existsSync(`${paths.dbPath}-shm`), false);

  return { safeStorageAvailable, wrongKeyRejected };
}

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
      userDataDir: process.env.MNEVIE_SMOKE_USER_DATA_DIR,
      clientVersion: "0.1.0",
    });

    const { safeStorageAvailable, wrongKeyRejected } =
      await exerciseSafeStorageAndEncryptedDbWipe(tempDir);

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

async function runMultiInstanceElectronSmoke(): Promise<void> {
  const userDataDir = process.env.MNEVIE_SMOKE_USER_DATA_DIR;
  if (!userDataDir) {
    throw new Error("MNEVIE_SMOKE_USER_DATA_DIR is required for multi-instance Electron smoke.");
  }

  configureElectronUserDataPath(userDataDir, app);

  let resolveSecondInstance!: () => void;
  const secondInstanceSeen = new Promise<void>((resolve) => {
    resolveSecondInstance = resolve;
  });

  let resolveQuitCommand!: () => void;
  const quitCommandReceived = new Promise<void>((resolve) => {
    resolveQuitCommand = resolve;
  });

  const quitSignalPath = path.join(userDataDir, "quit.signal");
  const quitPoll = setInterval(() => {
    if (fs.existsSync(quitSignalPath)) {
      clearInterval(quitPoll);
      resolveQuitCommand();
    }
  }, 25);
  quitPoll.unref?.();

  const lock = acquireSingleInstanceLock(() => {
    console.log(JSON.stringify({ event: "second_instance_received" }));
    resolveSecondInstance();
  }, app);

  if (!lock.acquired) {
    console.log(JSON.stringify({ event: "secondary_rejected", acquired: false }));
    app.exit(0);
    setTimeout(() => process.exit(0), 200).unref?.();
    return;
  }

  const timeout = setTimeout(() => {
    clearInterval(quitPoll);
    console.error("Multi-instance Electron smoke timed out waiting for second-instance/quit");
    lock.release();
    app.exit(1);
  }, 25_000);

  try {
    await app.whenReady();
    console.log(JSON.stringify({ event: "primary_ready", acquired: true }));
    await secondInstanceSeen;
    await quitCommandReceived;
    clearInterval(quitPoll);

    const smokeProfileDir = path.join(userDataDir, "smoke-wipe-check");
    fs.mkdirSync(smokeProfileDir, { recursive: true, mode: 0o700 });
    const { safeStorageAvailable, wrongKeyRejected } =
      await exerciseSafeStorageAndEncryptedDbWipe(smokeProfileDir);

    console.log(
      JSON.stringify({
        event: "primary_wiped_and_exiting",
        safeStorageAvailable,
        sqliteWrongKeyRejected: wrongKeyRejected,
        wipedOk: true,
      }),
    );
    clearTimeout(timeout);
    lock.release();
    app.exit(0);
  } catch (err) {
    clearTimeout(timeout);
    lock.release();
    console.error("Multi-instance Electron smoke failed:", err);
    app.exit(1);
  }
}

if (process.env.MNEVIE_ELECTRON_MULTI_INSTANCE === "1") {
  void runMultiInstanceElectronSmoke();
} else if (process.env.MNEVIE_ELECTRON_SMOKE === "1") {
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
