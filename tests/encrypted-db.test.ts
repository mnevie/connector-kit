import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import Database from "better-sqlite3-multiple-ciphers";
import { describe, expect, it } from "vitest";
import { createInMemorySecretStore } from "../src/platform/index.js";
import {
  EncryptedConnectorStore,
  EncryptedDatabaseError,
  SQLITE_DEK_SECRET_KEY,
  openEncryptedDatabase,
} from "../src/storage/index.js";

describe("EncryptedConnectorStore (better-sqlite3-multiple-ciphers)", () => {
  it("creates encrypted chacha20 DB, runs migrations, supports all 6 tables, and wipes cleanly", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-db-test-"));
    try {
      const dbPath = path.join(tempDir, "connector.db");
      const secretStore = createInMemorySecretStore();
      let nowMs = 1_700_000_000_000;

      const store = await openEncryptedDatabase({
        dbPath,
        secretStore,
        now: () => nowMs,
      });

      expect(await secretStore.getSecret(SQLITE_DEK_SECRET_KEY)).toMatch(/^[0-9a-f]{64}$/);
      expect(store.listSchemaMigrations()).toHaveLength(2);
      expect(store.listTables()).toEqual(
        expect.arrayContaining([
          "schema_migrations",
          "outbound_spool",
          "spool_telemetry",
          "sync_cursors",
          "policy_cache",
          "installation_metadata",
          "quarantined_events",
          "provider_state_kv",
        ]),
      );

      // 1. Outbound spool CRUD
      const seq1 = store.enqueueSpoolEvent({
        sourceEventId: "evt_1",
        kind: "message.created",
        payloadJson: JSON.stringify({ text: "hello" }),
      });
      const seq1Dup = store.enqueueSpoolEvent({
        sourceEventId: "evt_1",
        kind: "message.created",
        payloadJson: JSON.stringify({ text: "hello" }),
      });
      expect(seq1Dup).toBe(seq1);
      expect(store.getSpoolStats().count).toBe(1);
      store.markSpoolAttemptFailed(seq1, nowMs + 5_000, "rate_limited");
      expect(store.peekReadySpoolEvents(10, nowMs)).toHaveLength(0);
      expect(store.peekReadySpoolEvents(10, nowMs + 5_000)).toHaveLength(1);
      expect(store.deleteSpoolEvents([seq1])).toBe(1);

      // 2. Sync cursors
      store.setSyncCursor("chat_1", JSON.stringify({ rowid: 42 }));
      expect(store.getSyncCursor("chat_1")?.cursorJson).toBe('{"rowid":42}');

      // 3. Policy cache
      store.setPolicyCache('"etag-v1"', {
        installationId: "inst_1",
        provider: "imessage",
        captureEnabled: true,
        generation: 2,
        minClientVersion: "0.1.0",
        syncFrom: null,
        lateArrivalThresholdSec: 21600,
        filterMode: "opt_out",
        excludedConversationIds: ["chat_excluded"],
        attachmentsEnabledConversationIds: [],
        limits: {
          maxEventsPerBatch: 100,
          maxBatchBytes: 1_048_576,
          maxRequestsPerMinute: 60,
          maxAttachmentBytes: 26_214_400,
        },
      });
      expect(store.getPolicyCache()?.etag).toBe('"etag-v1"');

      // 4. Installation metadata
      store.upsertInstallationMetadata({
        installationId: "inst_1",
        generation: 2,
        deviceKey: "dev_1",
        clientId: "mnevie-texting-connector",
        authState: "authenticated",
      });
      expect(store.getInstallationMetadata()?.generation).toBe(2);

      // 5. Quarantined events
      store.quarantineEvent({
        sourceEventId: "evt_bad",
        reasonCode: "event_conflict",
        payloadJson: JSON.stringify({ conflict: true }),
      });
      expect(store.listQuarantinedEvents()).toHaveLength(1);

      // 6. Provider KV
      store.setProviderState("signal", "identity_key", JSON.stringify({ pub: "abc" }));
      expect(store.getProviderState("signal", "identity_key")).toBe('{"pub":"abc"}');
      expect(store.deleteProviderState("signal", "identity_key")).toBe(true);
      expect(store.getProviderState("signal", "identity_key")).toBeNull();

      store.close();

      // Confirm disk file is encrypted (never plaintext SQLite header).
      const rawHeader = fs.readFileSync(dbPath).subarray(0, 15).toString("utf8");
      expect(rawHeader).not.toBe("SQLite format 3");

      // Reopen with same secretStore.
      nowMs += 1_000;
      const reopened = await EncryptedConnectorStore.open({ dbPath, secretStore });
      expect(reopened.getSyncCursor("chat_1")?.cursorJson).toBe('{"rowid":42}');

      // Atomic wipe removes DB, WAL/SHM, SecretStore, and triggers callback.
      let wipeCalled = false;
      const withHook = await (async () => {
        reopened.close();
        return await EncryptedConnectorStore.open({
          dbPath,
          secretStore,
          onWipe: () => {
            wipeCalled = true;
          },
        });
      })();
      await withHook.wipeLocalState();
      expect(wipeCalled).toBe(true);
      expect(fs.existsSync(dbPath)).toBe(false);
      expect(fs.existsSync(`${dbPath}-wal`)).toBe(false);
      expect(fs.existsSync(`${dbPath}-shm`)).toBe(false);
      expect(await secretStore.getSecret(SQLITE_DEK_SECRET_KEY)).toBeNull();
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("fails closed on missing DEK, wrong DEK, plaintext DB, and corrupted pages (F07-T2-04)", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-db-fail-"));
    try {
      const dbPath = path.join(tempDir, "connector.db");
      const secretStore = createInMemorySecretStore();
      const store = await openEncryptedDatabase({ dbPath, secretStore });
      store.enqueueSpoolEvent({
        sourceEventId: "evt_secret",
        kind: "message.created",
        payloadJson: JSON.stringify({ body: "private" }),
      });
      store.close();

      // 1. Missing DEK for existing DB must NOT generate a new key or fall back.
      const missingKeyStore = createInMemorySecretStore();
      await expect(
        openEncryptedDatabase({ dbPath, secretStore: missingKeyStore }),
      ).rejects.toMatchObject({ code: "missing_dek" });
      expect(await missingKeyStore.getSecret(SQLITE_DEK_SECRET_KEY)).toBeNull();

      // 2. Wrong DEK must fail closed with SQLITE_NOTADB.
      const wrongKeyStore = createInMemorySecretStore({
        [SQLITE_DEK_SECRET_KEY]: "aa".repeat(32),
      });
      await expect(
        openEncryptedDatabase({ dbPath, secretStore: wrongKeyStore }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof EncryptedDatabaseError &&
          err.code === "wrong_key_or_corrupt" &&
          err.sqliteCode === "SQLITE_NOTADB",
      );

      // 3. Corrupted DB page must fail closed.
      const corruptBytes = fs.readFileSync(dbPath);
      corruptBytes[200]! ^= 0xff;
      fs.writeFileSync(dbPath, corruptBytes);
      await expect(openEncryptedDatabase({ dbPath, secretStore })).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof EncryptedDatabaseError &&
          err.code === "wrong_key_or_corrupt" &&
          err.sqliteCode === "SQLITE_NOTADB",
      );

      // 4. Plaintext SQLite file must fail closed (never open unencrypted).
      const plainPath = path.join(tempDir, "plain.db");
      const plainDb = new Database(plainPath);
      plainDb.exec("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('plain');");
      plainDb.close();
      const plainKeyStore = createInMemorySecretStore({
        [SQLITE_DEK_SECRET_KEY]: "bb".repeat(32),
      });
      await expect(
        openEncryptedDatabase({ dbPath: plainPath, secretStore: plainKeyStore }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof EncryptedDatabaseError &&
          err.code === "wrong_key_or_corrupt" &&
          err.sqliteCode === "SQLITE_NOTADB",
      );
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
