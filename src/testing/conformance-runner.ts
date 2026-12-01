import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  InMemoryIngestionMockServer,
  runIngestionConformanceSuite,
  type IngestionConformanceBackend,
} from "@mnevie/ingestion-client/testing";
import { INGESTION_SCOPES } from "@mnevie/ingestion-protocol";
import { OAuthAuthError, OAuthPkceTokenProvider } from "../auth/index.js";
import {
  buildSanitizedDiagnosticsSnapshot,
  hasSevenOrMoreDigits,
  sanitizeErrorCode,
} from "../diagnostics/index.js";
import {
  createConnectorIngestionClient,
  uploadAttachmentMedia,
} from "../index.js";
import {
  createInMemorySecretStore,
  verifyUpdateCandidate,
} from "../platform/index.js";
import {
  EncryptedConnectorStore,
  EncryptedDatabaseError,
  openEncryptedDatabase,
} from "../storage/index.js";

export {
  InMemoryIngestionMockServer,
  runIngestionConformanceSuite,
  type IngestionConformanceBackend,
};
export { createInMemorySecretStore };

export interface ConnectorKitConformanceOptions {
  baseUrl?: string;
  server?: IngestionConformanceBackend;
  fetchImpl?: typeof fetch;
  clientVersion?: string;
}

export async function runConnectorKitConformance(
  options: ConnectorKitConformanceOptions = {},
): Promise<void> {
  const clientVersion = options.clientVersion ?? "0.1.0";
  const server = options.server ?? new InMemoryIngestionMockServer();
  const baseUrl = options.baseUrl ?? "https://ingest.mnevie.test/v1";
  const fetchImpl =
    options.fetchImpl ??
    (server instanceof InMemoryIngestionMockServer
      ? server.createFetchHandler()
      : fetch);

  // 1. Upstream Ingestion API SDK conformance suite.
  await runIngestionConformanceSuite({
    baseUrl,
    server,
    fetchImpl,
  });

  // 2. Encrypted SQLite fail-closed + 6-table schema + atomic wipe conformance.
  const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-ck-conformance-"));
  try {
    const dbPath = path.join(tempDir, "connector.db");
    const secretStore = createInMemorySecretStore();
    const store = await openEncryptedDatabase({ dbPath, secretStore });
    const tables = store.listTables();
    for (const expectedTable of [
      "schema_migrations",
      "outbound_spool",
      "sync_cursors",
      "policy_cache",
      "installation_metadata",
      "quarantined_events",
      "provider_state_kv",
    ]) {
      assert.ok(tables.includes(expectedTable), `Missing table ${expectedTable}`);
    }

    store.enqueueSpoolEvent({
      sourceEventId: "evt_conformance_1",
      kind: "message.created",
      payloadJson: JSON.stringify({ hello: "world" }),
    });
    store.close();

    // Missing DEK for existing encrypted DB must fail closed.
    const emptySecretStore = createInMemorySecretStore();
    await assert.rejects(
      () => EncryptedConnectorStore.open({ dbPath, secretStore: emptySecretStore }),
      (err: unknown) => err instanceof EncryptedDatabaseError && err.code === "missing_dek",
    );

    // Wrong DEK must fail closed with SQLITE_NOTADB.
    const wrongKeyStore = createInMemorySecretStore({
      sqlite_dek_v1: "ff".repeat(32),
    });
    await assert.rejects(
      () => EncryptedConnectorStore.open({ dbPath, secretStore: wrongKeyStore }),
      (err: unknown) =>
        err instanceof EncryptedDatabaseError &&
        err.code === "wrong_key_or_corrupt" &&
        err.sqliteCode === "SQLITE_NOTADB",
    );

    // Reopen with valid key and verify atomic wipe.
    const reopened = await openEncryptedDatabase({ dbPath, secretStore });
    assert.equal(reopened.getSpoolStats().count, 1);
    await reopened.wipeLocalState();
    assert.equal(fs.existsSync(dbPath), false);
    assert.equal(await secretStore.getSecret("sqlite_dek_v1"), null);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  // 3. OAuth PKCE S256 single-flight refresh & takeover mapping conformance.
  const oauthSecretStore = createInMemorySecretStore({
    oauth_credentials_v1: JSON.stringify({
      accessToken: "expired_access",
      refreshToken: "rt_initial",
      expiresAtMs: Date.now() - 10_000,
      scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
      tokenType: "Bearer",
      clientId: "mnevie-test-connector",
      resourceUrl: "https://ingest.mnevie.com/v1",
      deviceKey: "dev_conformance_1",
    }),
  });
  let wipeTriggered = false;
  const provider = new OAuthPkceTokenProvider({
    clientId: "mnevie-test-connector",
    clientVersion,
    deviceKey: "dev_conformance_1",
    secretStore: oauthSecretStore,
    onWipeRequired: () => {
      wipeTriggered = true;
    },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          error: "invalid_grant",
          error_description: "stale_generation_takeover",
        }),
        { status: 400, headers: { "Content-Type": "application/json" } },
      ),
  });
  await assert.rejects(
    () => provider.getAccessToken(),
    (err: unknown) =>
      err instanceof OAuthAuthError &&
      err.reason === "stale_generation_takeover" &&
      err.takeover === true &&
      err.wipeRequired === true,
  );
  assert.equal(wipeTriggered, true);

  // 4. Sanitized diagnostics & updater signature rejection conformance.
  const sanitizedCode = sanitizeErrorCode("ERR_555-123-4567_FAIL");
  assert.equal(hasSevenOrMoreDigits(sanitizedCode), false);
  const snapshot = buildSanitizedDiagnosticsSnapshot({
    appId: "com.mnevie.conformance",
    clientVersion,
    status: "connected",
    error: "token_error_999888777",
    counters: { queuedEvents: 0 },
  });
  assert.equal(hasSevenOrMoreDigits(snapshot.errorCode ?? ""), false);

  const untrusted = verifyUpdateCandidate(
    {
      version: "0.2.0",
      feedUrl: "https://downloads.mnevie.com/releases",
      sha512: "a".repeat(64),
      signatureStatus: "unsigned",
    },
    { currentVersion: clientVersion, expectedPublishers: ["Mnevie Inc."] },
  );
  assert.equal(untrusted.trusted, false);

  // 5. Media upload helper D15 placeholder fallback check.
  const client = createConnectorIngestionClient({
    baseUrl,
    clientVersion,
    getAccessToken: () => "unused_in_placeholder_mode",
    fetchImpl,
  });
  const placeholder = await uploadAttachmentMedia({
    client,
    conversationExternalId: "conv_disabled_attachments",
    kind: "image",
    fileName: "photo.jpg",
    mimeType: "image/jpeg",
    bytes: Buffer.from("jpeg-bytes"),
    policy: {
      installationId: "inst_conformance",
      provider: "whatsapp",
      captureEnabled: true,
      generation: 1,
      minClientVersion: "0.1.0",
      syncFrom: null,
      lateArrivalThresholdSec: 21600,
      filterMode: "opt_out",
      excludedConversationIds: [],
      attachmentsEnabledConversationIds: [],
      limits: {
        maxEventsPerBatch: 100,
        maxBatchBytes: 1_048_576,
        maxRequestsPerMinute: 60,
        maxAttachmentBytes: 26_214_400,
      },
    },
  });
  assert.equal(placeholder.uploaded, false);
  assert.equal(placeholder.mediaRef, undefined);
}
