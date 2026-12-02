import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  InMemoryIngestionMockServer,
  runIngestionConformanceSuite,
  type IngestionConformanceBackend,
} from "@mnevie/ingestion-client/testing";
import {
  INGESTION_SCOPES,
  type MessageCreatedEvent,
} from "@mnevie/ingestion-protocol";
import {
  OAuthAuthError,
  OAuthPkceTokenProvider,
  PersonalTokenProvider,
} from "../auth/index.js";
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
  createNoopUpdaterAdapter,
  verifyUpdateCandidate,
} from "../platform/index.js";
import { ConnectorLifecycleRuntime } from "../runtime/index.js";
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

  // 6-10. Full M4.3 lifecycle conformance over real HTTP loopback (spool, policy/filter,
  // heartbeats, command inbox purge/stop/config_changed, and 403/401/426 error reactions).
  const lifecycleServer = new InMemoryIngestionMockServer();
  const httpServer = await lifecycleServer.startHttpServer();
  const lifecycleDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-ck-lifecycle-conf-"));
  try {
    let nowMs = 1_700_000_000_000;
    const makeMessage = (
      id: string,
      chatId: string,
      text: string,
      occurredAtMs = nowMs,
    ): MessageCreatedEvent => ({
      sourceEventId: id,
      kind: "message.created",
      occurredAt: new Date(occurredAtMs).toISOString(),
      mode: "live",
      conversation: { externalId: chatId, type: "direct", title: "Test Chat" },
      direction: "inbound",
      sender: {
        externalId: "sender_1",
        displayName: "Pat",
        identifiers: [{ type: "phone_e164", value: "+15550001001" }],
      },
      message: { transport: "imessage", contentType: "text", text },
    });

    const instId = "inst_lifecycle_conf_1";
    const tok1 = "conformance_tok_1";
    lifecycleServer.seedInstallation({
      installationId: instId,
      provider: "imessage",
      captureEnabled: true,
      generation: 1,
      minClientVersion: clientVersion,
      revoked: false,
      tenantDeleted: false,
      filterMode: "opt_out",
      excludedConversationIds: ["chat_excluded"],
      attachmentsEnabledConversationIds: [],
      status: "connected",
    });
    lifecycleServer.seedToken({
      token: tok1,
      installationId: instId,
      generation: 1,
      scopes: [...INGESTION_SCOPES],
    });

    const secStore1 = createInMemorySecretStore();
    const store1 = await openEncryptedDatabase({
      dbPath: path.join(lifecycleDir, "c1.db"),
      secretStore: secStore1,
      now: () => nowMs,
    });
    const tokenProvider1 = new PersonalTokenProvider({
      token: tok1,
      secretStore: secStore1,
      requireMneviePrefix: false,
    });
    const runtime1 = new ConnectorLifecycleRuntime({
      appId: "com.mnevie.conformance",
      clientVersion,
      baseUrl: httpServer.url,
      store: store1,
      tokenProvider: tokenProvider1,
      updater: createNoopUpdaterAdapter(),
      now: () => nowMs,
      random: () => 0,
      baseBackoffMs: 100,
    });

    // 6. ETag policy sync & excluded-chat local stripping (D13/T09).
    const p1 = await runtime1.syncPolicyNow();
    assert.equal(p1.notModified, false);
    const p2 = await runtime1.syncPolicyNow();
    assert.equal(p2.notModified, true);

    const droppedExcluded = runtime1.enqueueEvent(
      makeMessage("evt_excl_msg", "chat_excluded", "secret body"),
    );
    assert.deepEqual(droppedExcluded, { accepted: false, reason: "conversation_excluded" });

    const allowedExcludedUpsert = runtime1.enqueueEvent({
      sourceEventId: "evt_excl_conv",
      kind: "conversation.upserted",
      occurredAt: new Date(nowMs).toISOString(),
      mode: "live",
      conversation: { externalId: "chat_excluded", type: "group", title: "Private Group" },
      excluded: false,
      rosterComplete: true,
      members: [
        {
          externalId: "m_1",
          identifiers: [{ type: "phone_e164", value: "+15550001002" }],
        },
      ],
    });
    assert.equal(allowedExcludedUpsert.accepted, true);
    if (allowedExcludedUpsert.accepted) {
      const storedRow = store1.peekHeadSpoolEvents(10)[0]!;
      const parsedPayload = JSON.parse(storedRow.payloadJson) as Record<string, unknown>;
      assert.equal(parsedPayload.excluded, true);
      assert.equal(parsedPayload.members, undefined);
      assert.equal(parsedPayload.rosterComplete, undefined);
    }

    // 7. 7-day spool eviction + 429 Retry-After + FIFO drain + heartbeat telemetry.
    store1.enqueueSpoolEvent({
      sourceEventId: "evt_expired_7d",
      kind: "message.created",
      payloadJson: JSON.stringify(makeMessage("evt_expired_7d", "chat_ok", "old")),
      enqueuedAtMs: nowMs - (7 * 86_400 * 1000 + 1_000),
    });
    runtime1.enqueueEvent(makeMessage("evt_ok_1", "chat_ok", "hello 1"));
    lifecycleServer.setRateLimit(2);
    const rateLimitedDrain = await runtime1.drainNow();
    assert.equal(rateLimitedDrain.blockedBy, "rate_limited");
    assert.equal(store1.getSpoolMetrics(nowMs).unrecoverableGap, true);

    nowMs += 3_000;
    lifecycleServer.setRateLimit(null);
    const okDrain = await runtime1.drainNow();
    assert.equal(okDrain.blockedBy, "empty");
    assert.equal(okDrain.drained, 2);

    const hb = await runtime1.sendHeartbeatNow();
    assert.ok(hb);
    assert.equal(store1.getSpoolMetrics(nowMs).unrecoverableGap, false);

    // 8. 409 event_conflict quarantines offending item without halting FIFO queue.
    const seedConflictRes = await lifecycleServer.handleRequest(
      new Request(`${httpServer.url}/ingest/events`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tok1}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          schemaVersion: "2.0",
          events: [makeMessage("evt_conflict_1", "chat_ok", "version A")],
        }),
      }),
    );
    assert.equal(seedConflictRes.status, 202);
    runtime1.enqueueEvent(makeMessage("evt_conflict_1", "chat_ok", "version B"));
    runtime1.enqueueEvent(makeMessage("evt_after_conflict", "chat_ok", "valid after"));
    const conflictDrain = await runtime1.drainNow();
    assert.equal(conflictDrain.quarantined, 1);
    assert.equal(conflictDrain.drained, 1);

    // 9. Leased pull commands (stop, config_changed, purge) + complete local wipe.
    lifecycleServer.enqueueCommand(instId, "stop");
    const stopCmds = await runtime1.pollCommandsNow();
    assert.equal(stopCmds[0]?.command, "stop");
    assert.equal(runtime1.getStatus(), "paused");

    lifecycleServer.enqueueCommand(instId, "purge");
    const purgeCmds = await runtime1.pollCommandsNow();
    assert.equal(purgeCmds[0]?.command, "purge");
    assert.equal(purgeCmds[0]?.ackSent, true);
    assert.equal(runtime1.isWiped(), true);
    assert.equal(fs.existsSync(path.join(lifecycleDir, "c1.db")), false);
    assert.equal(
      lifecycleServer.getCommands(instId).find((c) => c.command === "purge")?.status,
      "completed",
    );

    // 10. 426 connector_too_old pauses without wiping + 403 stale_generation triggers takeover wipe.
    const inst2 = "inst_lifecycle_conf_2";
    const tok2 = "conformance_tok_2";
    lifecycleServer.seedInstallation({
      installationId: inst2,
      provider: "imessage",
      captureEnabled: true,
      generation: 1,
      minClientVersion: "0.9.0",
      revoked: false,
      tenantDeleted: false,
      filterMode: "opt_out",
      excludedConversationIds: [],
      attachmentsEnabledConversationIds: [],
      status: "connected",
    });
    lifecycleServer.seedToken({
      token: tok2,
      installationId: inst2,
      generation: 1,
      scopes: [...INGESTION_SCOPES],
    });
    const secStore2 = createInMemorySecretStore();
    const store2 = await openEncryptedDatabase({
      dbPath: path.join(lifecycleDir, "c2.db"),
      secretStore: secStore2,
      now: () => nowMs,
    });
    const runtime2 = new ConnectorLifecycleRuntime({
      appId: "com.mnevie.conformance",
      clientVersion: "0.1.0",
      baseUrl: httpServer.url,
      store: store2,
      tokenProvider: new PersonalTokenProvider({
        token: tok2,
        secretStore: secStore2,
        requireMneviePrefix: false,
      }),
      updater: createNoopUpdaterAdapter(),
      now: () => nowMs,
    });
    runtime2.enqueueEvent(makeMessage("evt_keep_on_426", "chat_ok", "keep"));
    await runtime2.syncPolicyNow();
    assert.equal(runtime2.updateGate.isIngestionPaused(), true);
    assert.equal(runtime2.isWiped(), false);
    assert.equal(store2.getSpoolStats().count, 1);

    lifecycleServer.setMinClientVersion(inst2, "0.1.0");
    lifecycleServer.advanceGeneration(inst2);
    await runtime2.sendHeartbeatNow();
    assert.equal(runtime2.isWiped(), true);
    assert.equal(runtime2.getStatus(), "takeover_displaced");
    assert.equal(fs.existsSync(path.join(lifecycleDir, "c2.db")), false);
  } finally {
    await httpServer.close();
    fs.rmSync(lifecycleDir, { recursive: true, force: true });
  }
}
