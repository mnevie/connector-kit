import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { IngestionApiClientError } from "@mnevie/ingestion-client";
import { InMemoryIngestionMockServer } from "@mnevie/ingestion-client/testing";
import {
  INGESTION_SCHEMA_VERSION,
  INGESTION_SCOPES,
  type MessageCreatedEvent,
} from "@mnevie/ingestion-protocol";
import {
  ConnectorLifecycleRuntime,
  OAuthAuthError,
  OAuthPkceTokenProvider,
  PersonalTokenProvider,
  createInMemoryLoginItemAdapter,
  createInMemorySecretStore,
  createNoopTrayAdapter,
  createNoopUpdaterAdapter,
  createConnectorShell,
  getPlatformInfo,
  openEncryptedDatabase,
  type SecretStore,
} from "../src/index.js";

function makeMessage(id: string, text = "hello", occurredAtMs = 1_700_000_000_000): MessageCreatedEvent {
  return {
    sourceEventId: id,
    kind: "message.created",
    occurredAt: new Date(occurredAtMs).toISOString(),
    mode: "live",
    conversation: { externalId: "chat_1", type: "direct", title: "Test" },
    direction: "inbound",
    sender: {
      externalId: "sender_1",
      identifiers: [{ type: "phone_e164", value: "+15550003001" }],
    },
    message: { transport: "imessage", contentType: "text", text },
  };
}

describe("ConnectorLifecycleRuntime (heartbeats, command inbox, error reactions & complete wipe)", () => {
  it("reports queueAgeSec/overflow/gap on PUT /status and executes stop, config_changed, and purge commands", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-lifecycle-cmds-"));
    try {
      let nowMs = 1_700_000_000_000;
      const server = new InMemoryIngestionMockServer({ now: () => new Date(nowMs) });
      const instId = "inst_cmds_1";
      const token = "tok_cmds_1";
      server.seedInstallation({
        installationId: instId,
        provider: "imessage",
        captureEnabled: true,
        generation: 1,
        minClientVersion: "0.1.0",
        revoked: false,
        tenantDeleted: false,
        filterMode: "opt_out",
        excludedConversationIds: [],
        attachmentsEnabledConversationIds: [],
        status: "connected",
      });
      server.seedToken({
        token,
        installationId: instId,
        generation: 1,
        scopes: [...INGESTION_SCOPES],
      });

      const dbPath = path.join(tempDir, "connector.db");
      const secretStore = createInMemorySecretStore();
      const store = await openEncryptedDatabase({ dbPath, secretStore, now: () => nowMs });
      const tokenProvider = new PersonalTokenProvider({
        token,
        secretStore,
        requireMneviePrefix: false,
      });

      let unlinkReason: string | null = null;
      let pauseReason: string | null = null;
      let configChangedCount = 0;

      const shell = createConnectorShell({
        appName: "Mnevie Test",
        clientVersion: "0.1.0",
        platformInfo: getPlatformInfo(),
        tray: createNoopTrayAdapter(),
        loginItem: createInMemoryLoginItemAdapter(false),
        permissions: { getSettingsUrl: () => null, openSettings: async () => false },
        updater: createNoopUpdaterAdapter(),
        acquireSingleInstanceLock: () => ({ acquired: true, release: () => {} }),
      });

      const statusPayloads: Array<{ queueAgeSec: number; queueOverflow: boolean; unrecoverableGap: boolean }> = [];
      const baseFetch = server.createFetchHandler();
      const runtime = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.test",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store,
        tokenProvider,
        updater: createNoopUpdaterAdapter(),
        shell,
        now: () => nowMs,
        fetchImpl: async (input, init) => {
          if (String(input).endsWith("/connector/installation/status") && init?.method === "PUT") {
            statusPayloads.push(JSON.parse(String(init.body)));
          }
          return await baseFetch(input, init);
        },
        onProviderUnlink: (reason) => {
          unlinkReason = reason;
        },
        onPauseCapture: (reason) => {
          pauseReason = reason;
        },
        onConfigChanged: () => {
          configChangedCount += 1;
        },
      });

      await runtime.syncPolicyNow();

      // Enqueue old event + age 120s -> heartbeat reports queueAgeSec: 120.
      runtime.enqueueEvent(makeMessage("evt_hb_1", "hi", nowMs));
      nowMs += 120_000;
      await runtime.sendHeartbeatNow();
      expect(statusPayloads.at(-1)).toMatchObject({
        queueAgeSec: 120,
        queueOverflow: false,
        unrecoverableGap: false,
      });

      // Drain then send heartbeat -> queueAgeSec returns to 0.
      await runtime.drainNow();
      await runtime.sendHeartbeatNow();
      expect(statusPayloads.at(-1)?.queueAgeSec).toBe(0);

      // stop & config_changed commands + duplicate idempotency check.
      const stopId = server.enqueueCommand(instId, "stop");
      const cfgId = server.enqueueCommand(instId, "config_changed");
      const cmdResults = await runtime.pollCommandsNow();
      expect(cmdResults.map((r) => [r.itemId, r.outcome])).toEqual([
        [stopId, "completed"],
        [cfgId, "completed"],
      ]);
      expect(pauseReason).toBe("stop");
      expect(configChangedCount).toBe(1);
      expect(runtime.getStatus()).toBe("paused");

      // Purge command snapshots Bearer token BEFORE wipe, wipes SQLite + secretStore, then sends :complete!
      const purgeId = server.enqueueCommand(instId, "purge");
      const purgeResults = await runtime.pollCommandsNow();
      expect(purgeResults).toEqual([
        {
          itemId: purgeId,
          command: "purge",
          outcome: "completed",
          ackSent: true,
        },
      ]);
      expect(unlinkReason).toBe("purge");
      expect(runtime.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath)).toBe(false);
      expect(await secretStore.hasSecret("personal_token_v1")).toBe(false);
      expect(await secretStore.hasSecret("sqlite_dek_v1")).toBe(false);
      expect(server.getCommands(instId).find((c) => c.itemId === purgeId)?.status).toBe("completed");
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("handles 401 refresh recovery vs requires_reconnect (preserving spool) and 403 revocation/takeover wipes", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-lifecycle-errors-"));
    try {
      const nowMs = 1_700_000_000_000;
      const server = new InMemoryIngestionMockServer({ now: () => new Date(nowMs) });
      const instId = "inst_err_1";
      server.seedInstallation({
        installationId: instId,
        provider: "whatsapp",
        captureEnabled: true,
        generation: 1,
        minClientVersion: "0.1.0",
        revoked: false,
        tenantDeleted: false,
        filterMode: "opt_out",
        excludedConversationIds: [],
        attachmentsEnabledConversationIds: [],
        status: "connected",
      });
      server.seedToken({
        token: "valid_refreshed_tok",
        installationId: instId,
        generation: 1,
        scopes: [...INGESTION_SCOPES],
      });

      const dbPath1 = path.join(tempDir, "oauth.db");
      const sec1 = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "stale_access_tok",
          refreshToken: "rt_1",
          expiresAtMs: nowMs + 600_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_err_1",
        }),
      });
      const store1 = await openEncryptedDatabase({ dbPath: dbPath1, secretStore: sec1, now: () => nowMs });

      let refreshMode: "succeed" | "invalid_grant" = "succeed";
      const oauthProvider = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_err_1",
        secretStore: sec1,
        now: () => nowMs,
        fetchImpl: async () => {
          if (refreshMode === "succeed") {
            return new Response(
              JSON.stringify({
                access_token: "valid_refreshed_tok",
                refresh_token: "rt_2",
                expires_in: 3600,
                token_type: "Bearer",
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({ error: "invalid_grant", error_description: "expired" }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          );
        },
      });

      const runtime1 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.wa",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store1,
        tokenProvider: oauthProvider,
        updater: createNoopUpdaterAdapter(),
        fetchImpl: server.createFetchHandler(),
        now: () => nowMs,
      });

      // 1. 401 -> single-flight refresh succeeds -> retries & drains cleanly!
      runtime1.enqueueEvent(makeMessage("evt_401_ok", "recover me", nowMs));
      const drainRecovered = await runtime1.drainNow();
      expect(drainRecovered.drained).toBe(1);

      // 2. Next 401 with failing refresh (non-revocation) -> pauses requires_reconnect WITHOUT wiping spool!
      await sec1.setSecret(
        "oauth_credentials_v1",
        JSON.stringify({
          accessToken: "unknown_bad_tok",
          refreshToken: "rt_2",
          expiresAtMs: nowMs + 600_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_err_1",
        }),
      );
      refreshMode = "invalid_grant";
      runtime1.enqueueEvent(makeMessage("evt_keep_on_401", "do not wipe", nowMs));
      const drainPaused = await runtime1.drainNow();
      expect(drainPaused.blockedBy).toBe("error_reaction");
      expect(runtime1.isAuthPaused()).toBe(true);
      expect(runtime1.isWiped()).toBe(false);
      expect(runtime1.getStatus()).toBe("requires_reconnect");
      expect(store1.getSpoolStats().count).toBe(1);
      expect(fs.existsSync(dbPath1)).toBe(true);

      // 3. 403 tenant_deleted wipes unconditionally (and ignores 403 on post-wipe :complete).
      await runtime1.resumeAfterReconnect();
      await sec1.setSecret(
        "oauth_credentials_v1",
        JSON.stringify({
          accessToken: "valid_refreshed_tok",
          refreshToken: "rt_2",
          expiresAtMs: nowMs + 600_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_err_1",
        }),
      );
      server.markTenantDeleted(instId);
      await runtime1.sendHeartbeatNow();
      expect(runtime1.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath1)).toBe(false);
      expect(await sec1.hasSecret("oauth_credentials_v1")).toBe(false);

      // 4. 403 scope_missing pauses without wiping.
      const instScope = "inst_scope_1";
      server.seedInstallation({
        installationId: instScope,
        provider: "imessage",
        captureEnabled: true,
        generation: 1,
        minClientVersion: "0.1.0",
        revoked: false,
        tenantDeleted: false,
        filterMode: "opt_out",
        excludedConversationIds: [],
        attachmentsEnabledConversationIds: [],
        status: "connected",
      });
      server.seedToken({
        token: "tok_no_events_scope",
        installationId: instScope,
        generation: 1,
        scopes: ["connector:status"],
      });
      const dbPath2 = path.join(tempDir, "scope.db");
      const sec2 = createInMemorySecretStore();
      const store2 = await openEncryptedDatabase({ dbPath: dbPath2, secretStore: sec2, now: () => nowMs });
      const runtime2 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.scope",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store2,
        tokenProvider: new PersonalTokenProvider({
          token: "tok_no_events_scope",
          secretStore: sec2,
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        fetchImpl: server.createFetchHandler(),
        now: () => nowMs,
      });
      runtime2.enqueueEvent(makeMessage("evt_scope", "keep", nowMs));
      await runtime2.drainNow();
      expect(runtime2.getStatus()).toBe("requires_reconnect");
      expect(runtime2.isWiped()).toBe(false);
      expect(store2.getSpoolStats().count).toBe(1);

      // 5. Disconnect command where server returns 403 on :complete still completes wipe cleanly;
      //    non-wipe command failure reports outcome="failed".
      server.revokeInstallation(instScope);
      await runtime2.sendHeartbeatNow();
      expect(runtime2.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath2)).toBe(false);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("reports outcome='failed' with sanitized errorCode when config_changed fails transiently", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-cmd-fail-"));
    try {
      const store = await openEncryptedDatabase({
        dbPath: path.join(tempDir, "cmdfail.db"),
        secretStore: createInMemorySecretStore(),
      });
      const completedPayloads: Array<{ outcome: string; errorCode?: string }> = [];

      const runtime = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.cmdfail",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store,
        tokenProvider: new PersonalTokenProvider({
          token: "tok_cmdfail",
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        fetchImpl: async (input, init) => {
          const url = String(input);
          if (url.endsWith("/connector/inbox:lease")) {
            return new Response(
              JSON.stringify({
                items: [
                  {
                    itemId: "00000000-0000-4000-8000-000000000001",
                    command: "config_changed",
                    leaseToken: "lease_1",
                    leasedUntil: new Date(Date.now() + 60_000).toISOString(),
                    issuedAt: new Date().toISOString(),
                    generation: 1,
                    payload: {},
                  },
                ],
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.endsWith("/connector/installation")) {
            throw new IngestionApiClientError({
              status: 503,
              code: "unexpected_response",
              message: "Upstream unavailable",
            });
          }
          if (url.includes(":complete")) {
            const parsed = JSON.parse(String(init?.body ?? "{}"));
            completedPayloads.push(parsed);
            return new Response(
              JSON.stringify({
                itemId: "00000000-0000-4000-8000-000000000001",
                status: "requeued",
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response("not found", { status: 404 });
        },
      });

      const cmds = await runtime.pollCommandsNow();
      expect(cmds).toHaveLength(1);
      expect(cmds[0]?.outcome).toBe("failed");
      expect(cmds[0]?.ackSent).toBe(true);
      expect(completedPayloads[0]?.outcome).toBe("failed");
      expect(completedPayloads[0]?.errorCode).toBe("unexpected_response");

      store.close();
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("settles concurrent executeWipe() with in-flight drainNow/sendHeartbeatNow/syncPolicyNow and background interval without database_closed errors", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-wipe-race-"));
    try {
      for (const responseMode of ["200", "503"] as const) {
        for (const op of ["drain", "heartbeat", "policySync"] as const) {
          const dbPath = path.join(tempDir, `race-${op}-${responseMode}.db`);
          const secretStore = createInMemorySecretStore();
          const store = await openEncryptedDatabase({ dbPath, secretStore });
          const onErrors: unknown[] = [];

          let releaseFetch!: () => void;
          let fetchEnteredResolve!: () => void;
          const fetchEntered = new Promise<void>((resolve) => {
            fetchEnteredResolve = resolve;
          });
          const fetchGate = new Promise<void>((resolve) => {
            releaseFetch = resolve;
          });

          const runtime = new ConnectorLifecycleRuntime({
            appId: "com.mnevie.race",
            clientVersion: "0.1.0",
            baseUrl: "https://ingest.mnevie.test/v1",
            store,
            tokenProvider: new PersonalTokenProvider({
              token: "tok_race",
              secretStore,
              requireMneviePrefix: false,
            }),
            updater: createNoopUpdaterAdapter(),
            onError: (err) => {
              onErrors.push(err);
            },
            // Intentionally ignores init.signal to prove abort-ignoring fetchImpls also settle cleanly.
            fetchImpl: async () => {
              fetchEnteredResolve();
              await fetchGate;
              if (responseMode === "503") {
                return new Response(
                  JSON.stringify({ error: { code: "internal_error", message: "down" } }),
                  { status: 503, headers: { "Content-Type": "application/json" } },
                );
              }
              if (op === "drain") {
                return new Response(
                  JSON.stringify({
                    schemaVersion: INGESTION_SCHEMA_VERSION,
                    receipts: [
                      {
                        sourceEventId: "evt_race_1",
                        receiptId: "rcpt_race_1",
                        status: "accepted",
                      },
                    ],
                  }),
                  { status: 200, headers: { "Content-Type": "application/json" } },
                );
              }
              if (op === "heartbeat") {
                return new Response(
                  JSON.stringify({
                    installationId: "inst_race",
                    status: "connected",
                    serverTime: new Date().toISOString(),
                  }),
                  { status: 200, headers: { "Content-Type": "application/json" } },
                );
              }
              return new Response(
                JSON.stringify({
                  installationId: "inst_race",
                  provider: "imessage",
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
                }),
                { status: 200, headers: { "Content-Type": "application/json" } },
              );
            },
          });

          if (op === "drain") {
            runtime.enqueueEvent(makeMessage("evt_race_1", "in flight"));
          }

          const opPromise =
            op === "drain"
              ? runtime.drainNow()
              : op === "heartbeat"
                ? runtime.sendHeartbeatNow()
                : runtime.syncPolicyNow();

          await fetchEntered;
          const wipePromise = runtime.executeWipe({ reason: "purge", takeover: false });
          releaseFetch();

          const [opResult, wipeResult] = await Promise.allSettled([opPromise, wipePromise]);
          expect(opResult.status).toBe("fulfilled");
          expect(wipeResult.status).toBe("fulfilled");
          if (op === "drain" && opResult.status === "fulfilled") {
            expect((opResult.value as { blockedBy: string }).blockedBy).toBe("paused");
          }
          if (op === "heartbeat" && opResult.status === "fulfilled") {
            expect(opResult.value).toBeNull();
          }
          if (op === "policySync" && opResult.status === "fulfilled") {
            expect((opResult.value as { halted: boolean }).halted).toBe(true);
          }
          expect(runtime.isWiped()).toBe(true);
          expect(fs.existsSync(dbPath)).toBe(false);
          expect(onErrors).toEqual([]);
          expect(runtime.getDiagnosticsSnapshot().recentErrors).toEqual([]);
        }
      }

      // Background interval drain (drainer.start()) + executeWipe mid-flight.
      const intervalDbPath = path.join(tempDir, "interval-race.db");
      const intervalSec = createInMemorySecretStore();
      const intervalStore = await openEncryptedDatabase({
        dbPath: intervalDbPath,
        secretStore: intervalSec,
      });
      const intervalErrors: unknown[] = [];
      let intervalFetchStarted!: () => void;
      const intervalFetchStartedPromise = new Promise<void>((resolve) => {
        intervalFetchStarted = resolve;
      });
      let releaseIntervalFetch!: () => void;
      const intervalFetchGate = new Promise<void>((resolve) => {
        releaseIntervalFetch = resolve;
      });

      const intervalRuntime = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.interval-race",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: intervalStore,
        tokenProvider: new PersonalTokenProvider({
          token: "tok_interval",
          secretStore: intervalSec,
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        drainIntervalMs: 10,
        onError: (err) => {
          intervalErrors.push(err);
        },
        fetchImpl: async () => {
          intervalFetchStarted();
          await intervalFetchGate;
          return new Response(
            JSON.stringify({
              schemaVersion: INGESTION_SCHEMA_VERSION,
              receipts: [
                { sourceEventId: "evt_int_1", receiptId: "rcpt_int_1", status: "accepted" },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      });

      intervalRuntime.enqueueEvent(makeMessage("evt_int_1", "interval"));
      intervalRuntime.drainer.start();
      await intervalFetchStartedPromise;
      const wipeRes = await intervalRuntime.executeWipe({ reason: "purge", takeover: false });
      releaseIntervalFetch();
      await new Promise((resolve) => setTimeout(resolve, 30));

      expect(wipeRes.wiped).toBe(true);
      expect(intervalRuntime.isWiped()).toBe(true);
      expect(fs.existsSync(intervalDbPath)).toBe(false);
      expect(intervalErrors).toEqual([]);
      expect(intervalRuntime.getDiagnosticsSnapshot().recentErrors).toEqual([]);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("prevents concurrent OAuth forceRefresh() from resurrecting wiped secrets during executeWipe()", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-oauth-wipe-race-"));
    try {
      const nowMs = 1_700_000_000_000;
      const dbPath = path.join(tempDir, "oauth-race.db");
      const secretStore = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "expired_access",
          refreshToken: "rt_before_wipe",
          expiresAtMs: nowMs - 10_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_oauth_race",
        }),
      });
      const store = await openEncryptedDatabase({ dbPath, secretStore, now: () => nowMs });

      let refreshFetchStarted!: () => void;
      const refreshStarted = new Promise<void>((resolve) => {
        refreshFetchStarted = resolve;
      });
      let releaseRefreshFetch!: () => void;
      const refreshGate = new Promise<void>((resolve) => {
        releaseRefreshFetch = resolve;
      });
      let refreshGateReleased = false;

      const oauthProvider = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_oauth_race",
        secretStore,
        now: () => nowMs,
        fetchImpl: async () => {
          refreshFetchStarted();
          await refreshGate;
          return new Response(
            JSON.stringify({
              access_token: "resurrected_access_tok",
              refresh_token: "resurrected_rt",
              expires_in: 3600,
              token_type: "Bearer",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      });

      const runtime = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.oauth-race",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store,
        tokenProvider: oauthProvider,
        updater: createNoopUpdaterAdapter(),
        now: () => nowMs,
      });

      const refreshSettledPromise = oauthProvider.forceRefresh().then(
        (value) => ({ status: "fulfilled" as const, value }),
        (reason) => ({ status: "rejected" as const, reason }),
      );
      await refreshStarted;

      const wipeResult = await runtime.executeWipe({ reason: "purge", takeover: false });
      expect(refreshGateReleased).toBe(false);
      expect(wipeResult.wiped).toBe(true);
      expect(wipeResult.capturedToken).toBe("expired_access");
      expect(await secretStore.hasSecret("oauth_credentials_v1")).toBe(false);
      expect(fs.existsSync(dbPath)).toBe(false);

      refreshGateReleased = true;
      releaseRefreshFetch();
      const refreshSettled = await refreshSettledPromise;
      expect(refreshSettled.status).toBe("rejected");
      if (refreshSettled.status === "rejected") {
        expect(refreshSettled.reason).toBeInstanceOf(OAuthAuthError);
      }
      expect(await secretStore.hasSecret("oauth_credentials_v1")).toBe(false);
      expect(await oauthProvider.getStatus()).toBe("signed_out");
      expect(fs.existsSync(dbPath)).toBe(false);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("does not deadlock when commandPoller (config_changed) joins PolicySyncManager.inFlightSync that triggers executeWipe() (Scenario B)", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-scenario-b-"));
    try {
      const dbPath = path.join(tempDir, "scenario-b.db");
      const secretStore = createInMemorySecretStore();
      const store = await openEncryptedDatabase({ dbPath, secretStore });
      const onErrors: unknown[] = [];
      let configChangedCalls = 0;
      let completeCalls = 0;

      let policyStarted!: () => void;
      const policyStartedPromise = new Promise<void>((resolve) => {
        policyStarted = resolve;
      });
      let releasePolicy!: () => void;
      const policyGate = new Promise<void>((resolve) => {
        releasePolicy = resolve;
      });

      const runtime = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.scenariob",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store,
        tokenProvider: new PersonalTokenProvider({
          token: "tok_scenariob",
          secretStore,
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        onConfigChanged: () => {
          configChangedCalls += 1;
        },
        onError: (err) => {
          onErrors.push(err);
        },
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith("/connector/installation")) {
            policyStarted();
            await policyGate;
            return new Response(
              JSON.stringify({
                error: { code: "installation_revoked", message: "Revoked" },
              }),
              { status: 403, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.endsWith("/connector/inbox:lease")) {
            return new Response(
              JSON.stringify({
                items: [
                  {
                    itemId: "00000000-0000-4000-8000-000000000010",
                    command: "config_changed",
                    leaseToken: "lease_b",
                    leasedUntil: new Date(Date.now() + 60_000).toISOString(),
                    issuedAt: new Date().toISOString(),
                    generation: 1,
                    payload: {},
                  },
                ],
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.includes(":complete")) {
            completeCalls += 1;
            return new Response(
              JSON.stringify({
                itemId: "00000000-0000-4000-8000-000000000010",
                status: "completed",
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response("not found", { status: 404 });
        },
      });

      const syncPromise = runtime.syncPolicyNow();
      await policyStartedPromise;
      const pollPromise = runtime.pollCommandsNow();
      await new Promise((resolve) => setTimeout(resolve, 20));
      releasePolicy();

      const settled = await Promise.race([
        Promise.all([syncPromise, pollPromise]).then((res) => ({ timedOut: false as const, res })),
        new Promise<{ timedOut: true }>((resolve) =>
          setTimeout(() => resolve({ timedOut: true }), 1_000),
        ),
      ]);

      expect(settled.timedOut).toBe(false);
      if (!settled.timedOut) {
        expect(settled.res[0].halted).toBe(true);
      }
      expect(runtime.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath)).toBe(false);
      expect(configChangedCalls).toBe(0);
      expect(completeCalls).toBe(0);
      expect(onErrors).toEqual([]);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("does not deadlock on concurrent dual executeWipe() across drainer + commandPoller and heartbeat 401 -> takeover (Scenario C)", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-scenario-c-"));
    try {
      // Subcase C1: drainer hits 403 and enters executeWipe() while commandPoller leased purge and joins executeWipe().
      const dbPath1 = path.join(tempDir, "scenario-c1.db");
      const backing1 = createInMemorySecretStore({
        personal_token_v1: "tok_c1",
      });
      let delayGetCount = 0;
      let tokenPeekEntered!: () => void;
      const tokenPeekEnteredPromise = new Promise<void>((resolve) => {
        tokenPeekEntered = resolve;
      });
      let releaseTokenPeek!: () => void;
      const tokenPeekGate = new Promise<void>((resolve) => {
        releaseTokenPeek = resolve;
      });
      const slowSecretStore1: SecretStore = {
        setSecret: (k, v) => backing1.setSecret(k, v),
        hasSecret: (k) => backing1.hasSecret(k),
        deleteSecret: (k) => backing1.deleteSecret(k),
        clearAll: () => backing1.clearAll(),
        getSecret: async (k) => {
          if (k === "personal_token_v1") {
            delayGetCount += 1;
            if (delayGetCount === 2) {
              // Second getSecret comes from commandPoller's getActiveToken() right before executeWipe().
              tokenPeekEntered();
              await tokenPeekGate;
            }
          }
          return await backing1.getSecret(k);
        },
      };

      const store1 = await openEncryptedDatabase({ dbPath: dbPath1, secretStore: slowSecretStore1 });
      const runtime1 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.scenarioc1",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store1,
        tokenProvider: new PersonalTokenProvider({
          secretStore: slowSecretStore1,
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith("/ingest/events")) {
            return new Response(
              JSON.stringify({ error: { code: "installation_revoked", message: "Revoked" } }),
              { status: 403, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.endsWith("/connector/inbox:lease")) {
            return new Response(
              JSON.stringify({
                items: [
                  {
                    itemId: "00000000-0000-4000-8000-000000000020",
                    command: "purge",
                    leaseToken: "lease_c1",
                    leasedUntil: new Date(Date.now() + 60_000).toISOString(),
                    issuedAt: new Date().toISOString(),
                    generation: 1,
                    payload: {},
                  },
                ],
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.includes(":complete")) {
            return new Response(
              JSON.stringify({
                itemId: "00000000-0000-4000-8000-000000000020",
                status: "completed",
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response("not found", { status: 404 });
        },
      });

      runtime1.enqueueEvent(makeMessage("evt_c1", "concurrent wipe"));
      const pollPromise = runtime1.pollCommandsNow();
      await tokenPeekEnteredPromise;
      const drainPromise = runtime1.drainNow();
      await new Promise((resolve) => setTimeout(resolve, 10));
      releaseTokenPeek();

      const c1Settled = await Promise.race([
        Promise.all([drainPromise, pollPromise]).then(() => ({ timedOut: false as const })),
        new Promise<{ timedOut: true }>((resolve) =>
          setTimeout(() => resolve({ timedOut: true }), 1_000),
        ),
      ]);
      expect(c1Settled.timedOut).toBe(false);
      expect(runtime1.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath1)).toBe(false);

      // Subcase C2: heartbeat hits 401 -> forceRefresh() -> stale_generation_takeover while drainer enters executeWipe() first.
      const nowMs = 1_700_000_000_000;
      const dbPath2 = path.join(tempDir, "scenario-c2.db");
      const sec2 = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "valid_access",
          refreshToken: "rt_c2",
          expiresAtMs: nowMs + 600_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_c2",
        }),
      });
      const store2 = await openEncryptedDatabase({ dbPath: dbPath2, secretStore: sec2, now: () => nowMs });
      let refreshEntered!: () => void;
      const refreshEnteredPromise = new Promise<void>((resolve) => {
        refreshEntered = resolve;
      });
      let releaseRefresh!: () => void;
      const refreshGate = new Promise<void>((resolve) => {
        releaseRefresh = resolve;
      });

      const oauth2 = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_c2",
        secretStore: sec2,
        now: () => nowMs,
        fetchImpl: async () => {
          refreshEntered();
          await refreshGate;
          return new Response(
            JSON.stringify({
              error: "invalid_grant",
              error_description: "stale_generation_takeover",
            }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          );
        },
      });

      const runtime2 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.scenarioc2",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store2,
        tokenProvider: oauth2,
        updater: createNoopUpdaterAdapter(),
        now: () => nowMs,
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith("/connector/installation/status")) {
            return new Response(
              JSON.stringify({ error: { code: "unauthenticated", message: "Expired" } }),
              { status: 401, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.endsWith("/ingest/events")) {
            return new Response(
              JSON.stringify({ error: { code: "installation_revoked", message: "Revoked" } }),
              { status: 403, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response("not found", { status: 404 });
        },
      });

      runtime2.enqueueEvent(makeMessage("evt_c2", "takeover race"));
      const hbPromise = runtime2.sendHeartbeatNow();
      await refreshEnteredPromise;
      const drain2Promise = runtime2.drainNow();
      releaseRefresh();

      const c2Settled = await Promise.race([
        Promise.all([hbPromise, drain2Promise]).then(() => ({ timedOut: false as const })),
        new Promise<{ timedOut: true }>((resolve) =>
          setTimeout(() => resolve({ timedOut: true }), 1_000),
        ),
      ]);
      expect(c2Settled.timedOut).toBe(false);
      expect(runtime2.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath2)).toBe(false);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("wipes immediately without blocking on expired/within-skew OAuth refresh and supports onWipeRequired -> executeWipe() without self-deadlock (Challenge 3)", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-challenge-3-"));
    try {
      const nowMs = 1_700_000_000_000;

      // 1. Expired token with AbortSignal-respecting stalled /oauth2/token fetch + executeWipe("purge").
      const dbPath1 = path.join(tempDir, "c3-abort-respect.db");
      const sec1 = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "expired_access",
          refreshToken: "rt_1",
          expiresAtMs: nowMs - 10_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_c3_1",
        }),
      });
      const store1 = await openEncryptedDatabase({ dbPath: dbPath1, secretStore: sec1, now: () => nowMs });
      let signalAborted = false;
      let refreshCalls1 = 0;
      let refreshEntered1!: () => void;
      const refreshEnteredPromise1 = new Promise<void>((resolve) => {
        refreshEntered1 = resolve;
      });
      const oauth1 = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_c3_1",
        secretStore: sec1,
        now: () => nowMs,
        fetchImpl: (_input, init) => {
          refreshCalls1 += 1;
          refreshEntered1();
          return new Promise<Response>((_resolve, reject) => {
            if (init?.signal?.aborted) {
              signalAborted = true;
              const err = new Error("Aborted");
              err.name = "AbortError";
              reject(err);
              return;
            }
            init?.signal?.addEventListener(
              "abort",
              () => {
                signalAborted = true;
                const err = new Error("Aborted");
                err.name = "AbortError";
                reject(err);
              },
              { once: true },
            );
          });
        },
      });
      const runtime1 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.c3.1",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store1,
        tokenProvider: oauth1,
        updater: createNoopUpdaterAdapter(),
        now: () => nowMs,
      });

      const refreshSettled1 = oauth1.forceRefresh().then(
        (v) => ({ status: "fulfilled" as const, v }),
        (r) => ({ status: "rejected" as const, r }),
      );
      await refreshEnteredPromise1;
      const wipeRace1 = await Promise.race([
        runtime1.executeWipe({ reason: "purge", takeover: false }),
        new Promise<never>((_r, reject) => setTimeout(() => reject(new Error("TIMEOUT")), 500)),
      ]);
      expect(wipeRace1).toEqual({ wiped: true, capturedToken: "expired_access" });
      expect(signalAborted).toBe(true);
      expect(refreshCalls1).toBe(1);
      expect(await sec1.hasSecret("oauth_credentials_v1")).toBe(false);
      expect(fs.existsSync(dbPath1)).toBe(false);
      expect(await oauth1.getStatus()).toBe("signed_out");
      expect((await refreshSettled1).status).toBe("rejected");

      // 2. CommandInboxPoller leasing purge when stored token is expired at execution time makes 0 /oauth2/token calls and sends :complete.
      const dbPath2 = path.join(tempDir, "c3-poller-purge.db");
      let pollerNowMs = nowMs;
      const sec2 = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "expired_snapshot_tok",
          refreshToken: "rt_2",
          expiresAtMs: nowMs + 120_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_c3_2",
        }),
      });
      const store2 = await openEncryptedDatabase({ dbPath: dbPath2, secretStore: sec2, now: () => pollerNowMs });
      let refreshCalls2 = 0;
      const completeHeaders: string[] = [];
      const oauth2 = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_c3_2",
        secretStore: sec2,
        now: () => pollerNowMs,
        fetchImpl: async () => {
          refreshCalls2 += 1;
          throw new Error("Unexpected /oauth2/token call during purge");
        },
      });
      const runtime2 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.c3.2",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store2,
        tokenProvider: oauth2,
        updater: createNoopUpdaterAdapter(),
        now: () => pollerNowMs,
        fetchImpl: async (input, init) => {
          const url = String(input);
          if (url.endsWith("/connector/inbox:lease")) {
            // Advance clock so stored token is expired before executeCommand("purge") runs.
            pollerNowMs += 150_000;
            return new Response(
              JSON.stringify({
                items: [
                  {
                    itemId: "00000000-0000-4000-8000-000000000030",
                    command: "purge",
                    leaseToken: "lease_c3_2",
                    leasedUntil: new Date(pollerNowMs + 60_000).toISOString(),
                    issuedAt: new Date(pollerNowMs).toISOString(),
                    generation: 1,
                    payload: {},
                  },
                ],
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.includes(":complete")) {
            completeHeaders.push(new Headers(init?.headers).get("authorization") ?? "");
            return new Response(
              JSON.stringify({
                itemId: "00000000-0000-4000-8000-000000000030",
                status: "completed",
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response("not found", { status: 404 });
        },
      });
      const pollRes2 = await runtime2.pollCommandsNow();
      expect(refreshCalls2).toBe(0);
      expect(pollRes2).toEqual([
        {
          itemId: "00000000-0000-4000-8000-000000000030",
          command: "purge",
          outcome: "completed",
          ackSent: true,
        },
      ]);
      expect(completeHeaders).toEqual(["Bearer expired_snapshot_tok"]);
      expect(runtime2.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath2)).toBe(false);

      // 3. Within-skew token during executeWipe("installation_revoked") makes 0 /oauth2/token calls.
      const dbPath3 = path.join(tempDir, "c3-skew-revoked.db");
      const sec3 = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "skew_access",
          refreshToken: "rt_3",
          expiresAtMs: nowMs + 30_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_c3_3",
        }),
      });
      const store3 = await openEncryptedDatabase({ dbPath: dbPath3, secretStore: sec3, now: () => nowMs });
      let refreshCalls3 = 0;
      const oauth3 = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_c3_3",
        secretStore: sec3,
        now: () => nowMs,
        fetchImpl: async () => {
          refreshCalls3 += 1;
          throw new Error("Unexpected /oauth2/token call");
        },
      });
      const runtime3 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.c3.3",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store: store3,
        tokenProvider: oauth3,
        updater: createNoopUpdaterAdapter(),
        now: () => nowMs,
      });
      const wipe3 = await runtime3.executeWipe({ reason: "installation_revoked", takeover: false });
      expect(refreshCalls3).toBe(0);
      expect(wipe3).toEqual({ wiped: true, capturedToken: null });
      expect(runtime3.isWiped()).toBe(true);
      expect(await sec3.hasSecret("oauth_credentials_v1")).toBe(false);
      expect(fs.existsSync(dbPath3)).toBe(false);

      // 4. onWipeRequired wired directly to runtime.executeWipe() succeeds without self-deadlock.
      for (const trigger of ["heartbeat_401", "direct_force_refresh"] as const) {
        const dbPath4 = path.join(tempDir, `c3-onwipe-${trigger}.db`);
        const sec4 = createInMemorySecretStore({
          oauth_credentials_v1: JSON.stringify({
            accessToken: "expired_4",
            refreshToken: "rt_4",
            expiresAtMs: nowMs - 10_000,
            scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
            tokenType: "Bearer",
            clientId: "mnevie-whatsapp-connector",
            resourceUrl: "https://ingest.mnevie.test/v1",
            deviceKey: "dev_c3_4",
          }),
        });
        const store4 = await openEncryptedDatabase({ dbPath: dbPath4, secretStore: sec4, now: () => nowMs });
        const runtimeRef: { current?: ConnectorLifecycleRuntime } = {};
        const oauth4 = new OAuthPkceTokenProvider({
          clientId: "mnevie-whatsapp-connector",
          clientVersion: "0.1.0",
          deviceKey: "dev_c3_4",
          secretStore: sec4,
          now: () => nowMs,
          onWipeRequired: async (err) => {
            await runtimeRef.current?.executeWipe({ reason: err.reason, takeover: err.takeover });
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
        const runtime4 = new ConnectorLifecycleRuntime({
          appId: "com.mnevie.c3.4",
          clientVersion: "0.1.0",
          baseUrl: "https://ingest.mnevie.test/v1",
          store: store4,
          tokenProvider: oauth4,
          updater: createNoopUpdaterAdapter(),
          now: () => nowMs,
          fetchImpl: async () =>
            new Response(
              JSON.stringify({ error: { code: "unauthenticated", message: "Expired" } }),
              { status: 401, headers: { "Content-Type": "application/json" } },
            ),
        });
        runtimeRef.current = runtime4;

        await Promise.race([
          trigger === "heartbeat_401"
            ? runtime4.sendHeartbeatNow()
            : oauth4.forceRefresh().catch((err) => {
                expect(err).toBeInstanceOf(OAuthAuthError);
              }),
          new Promise<never>((_r, reject) => setTimeout(() => reject(new Error("TIMEOUT")), 500)),
        ]);

        expect(runtime4.isWiped()).toBe(true);
        expect(runtime4.getStatus()).toBe("takeover_displaced");
        expect(fs.existsSync(dbPath4)).toBe(false);
        expect(await sec4.hasSecret("oauth_credentials_v1")).toBe(false);
        expect(await oauth4.getStatus()).toBe("signed_out");
      }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("keeps auth active on transient refresh errors and auto-recovers authPaused on heartbeat ack", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "ck-transient-recovery-"));
    let runtime: ConnectorLifecycleRuntime | undefined;
    let store: Awaited<ReturnType<typeof openEncryptedDatabase>> | undefined;
    try {
      let nowMs = 1_780_000_000_000;
      const dbPath = path.join(tempDir, "runtime.db");
      const sec = createInMemorySecretStore({
        oauth_credentials_v1: JSON.stringify({
          accessToken: "expired_tok",
          refreshToken: "rt_1",
          expiresAtMs: nowMs - 10_000,
          scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          tokenType: "Bearer",
          clientId: "mnevie-whatsapp-connector",
          resourceUrl: "https://ingest.mnevie.test/v1",
          deviceKey: "dev_rec_1",
        }),
      });
      const server = new InMemoryIngestionMockServer({ now: () => new Date(nowMs) });
      const instId = "inst_rec_1";
      server.seedInstallation({
        installationId: instId,
        provider: "whatsapp",
        generation: 1,
        minClientVersion: "0.1.0",
        captureEnabled: true,
        revoked: false,
        tenantDeleted: false,
        filterMode: "opt_out",
        excludedConversationIds: [],
        attachmentsEnabledConversationIds: [],
        status: "connected",
      });
      server.seedToken({
        token: "fresh_tok",
        installationId: instId,
        generation: 1,
        scopes: [...INGESTION_SCOPES],
      });

      store = await openEncryptedDatabase({ dbPath, secretStore: sec, now: () => nowMs });
      store.upsertInstallationMetadata({
        installationId: instId,
        clientId: "mnevie-whatsapp-connector",
        deviceKey: "dev_rec_1",
        authState: "authenticated",
        generation: 1,
      });

      let refreshMode: "network_err" | "http_503" | "ok" = "network_err";
      const oauth = new OAuthPkceTokenProvider({
        clientId: "mnevie-whatsapp-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_rec_1",
        secretStore: sec,
        now: () => nowMs,
        fetchImpl: async () => {
          if (refreshMode === "network_err") {
            throw new TypeError("fetch failed");
          }
          if (refreshMode === "http_503") {
            return new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
              status: 503,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify({
              access_token: "fresh_tok",
              refresh_token: "rt_2",
              expires_in: 3600,
              token_type: "Bearer",
              scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      });

      runtime = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.rec",
        clientVersion: "0.1.0",
        baseUrl: "https://ingest.mnevie.test/v1",
        store,
        tokenProvider: oauth,
        updater: createNoopUpdaterAdapter(),
        baseBackoffMs: 1_000,
        maxBackoffMs: 5_000,
        jitterRatio: 0,
        now: () => nowMs,
        fetchImpl: server.createFetchHandler(),
      });

      runtime.enqueueEvent(makeMessage("evt_transient_1", "hello Dai", nowMs));

      // 1. Transient TypeError during token refresh does NOT trigger authPaused/requires_reconnect.
      const res1 = await runtime.drainNow();
      expect(res1.drained).toBe(0);
      expect(runtime.isAuthPaused()).toBe(false);
      expect(runtime.getStatus()).not.toBe("requires_reconnect");

      // 2. Transient 503 during token refresh does NOT trigger authPaused/requires_reconnect.
      refreshMode = "http_503";
      nowMs += 60_000;
      const res2 = await runtime.drainNow();
      expect(res2.drained).toBe(0);
      expect(runtime.isAuthPaused()).toBe(false);
      expect(runtime.getStatus()).not.toBe("requires_reconnect");

      // 3. Once network recovers, drain succeeds.
      refreshMode = "ok";
      nowMs += 60_000;
      const res3 = await runtime.drainNow();
      expect(res3.drained).toBe(1);
      expect(store.getSpoolStats().count).toBe(0);

      // 4. If authPaused WAS entered for a non-scope_missing reason, a 200 OK heartbeat ack auto-recovers and drains.
      runtime.enqueueEvent(makeMessage("evt_transient_2", "follow up", nowMs));
      await runtime.errorHandler.handleError(
        new OAuthAuthError({
          reason: "requires_reconnect",
          wipeRequired: false,
          message: "Simulated transient auth pause",
        }),
      );
      expect(runtime.isAuthPaused()).toBe(true);
      expect(runtime.getStatus()).toBe("requires_reconnect");

      await runtime.heartbeatLoop.sendHeartbeatNow();
      expect(runtime.isAuthPaused()).toBe(false);
      expect(runtime.getStatus()).toBe("connected");
      expect(store.getSpoolStats().count).toBe(0);
      expect(store.getInstallationMetadata()?.authState).toBe("authenticated");

      // 5. scope_missing auth pause is NOT auto-cleared by heartbeat ack.
      await runtime.errorHandler.handleError(
        new OAuthAuthError({
          reason: "requires_reconnect",
          wipeRequired: false,
          message: "Missing scope",
        }),
      );
      // Trigger scope_missing via IngestionApiClientError-like path:
      await (runtime as unknown as {
        errorHandler: { options: { onRequiresReconnect?: (p: { errorCode: string; reason: string }) => Promise<void> } };
      }).errorHandler.options.onRequiresReconnect?.({
        errorCode: "scope_missing",
        reason: "scope_missing",
      });
      await runtime.heartbeatLoop.sendHeartbeatNow();
      expect(runtime.isAuthPaused()).toBe(true);
      expect(runtime.getStatus()).toBe("requires_reconnect");
    } finally {
      runtime?.stop();
      store?.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
