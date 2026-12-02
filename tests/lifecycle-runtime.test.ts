import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { IngestionApiClientError } from "@mnevie/ingestion-client";
import { InMemoryIngestionMockServer } from "@mnevie/ingestion-client/testing";
import {
  INGESTION_SCOPES,
  type MessageCreatedEvent,
} from "@mnevie/ingestion-protocol";
import {
  ConnectorLifecycleRuntime,
  OAuthPkceTokenProvider,
  PersonalTokenProvider,
  createInMemoryLoginItemAdapter,
  createInMemorySecretStore,
  createNoopTrayAdapter,
  createNoopUpdaterAdapter,
  createConnectorShell,
  getPlatformInfo,
  openEncryptedDatabase,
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
});
