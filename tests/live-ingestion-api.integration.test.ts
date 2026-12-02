import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { MessageCreatedEvent } from "@mnevie/ingestion-protocol";
import {
  ConnectorLifecycleRuntime,
  PersonalTokenProvider,
  createInMemorySecretStore,
  createNoopUpdaterAdapter,
  openEncryptedDatabase,
} from "../src/index.js";

const LIVE_INGESTION_URL = process.env.MNEVIE_LIVE_INGESTION_URL;
const LIVE_INGESTION_TOKEN = process.env.MNEVIE_LIVE_INGESTION_TOKEN;
const LIVE_CONTROL_URL = process.env.MNEVIE_LIVE_CONTROL_URL;

const runLive = Boolean(LIVE_INGESTION_URL && LIVE_INGESTION_TOKEN && LIVE_CONTROL_URL);

describe.skipIf(!runLive)("Live apps/ingestion-api integration (env-gated)", () => {
  it("verifies ETag/304, heartbeat telemetry, ordered spool drain, purge wipe, and 403 revocation wipe", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-live-it-"));
    try {
      const nowMs = Date.now();
      const dbPath1 = path.join(tempDir, "live1.db");
      const sec1 = createInMemorySecretStore();
      const store1 = await openEncryptedDatabase({
        dbPath: dbPath1,
        secretStore: sec1,
        now: () => nowMs,
      });

      const runtime1 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.live-it",
        clientVersion: "0.1.0",
        baseUrl: LIVE_INGESTION_URL!,
        store: store1,
        tokenProvider: new PersonalTokenProvider({
          token: LIVE_INGESTION_TOKEN!,
          secretStore: sec1,
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        now: () => nowMs,
        policyPollIntervalMs: 600_000,
        drainIntervalMs: 600_000,
        heartbeatIntervalMs: 600_000,
        commandPollIntervalMs: 600_000,
      });

      // 1. Start runtime (initial policy sync) + second poll verifies ETag / 304
      await runtime1.start();
      const cachedAfterStart = runtime1.policySync.getCachedPolicy();
      expect(cachedAfterStart).not.toBeNull();
      const secondPolicy = await runtime1.syncPolicyNow();
      expect(secondPolicy.notModified).toBe(true);

      // 2. Enqueue expired (>7d) event + fresh queued event -> PUT /v1/connector/installation/status
      //    reports queueAgeSec, unrecoverableGap, and queueOverflow cleanly
      const expiredMsg: MessageCreatedEvent = {
        sourceEventId: `live_expired_${nowMs}`,
        kind: "message.created",
        occurredAt: new Date(nowMs - 8 * 86_400 * 1000).toISOString(),
        mode: "live",
        conversation: { externalId: "chat_live_1", type: "direct", title: "Live Test" },
        direction: "inbound",
        sender: {
          externalId: "sender_live_1",
          identifiers: [{ type: "phone_e164", value: "+15550009001" }],
        },
        message: { transport: "imessage", contentType: "text", text: "expired item" },
      };
      store1.enqueueSpoolEvent({
        sourceEventId: expiredMsg.sourceEventId,
        kind: expiredMsg.kind,
        payloadJson: JSON.stringify(expiredMsg),
        enqueuedAtMs: nowMs - 8 * 86_400 * 1000,
      });

      const msg: MessageCreatedEvent = {
        sourceEventId: `live_evt_${nowMs}_1`,
        kind: "message.created",
        occurredAt: new Date(nowMs - 60_000).toISOString(),
        mode: "live",
        conversation: { externalId: "chat_live_1", type: "direct", title: "Live Test" },
        direction: "inbound",
        sender: {
          externalId: "sender_live_1",
          identifiers: [{ type: "phone_e164", value: "+15550009001" }],
        },
        message: { transport: "imessage", contentType: "text", text: "live integration check" },
      };
      const enq = runtime1.enqueueEvent(msg, { nowMs: nowMs - 60_000 });
      expect(enq.accepted).toBe(true);

      const hbWithGap = await runtime1.sendHeartbeatNow();
      expect(hbWithGap).not.toBeNull();
      expect(hbWithGap?.status).toBe("connected");
      expect(store1.getSpoolMetrics(nowMs).queueAgeSec).toBe(60);
      expect(store1.getSpoolMetrics(nowMs).unrecoverableGap).toBe(true);

      // 3. Ordered spool drain -> POST /v1/ingest/events (202 receipts) + post-drain heartbeat clears gap
      const drain = await runtime1.drainNow();
      expect(drain.drained).toBe(1);
      expect(drain.receipts[0]?.status).toBe("accepted");
      const hbAfterDrain = await runtime1.sendHeartbeatNow();
      expect(hbAfterDrain?.status).toBe("connected");
      expect(store1.getSpoolMetrics(nowMs).queueAgeSec).toBe(0);
      expect(store1.getSpoolMetrics(nowMs).unrecoverableGap).toBe(false);

      // 4. Request purge via external control server -> lease purge -> local wipe -> :complete -> eraseStatus confirmed
      const purgeReq = await fetch(`${LIVE_CONTROL_URL}/purge`, { method: "POST" });
      expect(purgeReq.ok).toBe(true);
      const cmds = await runtime1.pollCommandsNow();
      expect(cmds).toHaveLength(1);
      expect(cmds[0]?.command).toBe("purge");
      expect(cmds[0]?.ackSent).toBe(true);
      expect(runtime1.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath1)).toBe(false);

      const eraseStateRes = await fetch(`${LIVE_CONTROL_URL}/state`);
      const eraseState = (await eraseStateRes.json()) as { eraseStatus: string };
      expect(eraseState.eraseStatus).toBe("confirmed");

      // 5. Revoke installation -> 403 installation_revoked -> second runtime wipes cleanly
      const dbPath2 = path.join(tempDir, "live2.db");
      const sec2 = createInMemorySecretStore();
      const store2 = await openEncryptedDatabase({
        dbPath: dbPath2,
        secretStore: sec2,
        now: () => nowMs,
      });
      const runtime2 = new ConnectorLifecycleRuntime({
        appId: "com.mnevie.live-it",
        clientVersion: "0.1.0",
        baseUrl: LIVE_INGESTION_URL!,
        store: store2,
        tokenProvider: new PersonalTokenProvider({
          token: LIVE_INGESTION_TOKEN!,
          secretStore: sec2,
          requireMneviePrefix: false,
        }),
        updater: createNoopUpdaterAdapter(),
        now: () => nowMs,
      });
      runtime2.enqueueEvent({ ...msg, sourceEventId: `live_evt_${nowMs}_2` });
      const revokeReq = await fetch(`${LIVE_CONTROL_URL}/revoke`, { method: "POST" });
      expect(revokeReq.ok).toBe(true);
      await runtime2.sendHeartbeatNow();
      expect(runtime2.isWiped()).toBe(true);
      expect(fs.existsSync(dbPath2)).toBe(false);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
