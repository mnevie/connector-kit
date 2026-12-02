import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { IngestionApiClientError } from "@mnevie/ingestion-client";
import {
  INGESTION_SCHEMA_VERSION,
  type IngestEvent,
  type InstallationPolicyResponse,
  type MessageCreatedEvent,
} from "@mnevie/ingestion-protocol";
import {
  DEFAULT_MAX_SPOOL_AGE_MS,
  EncryptedConnectorStore,
  MandatoryUpdateGate,
  SpoolDrainer,
  createInMemorySecretStore,
  createNoopUpdaterAdapter,
  openEncryptedDatabase,
} from "../src/index.js";

function makeMessageEvent(id: string, text = `msg-${id}`, occurredAtMs = 1_700_000_000_000): MessageCreatedEvent {
  return {
    sourceEventId: id,
    kind: "message.created",
    occurredAt: new Date(occurredAtMs).toISOString(),
    mode: "live",
    conversation: { externalId: "chat_1", type: "direct", title: "Alice" },
    direction: "inbound",
    sender: {
      externalId: "sender_1",
      displayName: "Alice",
      identifiers: [{ type: "phone_e164", value: "+15550001111" }],
    },
    message: { transport: "imessage", contentType: "text", text },
  };
}

function makePolicy(overrides: Partial<InstallationPolicyResponse> = {}): InstallationPolicyResponse {
  return {
    installationId: "inst_spool_test",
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
    ...overrides,
  };
}

describe("7-day bounded offline spool & strict FIFO SpoolDrainer (D24 / F07-T1-03 / F07-T2-02)", () => {
  it("enforces 7-day TTL boundary (604800s kept vs 604801s evicted) and byte ceiling overflow", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-spool-bounds-"));
    try {
      let nowMs = 1_700_000_000_000;
      const store = await openEncryptedDatabase({
        dbPath: path.join(tempDir, "spool.db"),
        secretStore: createInMemorySecretStore(),
        now: () => nowMs,
      });

      const evt1 = makeMessageEvent("evt_boundary", "a".repeat(20), nowMs);
      store.enqueueSpoolEventBounded({
        sourceEventId: evt1.sourceEventId,
        kind: evt1.kind,
        payloadJson: JSON.stringify(evt1),
        enqueuedAtMs: nowMs,
      });

      // Exactly 604800s (7 days): MUST remain queued.
      nowMs += DEFAULT_MAX_SPOOL_AGE_MS;
      expect(store.evictSpool({ nowMs }).expiredEvicted).toBe(0);
      expect(store.getSpoolMetrics(nowMs).count).toBe(1);
      expect(store.getSpoolMetrics(nowMs).queueAgeSec).toBe(604_800);

      // 604801s (1s past 7d): MUST be evicted and flag unrecoverableGap.
      nowMs += 1_000;
      const evictRes = store.evictSpool({ nowMs });
      expect(evictRes.expiredEvicted).toBe(1);
      const metricsAfterTtl = store.getSpoolMetrics(nowMs);
      expect(metricsAfterTtl.count).toBe(0);
      expect(metricsAfterTtl.queueAgeSec).toBe(0);
      expect(metricsAfterTtl.unrecoverableGap).toBe(true);
      expect(metricsAfterTtl.evictedExpiredCount).toBe(1);

      // Reporting telemetry when queue is empty clears gap flags for subsequent heartbeats.
      store.markSpoolTelemetryReported(nowMs);
      expect(store.getSpoolMetrics(nowMs).unrecoverableGap).toBe(false);

      // Byte ceiling eviction drops oldest first and quarantines oversized single events.
      const evtSmall1 = makeMessageEvent("evt_s1", "x".repeat(40), nowMs);
      const evtSmall2 = makeMessageEvent("evt_s2", "y".repeat(40), nowMs);
      const payload1 = JSON.stringify(evtSmall1);
      const payload2 = JSON.stringify(evtSmall2);
      const byteCap = Buffer.byteLength(payload1, "utf8") + 10;

      store.enqueueSpoolEventBounded(
        { sourceEventId: evtSmall1.sourceEventId, kind: evtSmall1.kind, payloadJson: payload1 },
        { maxBytes: byteCap },
      );
      const secondRes = store.enqueueSpoolEventBounded(
        { sourceEventId: evtSmall2.sourceEventId, kind: evtSmall2.kind, payloadJson: payload2 },
        { maxBytes: byteCap },
      );
      expect(secondRes.evicted.overflowEvicted).toBe(1);
      expect(store.peekHeadSpoolEvents(10).map((r) => r.sourceEventId)).toEqual(["evt_s2"]);
      expect(store.getSpoolMetrics(nowMs).queueOverflow).toBe(true);
      expect(store.getSpoolMetrics(nowMs).unrecoverableGap).toBe(true);

      // Single event larger than maxBytes is quarantined immediately without evicting valid fit or crashing.
      const evtHuge = makeMessageEvent("evt_huge", "z".repeat(400), nowMs);
      const hugeRes = store.enqueueSpoolEventBounded(
        {
          sourceEventId: evtHuge.sourceEventId,
          kind: evtHuge.kind,
          payloadJson: JSON.stringify(evtHuge),
        },
        { maxBytes: byteCap },
      );
      expect(hugeRes.quarantinedOversized).toBe(true);
      expect(hugeRes.seq).toBeNull();
      expect(store.listQuarantinedEvents().map((q) => q.sourceEventId)).toContain("evt_huge");

      store.close();
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("preserves strict FIFO head-of-line blocking under 429 Retry-After & 5xx/sleep and drains cleanly on wake", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-spool-fifo-"));
    try {
      let nowMs = 1_700_000_000_000;
      const store = await openEncryptedDatabase({
        dbPath: path.join(tempDir, "fifo.db"),
        secretStore: createInMemorySecretStore(),
        now: () => nowMs,
      });

      const evt1 = makeMessageEvent("evt_1", "first", nowMs);
      const evt2 = makeMessageEvent("evt_2", "second", nowMs);
      const evt3 = makeMessageEvent("evt_3", "third", nowMs);
      store.enqueueSpoolEventBounded({ sourceEventId: evt1.sourceEventId, kind: evt1.kind, payloadJson: JSON.stringify(evt1) });
      store.enqueueSpoolEventBounded({ sourceEventId: evt2.sourceEventId, kind: evt2.kind, payloadJson: JSON.stringify(evt2) });

      let mode: "429" | "offline" | "ok" = "429";
      const deliveredIds: string[] = [];

      const drainer = new SpoolDrainer({
        store,
        updateGate: new MandatoryUpdateGate({
          currentClientVersion: "0.1.0",
          updater: createNoopUpdaterAdapter(),
        }),
        now: () => nowMs,
        random: () => 0,
        baseBackoffMs: 1_000,
        client: {
          async ingestEvents(events: readonly IngestEvent[]) {
            if (mode === "429") {
              throw new IngestionApiClientError({
                status: 429,
                code: "rate_limited",
                message: "Slow down",
                retryAfterSec: 10,
              });
            }
            if (mode === "offline") {
              throw new TypeError("fetch failed: network offline");
            }
            deliveredIds.push(...events.map((e) => e.sourceEventId));
            return {
              schemaVersion: INGESTION_SCHEMA_VERSION,
              receipts: events.map((e, idx) => ({
                sourceEventId: e.sourceEventId,
                receiptId: `rcpt_${idx}`,
                status: "accepted" as const,
              })),
            };
          },
        },
      });

      // 1. 429 on head [evt_1, evt_2] sets nextAttemptAtMs = now + 10s.
      const res429 = await drainer.drainOnce();
      expect(res429.blockedBy).toBe("rate_limited");
      expect(res429.nextAttemptAtMs).toBe(nowMs + 10_000);

      // 2. Enqueue evt_3 while head is backed off; drainOnce MUST remain blocked by head (strict FIFO!).
      store.enqueueSpoolEventBounded({ sourceEventId: evt3.sourceEventId, kind: evt3.kind, payloadJson: JSON.stringify(evt3) });
      mode = "ok";
      nowMs += 5_000;
      const stillBlocked = await drainer.drainOnce();
      expect(stillBlocked.blockedBy).toBe("backoff");
      expect(deliveredIds).toEqual([]);

      // 3. Simulate sleep/offline error right after backoff expires, then wake up.
      nowMs += 5_000;
      mode = "offline";
      const offlineRes = await drainer.drainOnce();
      expect(offlineRes.blockedBy).toBe("backoff");
      expect(store.getSpoolMetrics(nowMs).failedBatchesCount).toBe(2);

      // 4. Advance past backoff and wake -> drains all 3 in exact FIFO order with zero loss.
      nowMs += 10_000;
      mode = "ok";
      const wakeRes = await drainer.drainOnce();
      expect(wakeRes.blockedBy).toBe("empty");
      expect(wakeRes.drained).toBe(3);
      expect(deliveredIds).toEqual(["evt_1", "evt_2", "evt_3"]);
      expect(store.getSpoolMetrics(nowMs).uploadedEventsCount).toBe(3);

      store.close();
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("halves batches on 413 payload_too_large, quarantines oversized single event, and isolates 409 conflicts", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-spool-413-409-"));
    try {
      const nowMs = 1_700_000_000_000;
      const store = await openEncryptedDatabase({
        dbPath: path.join(tempDir, "split.db"),
        secretStore: createInMemorySecretStore(),
        now: () => nowMs,
      });

      store.setPolicyCache('"etag-1"', makePolicy({ limits: { maxEventsPerBatch: 10, maxBatchBytes: 1_048_576, maxRequestsPerMinute: 60, maxAttachmentBytes: 26_214_400 } }));

      for (const [id, text] of [
        ["evt_a", "normal-a"],
        ["evt_b_oversize", "B".repeat(500)],
        ["evt_c_conflict", "conflict-c"],
        ["evt_d", "normal-d"],
      ] as const) {
        const evt = makeMessageEvent(id, text, nowMs);
        store.enqueueSpoolEventBounded({ sourceEventId: id, kind: evt.kind, payloadJson: JSON.stringify(evt) });
      }

      const delivered: string[] = [];
      const drainer = new SpoolDrainer({
        store,
        updateGate: new MandatoryUpdateGate({
          currentClientVersion: "0.1.0",
          updater: createNoopUpdaterAdapter(),
        }),
        now: () => nowMs,
        client: {
          async ingestEvents(events: readonly IngestEvent[]) {
            if (events.length > 2 || events.some((e) => e.sourceEventId === "evt_b_oversize")) {
              throw new IngestionApiClientError({
                status: 413,
                code: "payload_too_large",
                message: "Batch too big",
              });
            }
            // Simulate 409 WITHOUT sourceEventId so binary bisect is also exercised!
            if (events.some((e) => e.sourceEventId === "evt_c_conflict")) {
              throw new IngestionApiClientError({
                status: 409,
                code: "event_conflict",
                message: "Conflict",
              });
            }
            delivered.push(...events.map((e) => e.sourceEventId));
            return {
              schemaVersion: INGESTION_SCHEMA_VERSION,
              receipts: events.map((e, i) => ({
                sourceEventId: e.sourceEventId,
                receiptId: `r_${i}`,
                status: "accepted" as const,
              })),
            };
          },
        },
      });

      const res = await drainer.drainOnce();
      expect(res.blockedBy).toBe("empty");
      expect(res.drained).toBe(2);
      expect(res.quarantined).toBe(2);
      expect(delivered).toEqual(["evt_a", "evt_d"]);
      expect(store.listQuarantinedEvents().map((q) => [q.sourceEventId, q.reasonCode])).toEqual([
        ["evt_b_oversize", "payload_too_large"],
        ["evt_c_conflict", "event_conflict"],
      ]);
      expect(store.getSpoolStats().count).toBe(0);

      // Also verify 409 WITH explicit err.sourceEventId directly quarantines offending event.
      const e1 = makeMessageEvent("evt_x1", "ok1", nowMs);
      const e2 = makeMessageEvent("evt_x2", "bad2", nowMs);
      const e3 = makeMessageEvent("evt_x3", "ok3", nowMs);
      for (const e of [e1, e2, e3]) {
        store.enqueueSpoolEventBounded({ sourceEventId: e.sourceEventId, kind: e.kind, payloadJson: JSON.stringify(e) });
      }
      const drainerDirect = new SpoolDrainer({
        store,
        updateGate: new MandatoryUpdateGate({
          currentClientVersion: "0.1.0",
          updater: createNoopUpdaterAdapter(),
        }),
        now: () => nowMs,
        client: {
          async ingestEvents(events: readonly IngestEvent[]) {
            if (events.some((e) => e.sourceEventId === "evt_x2")) {
              throw new IngestionApiClientError({
                status: 409,
                code: "event_conflict",
                message: "Conflict on x2",
                sourceEventId: "evt_x2",
              });
            }
            delivered.push(...events.map((e) => e.sourceEventId));
            return {
              schemaVersion: INGESTION_SCHEMA_VERSION,
              receipts: events.map((e, i) => ({
                sourceEventId: e.sourceEventId,
                receiptId: `r2_${i}`,
                status: "accepted" as const,
              })),
            };
          },
        },
      });

      const res2 = await drainerDirect.drainOnce();
      expect(res2.blockedBy).toBe("empty");
      expect(res2.drained).toBe(2);
      expect(res2.quarantined).toBe(1);
      expect(delivered).toEqual(["evt_a", "evt_d", "evt_x1", "evt_x3"]);
      expect(store.listQuarantinedEvents().map((q) => q.sourceEventId)).toContain("evt_x2");

      store.close();
      void EncryptedConnectorStore;
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
