import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { InMemoryIngestionMockServer } from "@mnevie/ingestion-client/testing";
import {
  INGESTION_SCOPES,
  type MessageCreatedEvent,
} from "@mnevie/ingestion-protocol";
import { startReferenceConnector } from "../src/examples/reference-connector.js";

describe("Runnable reference sample connector app", () => {
  it("enforces single-instance lock, drains events over real HTTP mock, and wipes on purge", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-ref-connector-"));
    const mockServer = new InMemoryIngestionMockServer();
    const httpServer = await mockServer.startHttpServer();

    try {
      const instId = "inst_ref_1";
      const token = "ref_personal_token";
      mockServer.seedInstallation({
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
      mockServer.seedToken({
        token,
        installationId: instId,
        generation: 1,
        scopes: [...INGESTION_SCOPES],
      });

      let lockTaken = false;
      let secondInstanceCallback: (() => void) | null = null;
      const sharedAcquire = (onSecond: () => void) => {
        if (!lockTaken) {
          lockTaken = true;
          secondInstanceCallback = onSecond;
          return {
            acquired: true,
            release: () => {
              lockTaken = false;
            },
          };
        }
        secondInstanceCallback?.();
        return { acquired: false, release: () => {} };
      };

      const primary = await startReferenceConnector({
        userDataDir: tempDir,
        baseUrl: httpServer.url,
        personalToken: token,
        autoStart: false,
        useInMemorySecrets: true,
        acquireSingleInstanceLock: sharedAcquire,
      });

      expect(primary.acquired).toBe(true);
      expect(primary.runtime).not.toBeNull();

      // Duplicate instance fails lock immediately without touching SQLite.
      const duplicate = await startReferenceConnector({
        userDataDir: tempDir,
        baseUrl: httpServer.url,
        personalToken: token,
        autoStart: false,
        useInMemorySecrets: true,
        acquireSingleInstanceLock: sharedAcquire,
      });
      expect(duplicate.acquired).toBe(false);
      expect(primary.secondInstanceCount()).toBe(1);

      const sampleEvent: MessageCreatedEvent = {
        sourceEventId: "evt_sample_1",
        kind: "message.created",
        occurredAt: new Date().toISOString(),
        mode: "live",
        conversation: { externalId: "chat_sample", type: "direct", title: "Sample" },
        direction: "inbound",
        sender: {
          externalId: "sender_sample",
          identifiers: [{ type: "phone_e164", value: "+15550004001" }],
        },
        message: { transport: "imessage", contentType: "text", text: "reference app test" },
      };
      await primary.runtime!.syncPolicyNow();
      primary.runtime!.enqueueEvent(sampleEvent);
      const drainRes = await primary.runtime!.drainNow();
      expect(drainRes.drained).toBe(1);
      expect(mockServer.getStoredEvents(instId)).toHaveLength(1);

      mockServer.enqueueCommand(instId, "purge");
      const cmdRes = await primary.runtime!.pollCommandsNow();
      expect(cmdRes[0]?.outcome).toBe("completed");
      expect(primary.runtime!.isWiped()).toBe(true);
      expect(fs.existsSync(primary.paths!.dbPath)).toBe(false);

      await primary.stop();
    } finally {
      await httpServer.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
