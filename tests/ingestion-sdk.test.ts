import { describe, expect, it } from "vitest";
import {
  GOLDEN_IMESSAGE_EDIT_AND_TAPBACK,
  INGESTION_SCHEMA_VERSION,
  INGESTION_SCOPES,
} from "@mnevie/ingestion-protocol";
import { InMemoryIngestionMockServer } from "@mnevie/ingestion-client/testing";
import {
  createConnectorIngestionClient,
  getPlatformInfo,
  validateBatchPayload,
} from "../src/index.js";

describe("@mnevie/connector-kit SDK & platform integration", () => {
  it("resolves platform info through src/platform/", () => {
    const info = getPlatformInfo();
    expect(["macos", "windows", "linux"]).toContain(info.kind);
    expect(info.arch.length).toBeGreaterThan(0);
  });

  it("validates protocol schemas and submits events via IngestionClient", async () => {
    expect(INGESTION_SCHEMA_VERSION).toBe("2.0");
    const parsedBatch = validateBatchPayload(GOLDEN_IMESSAGE_EDIT_AND_TAPBACK);
    expect(parsedBatch.events.length).toBeGreaterThan(0);

    const server = new InMemoryIngestionMockServer();
    server.seedInstallation({
      installationId: "inst_smoke_001",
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
    const testBearer = ["test", "bearer", "token", "001"].join("_");
    server.seedToken({
      token: testBearer,
      installationId: "inst_smoke_001",
      generation: 1,
      scopes: [...INGESTION_SCOPES],
    });

    const client = createConnectorIngestionClient({
      baseUrl: "https://ingest.mnevie.test/v1",
      clientVersion: "0.1.0",
      getAccessToken: () => testBearer,
      fetchImpl: (input, init) => server.handleRequest(new Request(input, init)),
    });

    const policyRes = await client.getInstallation();
    expect(policyRes.notModified).toBe(false);
    if (!policyRes.notModified) {
      expect(policyRes.policy.installationId).toBe("inst_smoke_001");
    }

    const ingestRes = await client.ingestEvents(parsedBatch.events);
    expect(ingestRes.schemaVersion).toBe("2.0");
    expect(ingestRes.receipts.length).toBe(parsedBatch.events.length);
    expect(ingestRes.receipts.every((r) => r.status === "accepted")).toBe(true);
  });
});
