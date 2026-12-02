import {
  INGESTION_API_BASE_URL,
  INGESTION_SCHEMA_VERSION,
  IngestEventsBatchRequestSchema,
  type IngestEventsBatchRequest,
} from "@mnevie/ingestion-protocol";
import {
  IngestionApiClientError,
  IngestionClient,
  type IngestionClientConfig,
} from "@mnevie/ingestion-client";

export * from "./platform/index.js";
export * from "./storage/index.js";
export * from "./auth/index.js";
export * from "./diagnostics/index.js";
export * from "./media/index.js";
export * from "./runtime/index.js";
export * from "./shell/index.js";
export * from "./examples/reference-connector.js";

export {
  INGESTION_API_BASE_URL,
  INGESTION_SCHEMA_VERSION,
  IngestEventsBatchRequestSchema,
  IngestionApiClientError,
  IngestionClient,
};
export type { IngestEventsBatchRequest, IngestionClientConfig };

export function createConnectorIngestionClient(
  config: IngestionClientConfig,
): IngestionClient {
  return new IngestionClient({
    ...config,
    baseUrl: config.baseUrl ?? INGESTION_API_BASE_URL,
  });
}

export function validateBatchPayload(payload: unknown): IngestEventsBatchRequest {
  return IngestEventsBatchRequestSchema.parse(payload);
}
