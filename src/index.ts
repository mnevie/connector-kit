import {
  INGESTION_API_BASE_URL,
  INGESTION_SCHEMA_VERSION,
  IngestEventsBatchRequestSchema,
  type IngestEventsBatchRequest,
} from "@mnevie/ingestion-protocol";
import { IngestionClient, type IngestionClientConfig } from "@mnevie/ingestion-client";

export {
  getPlatformInfo,
  getPlatformKind,
  type PlatformInfo,
  type PlatformKind,
} from "./platform/index.js";
export {
  INGESTION_API_BASE_URL,
  INGESTION_SCHEMA_VERSION,
  IngestEventsBatchRequestSchema,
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
