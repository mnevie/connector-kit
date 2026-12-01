import crypto from "node:crypto";
import type { IngestionClient } from "@mnevie/ingestion-client";
import {
  MessageAttachmentSchema,
  type AttachmentKind,
  type InstallationPolicyResponse,
  type MessageAttachment,
} from "@mnevie/ingestion-protocol";

export const ALLOWED_MEDIA_MIME_TYPES = [
  "application/pdf",
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/heic",
  "text/calendar",
] as const;

export const DEFAULT_MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;

const ALLOWED_MEDIA_MIME_SET = new Set<string>(ALLOWED_MEDIA_MIME_TYPES);

export type MediaUploadErrorCode =
  | "empty_file"
  | "invalid_file_name"
  | "payload_too_large"
  | "unsupported_mime_type"
  | "upload_url_expired"
  | "gcs_upload_failed";

export class MediaUploadError extends Error {
  readonly code: MediaUploadErrorCode;
  readonly httpStatus?: number;

  constructor(code: MediaUploadErrorCode, message: string, httpStatus?: number) {
    super(message);
    this.name = "MediaUploadError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function normalizeMediaMimeType(rawMimeType: string): string {
  const base = (rawMimeType.split(";")[0] ?? "").trim().toLowerCase();
  if (base === "image/heif") {
    return "image/heic";
  }
  return base;
}

export function isConversationAttachmentsEnabled(
  policy: InstallationPolicyResponse,
  conversationExternalId: string,
): boolean {
  if (policy.provider === "email") {
    return true;
  }
  return policy.attachmentsEnabledConversationIds.includes(conversationExternalId);
}

export interface UploadAttachmentMediaInput {
  client: Pick<IngestionClient, "createMediaUpload">;
  conversationExternalId: string;
  kind: AttachmentKind;
  fileName: string;
  mimeType: string;
  bytes: Uint8Array;
  policy?: InstallationPolicyResponse;
  maxAttachmentBytes?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export async function uploadAttachmentMedia(
  input: UploadAttachmentMediaInput,
): Promise<MessageAttachment> {
  const fileName = input.fileName.trim();
  if (!fileName || fileName.length > 256) {
    throw new MediaUploadError(
      "invalid_file_name",
      "Attachment fileName must be between 1 and 256 characters.",
    );
  }

  const sizeBytes = input.bytes.byteLength;
  if (sizeBytes <= 0) {
    throw new MediaUploadError("empty_file", "Attachment bytes cannot be empty.");
  }

  const normalizedMime = normalizeMediaMimeType(input.mimeType);
  const sha256 = crypto.createHash("sha256").update(input.bytes).digest("hex");

  // ADR-005 D15: non-email chat attachments default to off unless per-chat opt-in is enabled.
  if (
    input.policy &&
    !isConversationAttachmentsEnabled(input.policy, input.conversationExternalId)
  ) {
    return MessageAttachmentSchema.parse({
      kind: input.kind,
      uploaded: false,
      ...(normalizedMime ? { mimeType: normalizedMime } : {}),
      fileName,
      sizeBytes,
      sha256,
    });
  }

  // Enforce maxAttachmentBytes BEFORE MIME allowlist check.
  const limitBytes =
    input.maxAttachmentBytes ??
    input.policy?.limits.maxAttachmentBytes ??
    DEFAULT_MAX_ATTACHMENT_BYTES;
  if (sizeBytes > limitBytes) {
    throw new MediaUploadError(
      "payload_too_large",
      `Attachment size ${sizeBytes} exceeds maxAttachmentBytes (${limitBytes}).`,
      413,
    );
  }

  if (!ALLOWED_MEDIA_MIME_SET.has(normalizedMime)) {
    throw new MediaUploadError(
      "unsupported_mime_type",
      `Unsupported media MIME type: "${normalizedMime || input.mimeType}".`,
      400,
    );
  }

  const grant = await input.client.createMediaUpload({
    fileName,
    mimeType: normalizedMime,
    sizeBytes,
    sha256,
    conversationExternalId: input.conversationExternalId,
  });

  const nowMs = (input.now ?? (() => Date.now()))();
  const expiresAtMs = Date.parse(grant.expiresAt);
  if (!Number.isFinite(expiresAtMs) || nowMs >= expiresAtMs) {
    throw new MediaUploadError(
      "upload_url_expired",
      `Media upload grant expired at ${grant.expiresAt}.`,
    );
  }

  const uploadFetch = input.fetchImpl ?? fetch;
  // Send ONLY grant.headers on the signed GCS PUT (never attach Authorization).
  const uploadResponse = await uploadFetch(grant.uploadUrl, {
    method: "PUT",
    headers: { ...grant.headers },
    body: Buffer.from(input.bytes.buffer, input.bytes.byteOffset, input.bytes.byteLength),
  });

  if (!uploadResponse.ok) {
    throw new MediaUploadError(
      "gcs_upload_failed",
      `Signed media PUT failed with HTTP ${uploadResponse.status}.`,
      uploadResponse.status,
    );
  }

  return MessageAttachmentSchema.parse({
    kind: input.kind,
    uploaded: true,
    mediaRef: grant.mediaRef,
    mimeType: normalizedMime,
    fileName,
    sizeBytes,
    sha256,
  });
}
