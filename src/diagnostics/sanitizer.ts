import { z } from "zod";
import { IngestionApiClientError } from "@mnevie/ingestion-client";
import {
  InstallationStatusSchema,
  ReceiptStatusSchema,
  SANITIZED_CODE_REGEX,
  SEMVER_REGEX,
} from "@mnevie/ingestion-protocol";
import { OAuthAuthError } from "../auth/errors.js";
import { getPlatformInfo } from "../platform/index.js";
import { EncryptedDatabaseError } from "../storage/errors.js";

const DIGIT_SEQUENCE_REGEX = /\d(?:[\d._:-]*\d)+/g;
const MAX_ERROR_CODE_LENGTH = 64;

function stripLongDigitSequences(value: string, replacement = "_"): string {
  return value.replace(DIGIT_SEQUENCE_REGEX, (match) => {
    const digitCount = match.replace(/\D/g, "").length;
    return digitCount >= 7 ? replacement : match;
  });
}

export function hasSevenOrMoreDigits(value: string): boolean {
  const matches = value.match(DIGIT_SEQUENCE_REGEX);
  if (matches) {
    for (const m of matches) {
      if (m.replace(/\D/g, "").length >= 7) {
        return true;
      }
    }
  }
  return /\d{7,}/.test(value);
}

const MNEVIE_TOKEN_PATTERN = new RegExp(
  `(?<![A-Za-z0-9])(?:${["mnevie", "ing"].join("_")}|${["mnevie", "wi"].join("_")})_[A-Za-z0-9_-]{2,}`,
  "g",
);

const PROVIDER_SECRET_PATTERN =
  /(?<![A-Za-z0-9])(?:ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|gho_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|sk-(?:proj-)?[A-Za-z0-9_-]{12,})/g;

const JWT_PATTERN =
  /(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{4,})?(?![A-Za-z0-9_-])/g;

const PHONE_PATTERN =
  /(?<![A-Za-z0-9])(?:\+\d[\d\s().-]{5,}|\(\d{2,4}\)\s*\d[\d\s().-]{3,}|\d[\d\s().-]{5,})\d(?![A-Za-z0-9])/g;

export function redactSensitiveText(input: string): string {
  const scrubbed = input
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]")
    .replace(MNEVIE_TOKEN_PATTERN, "[redacted_token]")
    .replace(PROVIDER_SECRET_PATTERN, "[redacted_token]")
    .replace(JWT_PATTERN, "[redacted_jwt]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gi, "[redacted_email]")
    .replace(PHONE_PATTERN, (match) => {
      const digitCount = match.replace(/\D/g, "").length;
      return digitCount >= 7 ? "[redacted_phone]" : match;
    })
    .replace(/(?<![A-Za-z0-9])[A-Z0-9]{4}-[A-Z0-9]{4}(?![A-Za-z0-9])/g, "[redacted_code]")
    .replace(/\/Users\/[^/\s]+/g, "/Users/[redacted]")
    .replace(/\/home\/[^/\s]+/g, "/home/[redacted]")
    .replace(/[A-Za-z]:\\Users\\[^\\\s]+/gi, "C:\\Users\\[redacted]")
    .replace(/\?[^\s"'`]+/g, "?[redacted]");

  return stripLongDigitSequences(scrubbed, "[redacted_digits]");
}

export function sanitizeErrorCode(raw: unknown): string {
  let candidate = "";
  if (raw instanceof IngestionApiClientError) {
    candidate = raw.code;
  } else if (raw instanceof OAuthAuthError) {
    candidate = raw.reason;
  } else if (raw instanceof EncryptedDatabaseError) {
    candidate = raw.code;
  } else if (raw instanceof Error) {
    const withCode = raw as Error & { code?: unknown };
    candidate = typeof withCode.code === "string" && withCode.code ? withCode.code : raw.name;
  } else if (typeof raw === "string") {
    candidate = raw;
  }

  const trimmed = candidate.trim();
  if (!trimmed) {
    return "unknown_error";
  }

  const redacted = redactSensitiveText(trimmed);
  // Reject any free-form text, OS file paths, emails, query strings, JWTs, or secret tokens
  // instead of normalizing arbitrary user/secret payloads into an errorCode.
  if (
    /\[redacted(?:_(?:token|jwt|email))?\]/i.test(redacted) ||
    /[\s/\\@?=]/.test(redacted)
  ) {
    return "unknown_error";
  }

  const withoutSafeRedactions = redacted.replace(/\[redacted_(?:phone|digits|code)\]/gi, "_");
  const scrubbedDigits = stripLongDigitSequences(withoutSafeRedactions.toLowerCase());
  const normalized = scrubbedDigits
    .replace(/[^a-z0-9_.:-]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^[._:-]+|[._:-]+$/g, "")
    .slice(0, MAX_ERROR_CODE_LENGTH);

  if (!normalized || !SANITIZED_CODE_REGEX.test(normalized) || hasSevenOrMoreDigits(normalized)) {
    return "unknown_error";
  }
  return normalized;
}

const SanitizedErrorCodeSchema = z
  .string()
  .regex(SANITIZED_CODE_REGEX)
  .max(MAX_ERROR_CODE_LENGTH)
  .refine((val) => !hasSevenOrMoreDigits(val), {
    message: "errorCode must contain fewer than 7 digits",
  });

export const DiagnosticsCountersSchema = z
  .object({
    queuedEvents: z.number().int().min(0),
    quarantinedEvents: z.number().int().min(0),
    uploadedEvents: z.number().int().min(0),
    failedBatches: z.number().int().min(0),
    queueAgeSec: z.number().int().min(0),
    queueOverflow: z.boolean(),
    unrecoverableGap: z.boolean(),
  })
  .strict();

export const SanitizedReceiptSummarySchema = z
  .object({
    receiptId: z.string().min(1).max(128),
    status: ReceiptStatusSchema,
    acceptedAt: z.string().datetime(),
  })
  .strict();

export const SanitizedErrorEntrySchema = z
  .object({
    timestamp: z.string().datetime(),
    errorCode: SanitizedErrorCodeSchema,
    httpStatus: z.number().int().min(100).max(599).optional(),
  })
  .strict();

export const ExtendedShellStatusSchema = z.union([
  InstallationStatusSchema,
  z.literal("update_required"),
  z.literal("takeover_displaced"),
]);

export const SanitizedDiagnosticsSnapshotSchema = z
  .object({
    schemaVersion: z.literal("1.0"),
    appId: z.string().min(1).max(128),
    clientVersion: z.string().regex(SEMVER_REGEX),
    platform: z.enum(["macos", "windows", "linux"]),
    osRelease: z.string().min(1).max(64),
    arch: z.string().min(1).max(32),
    installationId: z.string().min(1).max(128).nullable(),
    deviceId: z.string().min(1).max(128).nullable(),
    generation: z.number().int().min(1),
    status: ExtendedShellStatusSchema,
    errorCode: SanitizedErrorCodeSchema.nullable(),
    counters: DiagnosticsCountersSchema,
    recentReceipts: z.array(SanitizedReceiptSummarySchema).max(50),
    recentErrors: z.array(SanitizedErrorEntrySchema).max(50),
    generatedAt: z.string().datetime(),
  })
  .strict();

export type DiagnosticsCounters = z.infer<typeof DiagnosticsCountersSchema>;
export type SanitizedReceiptSummary = z.infer<typeof SanitizedReceiptSummarySchema>;
export type SanitizedErrorEntry = z.infer<typeof SanitizedErrorEntrySchema>;
export type SanitizedDiagnosticsSnapshot = z.infer<typeof SanitizedDiagnosticsSnapshotSchema>;

export interface BuildSanitizedDiagnosticsInput {
  appId: string;
  clientVersion: string;
  installationId?: string | null;
  deviceId?: string | null;
  generation?: number;
  status: z.infer<typeof ExtendedShellStatusSchema>;
  error?: unknown;
  counters: Partial<DiagnosticsCounters>;
  recentReceipts?: readonly SanitizedReceiptSummary[];
  recentErrors?: ReadonlyArray<{
    timestamp: string;
    error: unknown;
    httpStatus?: number;
  }>;
  generatedAt?: string;
}

export function buildSanitizedDiagnosticsSnapshot(
  input: BuildSanitizedDiagnosticsInput,
): SanitizedDiagnosticsSnapshot {
  const platformInfo = getPlatformInfo();
  const recentReceipts = (input.recentReceipts ?? []).slice(-50).map((r) => ({
    receiptId: r.receiptId,
    status: r.status,
    acceptedAt: r.acceptedAt,
  }));
  const recentErrors = (input.recentErrors ?? []).slice(-50).map((e) => ({
    timestamp: e.timestamp,
    errorCode: sanitizeErrorCode(e.error),
    ...(e.httpStatus !== undefined ? { httpStatus: e.httpStatus } : {}),
  }));

  const snapshot: SanitizedDiagnosticsSnapshot = {
    schemaVersion: "1.0",
    appId: input.appId.trim().slice(0, 128),
    clientVersion: input.clientVersion,
    platform: platformInfo.platform,
    osRelease: platformInfo.osVersion.slice(0, 64),
    arch: platformInfo.arch.slice(0, 32),
    installationId: input.installationId ?? null,
    deviceId: input.deviceId ?? null,
    generation: Math.max(1, input.generation ?? 1),
    status: input.status,
    errorCode: input.error !== undefined && input.error !== null ? sanitizeErrorCode(input.error) : null,
    counters: {
      queuedEvents: Math.max(0, input.counters.queuedEvents ?? 0),
      quarantinedEvents: Math.max(0, input.counters.quarantinedEvents ?? 0),
      uploadedEvents: Math.max(0, input.counters.uploadedEvents ?? 0),
      failedBatches: Math.max(0, input.counters.failedBatches ?? 0),
      queueAgeSec: Math.max(0, input.counters.queueAgeSec ?? 0),
      queueOverflow: Boolean(input.counters.queueOverflow),
      unrecoverableGap: Boolean(input.counters.unrecoverableGap),
    },
    recentReceipts,
    recentErrors,
    generatedAt: input.generatedAt ?? new Date().toISOString(),
  };

  return SanitizedDiagnosticsSnapshotSchema.parse(snapshot);
}
