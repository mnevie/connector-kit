import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { SANITIZED_CODE_REGEX, SEMVER_REGEX } from "@mnevie/ingestion-protocol";
import { getPlatformInfo } from "../platform/index.js";
import {
  DiagnosticsCountersSchema,
  hasSevenOrMoreDigits,
  redactSensitiveText,
  sanitizeErrorCode,
  type DiagnosticsCounters,
} from "./sanitizer.js";

const SanitizedCrashFrameSchema = z
  .object({
    module: z.string().min(1).max(128),
    line: z.number().int().min(0).optional(),
    column: z.number().int().min(0).optional(),
  })
  .strict();

export const SanitizedCrashReportSchema = z
  .object({
    schemaVersion: z.literal("1.0"),
    appId: z.string().min(1).max(128),
    clientVersion: z.string().regex(SEMVER_REGEX),
    platform: z.enum(["macos", "windows", "linux"]),
    osRelease: z.string().min(1).max(64),
    arch: z.string().min(1).max(32),
    installationId: z.string().min(1).max(128).nullable(),
    deviceId: z.string().min(1).max(128).nullable(),
    errorCode: z
      .string()
      .regex(SANITIZED_CODE_REGEX)
      .max(64)
      .refine((v) => !hasSevenOrMoreDigits(v)),
    frames: z.array(SanitizedCrashFrameSchema).max(25),
    counters: DiagnosticsCountersSchema,
    occurredAt: z.string().datetime(),
  })
  .strict();

export type SanitizedCrashFrame = z.infer<typeof SanitizedCrashFrameSchema>;
export type SanitizedCrashReport = z.infer<typeof SanitizedCrashReportSchema>;

export function extractSanitizedStackFrames(stack?: string): SanitizedCrashFrame[] {
  if (!stack) {
    return [];
  }
  const frames: SanitizedCrashFrame[] = [];
  const lines = stack.split(/\r?\n/);
  for (const line of lines) {
    if (frames.length >= 25) break;
    const trimmed = line.trim();
    if (!trimmed.startsWith("at ")) continue;
    const redacted = redactSensitiveText(trimmed);
    const match = redacted.match(/(?:\/|\\)([^/\\:\s)]+):(\d+):(\d+)\)?$/);
    if (match && match[1]) {
      frames.push({
        module: match[1].slice(0, 128),
        line: Number(match[2]),
        column: Number(match[3]),
      });
    }
  }
  return frames;
}

export interface ContentFreeCrashReporterOptions {
  appId: string;
  clientVersion: string;
  crashDir?: string;
  getContext?: () => {
    installationId?: string | null;
    deviceId?: string | null;
    counters?: Partial<DiagnosticsCounters>;
  };
  writeReport?: (report: SanitizedCrashReport) => Promise<void> | void;
  now?: () => Date;
}

export interface ContentFreeCrashReporter {
  captureException(error: unknown): Promise<SanitizedCrashReport>;
}

export function createContentFreeCrashReporter(
  options: ContentFreeCrashReporterOptions,
): ContentFreeCrashReporter {
  const now = options.now ?? (() => new Date());

  return {
    async captureException(error: unknown): Promise<SanitizedCrashReport> {
      const platformInfo = getPlatformInfo();
      const ctx = options.getContext?.() ?? {};
      const stack = error instanceof Error ? error.stack : undefined;
      const occurredAt = now().toISOString();

      const report = SanitizedCrashReportSchema.parse({
        schemaVersion: "1.0",
        appId: options.appId.trim().slice(0, 128),
        clientVersion: options.clientVersion,
        platform: platformInfo.platform,
        osRelease: platformInfo.osVersion.slice(0, 64),
        arch: platformInfo.arch.slice(0, 32),
        installationId: ctx.installationId ?? null,
        deviceId: ctx.deviceId ?? null,
        errorCode: sanitizeErrorCode(error),
        frames: extractSanitizedStackFrames(stack),
        counters: {
          queuedEvents: Math.max(0, ctx.counters?.queuedEvents ?? 0),
          quarantinedEvents: Math.max(0, ctx.counters?.quarantinedEvents ?? 0),
          uploadedEvents: Math.max(0, ctx.counters?.uploadedEvents ?? 0),
          failedBatches: Math.max(0, ctx.counters?.failedBatches ?? 0),
          queueAgeSec: Math.max(0, ctx.counters?.queueAgeSec ?? 0),
          queueOverflow: Boolean(ctx.counters?.queueOverflow),
          unrecoverableGap: Boolean(ctx.counters?.unrecoverableGap),
        },
        occurredAt,
      });

      if (options.crashDir) {
        fs.mkdirSync(options.crashDir, { recursive: true, mode: 0o700 });
        const stamp = occurredAt.replace(/[:.]/g, "-");
        const filePath = path.join(options.crashDir, `crash-${stamp}.json`);
        fs.writeFileSync(filePath, JSON.stringify(report, null, 2), { mode: 0o600 });
      }

      if (options.writeReport) {
        await options.writeReport(report);
      }

      return report;
    },
  };
}
