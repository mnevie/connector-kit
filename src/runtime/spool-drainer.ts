import {
  IngestionApiClientError,
  splitEventsIntoBatches,
  type IngestionClient,
} from "@mnevie/ingestion-client";
import {
  IngestEventUnionSchema,
  MAX_BATCH_BYTES,
  MAX_EVENTS_PER_BATCH,
  type IngestEvent,
  type IngestEventsBatchResponse,
  type InstallationPolicyResponse,
} from "@mnevie/ingestion-protocol";
import { sanitizeErrorCode, type SanitizedReceiptSummary } from "../diagnostics/sanitizer.js";
import {
  DEFAULT_MAX_SPOOL_AGE_MS,
  DEFAULT_MAX_SPOOL_BYTES,
  type EncryptedConnectorStore,
  type SpoolEventRow,
} from "../storage/encrypted-db.js";
import type { ErrorReactionHandler } from "./error-handler.js";
import { isAbortError, isDatabaseClosedError, runInLoopScope } from "./loop-scope.js";
import type { MandatoryUpdateGate } from "./update-gate.js";

export const DEFAULT_BASE_BACKOFF_MS = 1_000;
export const DEFAULT_MAX_BACKOFF_MS = 300_000;
export const DEFAULT_JITTER_RATIO = 0.25;
export const DEFAULT_DRAIN_INTERVAL_MS = 5_000;

export type DrainBlockedReason =
  | "empty"
  | "paused"
  | "backoff"
  | "rate_limited"
  | "error_reaction";

export interface DrainResult {
  drained: number;
  quarantined: number;
  blockedBy: DrainBlockedReason;
  nextAttemptAtMs?: number;
  receipts: SanitizedReceiptSummary[];
}

export interface SpoolDrainerOptions {
  store: EncryptedConnectorStore;
  client: Pick<IngestionClient, "ingestEvents">;
  updateGate: MandatoryUpdateGate;
  errorHandler?: ErrorReactionHandler;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterRatio?: number;
  drainIntervalMs?: number;
  maxSpoolAgeMs?: number;
  maxSpoolBytes?: number;
  random?: () => number;
  now?: () => number;
  isPaused?: () => boolean;
  isStopped?: () => boolean;
  onStatusHint?: (status: "connected" | "reconnecting", errorCode?: string) => Promise<void> | void;
  onReceipts?: (receipts: readonly SanitizedReceiptSummary[]) => Promise<void> | void;
  onQuarantined?: (
    items: ReadonlyArray<{ sourceEventId: string; reasonCode: string }>,
  ) => Promise<void> | void;
  onError?: (err: unknown) => void;
}

interface ParsedSpoolEntry {
  row: SpoolEventRow;
  event: IngestEvent;
}

type BatchSendOutcome =
  | {
      kind: "delivered";
      drained: number;
      quarantined: number;
      receipts: SanitizedReceiptSummary[];
    }
  | {
      kind: "continue";
      drained: number;
      quarantined: number;
      receipts: SanitizedReceiptSummary[];
    }
  | {
      kind: "blocked";
      blockedBy: Exclude<DrainBlockedReason, "empty">;
      drained: number;
      quarantined: number;
      nextAttemptAtMs?: number;
      receipts: SanitizedReceiptSummary[];
    };

export class SpoolDrainer {
  private readonly options: SpoolDrainerOptions;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly jitterRatio: number;
  private readonly drainIntervalMs: number;
  private readonly maxSpoolAgeMs: number;
  private readonly maxSpoolBytes: number;
  private readonly random: () => number;
  private readonly now: () => number;
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlightDrain: Promise<DrainResult> | null = null;

  constructor(options: SpoolDrainerOptions) {
    this.options = options;
    this.baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.jitterRatio = Math.max(0, options.jitterRatio ?? DEFAULT_JITTER_RATIO);
    this.drainIntervalMs = options.drainIntervalMs ?? DEFAULT_DRAIN_INTERVAL_MS;
    this.maxSpoolAgeMs = options.maxSpoolAgeMs ?? DEFAULT_MAX_SPOOL_AGE_MS;
    this.maxSpoolBytes = options.maxSpoolBytes ?? DEFAULT_MAX_SPOOL_BYTES;
    this.random = options.random ?? (() => Math.random());
    this.now = options.now ?? (() => Date.now());
  }

  start(): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      if (this.shouldPause()) {
        return;
      }
      void this.drainOnce().catch((err) => {
        if (this.isHaltedOrClosed() || isAbortError(err) || isDatabaseClosedError(err)) {
          return;
        }
        this.options.onError?.(err);
      });
    }, this.drainIntervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async waitForIdle(): Promise<void> {
    if (this.inFlightDrain) {
      await this.inFlightDrain.catch(() => {});
    }
  }

  private isHaltedOrClosed(): boolean {
    return Boolean(this.options.isStopped?.() || this.options.store.isClosed?.());
  }

  private shouldPause(): boolean {
    return Boolean(
      this.isHaltedOrClosed() ||
        this.options.isPaused?.() ||
        this.options.updateGate.isIngestionPaused(),
    );
  }

  computeBackoffDelayMs(attempts: number, retryAfterSec?: number): number {
    const baseDelay =
      retryAfterSec !== undefined
        ? Math.max(0, retryAfterSec * 1000)
        : Math.min(this.maxBackoffMs, this.baseBackoffMs * Math.pow(2, Math.max(0, attempts)));
    const boundedRand = Math.min(1, Math.max(0, this.random()));
    const jitter = Math.round(baseDelay * this.jitterRatio * boundedRand);
    return baseDelay + jitter;
  }

  async drainOnce(): Promise<DrainResult> {
    if (this.inFlightDrain) {
      return await this.inFlightDrain;
    }

    const task = runInLoopScope(this, () => this.runDrainInternal());
    this.inFlightDrain = task;
    try {
      return await task;
    } finally {
      if (this.inFlightDrain === task) {
        this.inFlightDrain = null;
      }
    }
  }

  private async runDrainInternal(): Promise<DrainResult> {
    if (this.shouldPause()) {
      return { drained: 0, quarantined: 0, blockedBy: "paused", receipts: [] };
    }

    try {
      this.options.store.evictSpool({
        maxAgeMs: this.maxSpoolAgeMs,
        maxBytes: this.maxSpoolBytes,
        nowMs: this.now(),
      });
    } catch (err) {
      if (isDatabaseClosedError(err) && this.isHaltedOrClosed()) {
        return { drained: 0, quarantined: 0, blockedBy: "paused", receipts: [] };
      }
      throw err;
    }

    let totalDrained = 0;
    let totalQuarantined = 0;
    const allReceipts: SanitizedReceiptSummary[] = [];

    while (!this.shouldPause()) {
      const nowMs = this.now();
      let cachedPolicy: InstallationPolicyResponse | undefined;
      let maxEvents = MAX_EVENTS_PER_BATCH;
      let rows: SpoolEventRow[];
      try {
        cachedPolicy = this.options.store.getPolicyCache()?.policy;
        maxEvents = Math.max(
          1,
          Math.min(
            MAX_EVENTS_PER_BATCH,
            cachedPolicy?.limits.maxEventsPerBatch ?? MAX_EVENTS_PER_BATCH,
          ),
        );
        // Strict FIFO: always inspect from the absolute head (lowest seq) without skipping.
        rows = this.options.store.peekHeadSpoolEvents(maxEvents);
      } catch (err) {
        if (isDatabaseClosedError(err) && this.isHaltedOrClosed()) {
          return {
            drained: totalDrained,
            quarantined: totalQuarantined,
            blockedBy: "paused",
            receipts: allReceipts,
          };
        }
        throw err;
      }

      const maxBytes = Math.max(
        1,
        Math.min(MAX_BATCH_BYTES, cachedPolicy?.limits.maxBatchBytes ?? MAX_BATCH_BYTES),
      );

      if (rows.length === 0) {
        if (totalDrained > 0 && !this.isHaltedOrClosed()) {
          await this.options.onStatusHint?.("connected");
        }
        return {
          drained: totalDrained,
          quarantined: totalQuarantined,
          blockedBy: "empty",
          receipts: allReceipts,
        };
      }

      const head = rows[0]!;
      if (head.nextAttemptAtMs > nowMs) {
        return {
          drained: totalDrained,
          quarantined: totalQuarantined,
          blockedBy: "backoff",
          nextAttemptAtMs: head.nextAttemptAtMs,
          receipts: allReceipts,
        };
      }

      const validEntries: ParsedSpoolEntry[] = [];
      const corruptRows: SpoolEventRow[] = [];
      for (const row of rows) {
        try {
          const parsed = IngestEventUnionSchema.safeParse(JSON.parse(row.payloadJson));
          if (!parsed.success) {
            corruptRows.push(row);
          } else {
            validEntries.push({ row, event: parsed.data });
          }
        } catch {
          corruptRows.push(row);
        }
      }

      if (corruptRows.length > 0) {
        await this.quarantineRows(corruptRows, "invalid_schema");
        totalQuarantined += corruptRows.length;
        continue;
      }

      const batches = splitEventsIntoBatches(
        validEntries.map((entry) => entry.event),
        maxEvents,
        maxBytes,
      );
      const firstBatch = batches[0];
      if (!firstBatch || firstBatch.length === 0) {
        break;
      }

      const slice = validEntries.slice(0, firstBatch.length);
      const outcome = await this.sendBatchWithRecovery(slice);
      totalDrained += outcome.drained;
      totalQuarantined += outcome.quarantined;
      allReceipts.push(...outcome.receipts);

      if (outcome.kind === "blocked") {
        return {
          drained: totalDrained,
          quarantined: totalQuarantined,
          blockedBy: outcome.blockedBy,
          nextAttemptAtMs: outcome.nextAttemptAtMs,
          receipts: allReceipts,
        };
      }
    }

    return {
      drained: totalDrained,
      quarantined: totalQuarantined,
      blockedBy: "paused",
      receipts: allReceipts,
    };
  }

  private async quarantineRows(
    rows: readonly SpoolEventRow[],
    reasonCode: string,
    markUnrecoverableGap = false,
  ): Promise<void> {
    if (rows.length === 0 || this.isHaltedOrClosed()) {
      return;
    }
    const sanitizedReason = sanitizeErrorCode(reasonCode);
    try {
      this.options.store.moveSpoolEventsToQuarantine(
        rows.map((row) => ({
          seq: row.seq,
          sourceEventId: row.sourceEventId,
          reasonCode: sanitizedReason,
          payloadJson: row.payloadJson,
        })),
        { nowMs: this.now(), markUnrecoverableGap },
      );
    } catch (err) {
      if (isDatabaseClosedError(err) && this.isHaltedOrClosed()) {
        return;
      }
      throw err;
    }
    if (this.isHaltedOrClosed()) {
      return;
    }
    await this.options.onQuarantined?.(
      rows.map((row) => ({
        sourceEventId: row.sourceEventId,
        reasonCode: sanitizedReason,
      })),
    );
  }

  private toSanitizedReceipts(response: IngestEventsBatchResponse): SanitizedReceiptSummary[] {
    const acceptedAt = new Date(this.now()).toISOString();
    return response.receipts.map((r) => ({
      receiptId: r.receiptId,
      status: r.status,
      acceptedAt,
    }));
  }

  private async sendBatchWithRecovery(
    slice: readonly ParsedSpoolEntry[],
    retriedAuth = false,
  ): Promise<BatchSendOutcome> {
    if (slice.length === 0) {
      return { kind: "continue", drained: 0, quarantined: 0, receipts: [] };
    }
    if (this.isHaltedOrClosed()) {
      return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
    }
    if (this.shouldPause()) {
      return { kind: "blocked", blockedBy: "error_reaction", drained: 0, quarantined: 0, receipts: [] };
    }

    try {
      const response = await this.options.client.ingestEvents(slice.map((entry) => entry.event));
      if (this.isHaltedOrClosed()) {
        return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
      }
      const seqs = slice.map((entry) => entry.row.seq);
      let delivered = 0;
      try {
        delivered = this.options.store.markSpoolBatchDelivered(seqs);
      } catch (err) {
        if (isDatabaseClosedError(err) && this.isHaltedOrClosed()) {
          return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
        }
        throw err;
      }
      const receipts = this.toSanitizedReceipts(response);
      if (receipts.length > 0 && !this.isHaltedOrClosed()) {
        await this.options.onReceipts?.(receipts);
      }
      return {
        kind: "delivered",
        drained: delivered,
        quarantined: 0,
        receipts,
      };
    } catch (err) {
      if (
        this.isHaltedOrClosed() ||
        (isAbortError(err) && this.options.isStopped?.()) ||
        (isDatabaseClosedError(err) && this.isHaltedOrClosed())
      ) {
        return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
      }

      if (this.options.errorHandler) {
        const reaction = await this.options.errorHandler.handleError(err);
        if (reaction.handled) {
          if (reaction.action === "retry_once" && !retriedAuth && !this.isHaltedOrClosed()) {
            return await this.sendBatchWithRecovery(slice, true);
          }
          return {
            kind: "blocked",
            blockedBy: "error_reaction",
            drained: 0,
            quarantined: 0,
            receipts: [],
          };
        }
        if (this.isHaltedOrClosed()) {
          return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
        }
      }

      if (err instanceof IngestionApiClientError) {
        if (err.status === 413 || err.code === "payload_too_large") {
          if (slice.length > 1) {
            const mid = Math.floor(slice.length / 2);
            return await this.sendBatchWithRecovery(slice.slice(0, mid), retriedAuth);
          }
          await this.quarantineRows([slice[0]!.row], "payload_too_large", true);
          return {
            kind: "continue",
            drained: 0,
            quarantined: 1,
            receipts: [],
          };
        }

        if (
          err.status === 409 ||
          err.code === "event_conflict" ||
          err.status === 400 ||
          err.code === "invalid_schema"
        ) {
          const reasonCode =
            err.code === "event_conflict" || err.status === 409
              ? "event_conflict"
              : "invalid_schema";

          if (err.sourceEventId) {
            const offending = slice.find(
              (entry) => entry.row.sourceEventId === err.sourceEventId,
            );
            if (offending) {
              await this.quarantineRows([offending.row], reasonCode);
              return {
                kind: "continue",
                drained: 0,
                quarantined: 1,
                receipts: [],
              };
            }
          }

          if (slice.length === 1) {
            await this.quarantineRows([slice[0]!.row], reasonCode);
            return {
              kind: "continue",
              drained: 0,
              quarantined: 1,
              receipts: [],
            };
          }

          // Binary bisect in strict FIFO order: test left half first.
          const mid = Math.floor(slice.length / 2);
          const leftResult = await this.sendBatchWithRecovery(slice.slice(0, mid), retriedAuth);
          if (leftResult.kind === "blocked") {
            return leftResult;
          }
          if (leftResult.quarantined > 0) {
            // Left half contained and quarantined the offending item; continue main FIFO loop.
            return leftResult;
          }
          // Left half delivered cleanly; offending item is in the right half.
          const rightResult = await this.sendBatchWithRecovery(slice.slice(mid), retriedAuth);
          if (rightResult.kind === "blocked") {
            return {
              ...rightResult,
              drained: leftResult.drained + rightResult.drained,
              quarantined: leftResult.quarantined + rightResult.quarantined,
              receipts: [...leftResult.receipts, ...rightResult.receipts],
            };
          }
          return {
            kind: "continue",
            drained: leftResult.drained + rightResult.drained,
            quarantined: leftResult.quarantined + rightResult.quarantined,
            receipts: [...leftResult.receipts, ...rightResult.receipts],
          };
        }

        if (err.status === 429 || err.code === "rate_limited") {
          if (this.isHaltedOrClosed()) {
            return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
          }
          const nowMs = this.now();
          const delayMs = this.computeBackoffDelayMs(slice[0]!.row.attempts, err.retryAfterSec);
          const nextAttemptAtMs = nowMs + delayMs;
          try {
            this.options.store.markSpoolBatchFailed(
              slice.map((entry) => entry.row.seq),
              nextAttemptAtMs,
              "rate_limited",
            );
          } catch (dbErr) {
            if (isDatabaseClosedError(dbErr) && this.isHaltedOrClosed()) {
              return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
            }
            throw dbErr;
          }
          if (!this.isHaltedOrClosed()) {
            await this.options.onStatusHint?.("reconnecting", "rate_limited");
          }
          return {
            kind: "blocked",
            blockedBy: "rate_limited",
            drained: 0,
            quarantined: 0,
            nextAttemptAtMs,
            receipts: [],
          };
        }
      }

      if (this.isHaltedOrClosed()) {
        return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
      }

      // 5xx or transient network/sleep error -> jittered exponential backoff preserving FIFO order.
      const nowMs = this.now();
      const errorCode = sanitizeErrorCode(err);
      const delayMs = this.computeBackoffDelayMs(slice[0]!.row.attempts);
      const nextAttemptAtMs = nowMs + delayMs;
      try {
        this.options.store.markSpoolBatchFailed(
          slice.map((entry) => entry.row.seq),
          nextAttemptAtMs,
          errorCode,
        );
      } catch (dbErr) {
        if (isDatabaseClosedError(dbErr) && this.isHaltedOrClosed()) {
          return { kind: "blocked", blockedBy: "paused", drained: 0, quarantined: 0, receipts: [] };
        }
        throw dbErr;
      }
      if (!this.isHaltedOrClosed()) {
        await this.options.onStatusHint?.("reconnecting", errorCode);
      }
      return {
        kind: "blocked",
        blockedBy: "backoff",
        drained: 0,
        quarantined: 0,
        nextAttemptAtMs,
        receipts: [],
      };
    }
  }
}
