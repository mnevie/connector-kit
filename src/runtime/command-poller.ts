import { IngestionApiClientError, IngestionClient } from "@mnevie/ingestion-client";
import type {
  CommandType,
  InstallationPolicyResponse,
  LeasedCommand,
} from "@mnevie/ingestion-protocol";
import { sanitizeErrorCode } from "../diagnostics/sanitizer.js";
import type { ErrorReactionHandler } from "./error-handler.js";
import { isAbortError, isDatabaseClosedError } from "./runtime-errors.js";
import type { PolicySyncManager } from "./policy-sync.js";

export const DEFAULT_COMMAND_POLL_INTERVAL_MS = 15_000;
const MAX_PROCESSED_IDS = 500;

export interface ExecutedCommandRecord {
  itemId: string;
  command: CommandType;
  outcome: "completed" | "failed" | "deduplicated";
  ackSent: boolean;
  errorCode?: string;
}

export interface CommandInboxPollerOptions {
  baseUrl?: string;
  clientVersion: string;
  fetchImpl?: typeof fetch;
  client: Pick<IngestionClient, "leaseCommands" | "completeCommand">;
  getActiveToken: () => Promise<string | null>;
  policySync: Pick<PolicySyncManager, "refreshNow">;
  executeWipe: (params: {
    reason: string;
    takeover: boolean;
    captureToken?: boolean;
  }) => Promise<{ wiped: boolean; capturedToken: string | null }>;
  onPauseCapture: (reason: string) => Promise<void> | void;
  onConfigChanged?: (policy: InstallationPolicyResponse | null) => Promise<void> | void;
  errorHandler?: ErrorReactionHandler;
  pollIntervalMs?: number;
  maxItems?: number;
  leaseDurationSec?: number;
  isStopped?: () => boolean;
  onError?: (err: unknown) => void;
}

export class CommandInboxPoller {
  private readonly options: CommandInboxPollerOptions;
  private readonly pollIntervalMs: number;
  private readonly maxItems: number;
  private readonly leaseDurationSec: number;
  private readonly processedItemIds = new Set<string>();
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlightPoll: Promise<ExecutedCommandRecord[]> | null = null;

  constructor(options: CommandInboxPollerOptions) {
    this.options = options;
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_COMMAND_POLL_INTERVAL_MS;
    this.maxItems = options.maxItems ?? 10;
    this.leaseDurationSec = options.leaseDurationSec ?? 60;
  }

  start(): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      if (this.options.isStopped?.()) {
        return;
      }
      void this.pollOnce().catch((err) => {
        if (this.options.isStopped?.() || isAbortError(err) || isDatabaseClosedError(err)) {
          return;
        }
        this.options.onError?.(err);
      });
    }, this.pollIntervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async waitForIdle(): Promise<void> {
    if (this.inFlightPoll) {
      await this.inFlightPoll.catch(() => {});
    }
  }

  private rememberProcessed(itemId: string): void {
    this.processedItemIds.add(itemId);
    if (this.processedItemIds.size > MAX_PROCESSED_IDS) {
      const oldest = this.processedItemIds.values().next().value;
      if (oldest !== undefined) {
        this.processedItemIds.delete(oldest);
      }
    }
  }

  async pollOnce(): Promise<ExecutedCommandRecord[]> {
    if (this.inFlightPoll) {
      return await this.inFlightPoll;
    }

    const task = this.runPollInternal();
    this.inFlightPoll = task;
    try {
      return await task;
    } finally {
      if (this.inFlightPoll === task) {
        this.inFlightPoll = null;
      }
    }
  }

  private async runPollInternal(): Promise<ExecutedCommandRecord[]> {
    if (this.options.isStopped?.()) {
      return [];
    }

    let leasedItems: LeasedCommand[] = [];
    let retriedAuth = false;

    while (true) {
      if (this.options.isStopped?.()) {
        return [];
      }
      try {
        const res = await this.options.client.leaseCommands({
          maxItems: this.maxItems,
          leaseDurationSec: this.leaseDurationSec,
        });
        if (this.options.isStopped?.()) {
          return [];
        }
        leasedItems = res.items;
        break;
      } catch (err) {
        if (
          this.options.isStopped?.() ||
          isAbortError(err) ||
          isDatabaseClosedError(err)
        ) {
          return [];
        }
        if (this.options.errorHandler) {
          const reaction = await this.options.errorHandler.handleError(err);
          if (reaction.handled) {
            if (reaction.action === "retry_once" && !retriedAuth && !this.options.isStopped?.()) {
              retriedAuth = true;
              continue;
            }
            return [];
          }
          if (this.options.isStopped?.()) {
            return [];
          }
        }
        throw err;
      }
    }

    const results: ExecutedCommandRecord[] = [];
    for (const item of leasedItems) {
      if (this.options.isStopped?.()) {
        break;
      }
      const record = await this.executeCommand(item);
      results.push(record);
      if (
        item.command === "disconnect" ||
        item.command === "purge" ||
        item.command === "takeover"
      ) {
        break;
      }
    }
    return results;
  }

  private async completeWithTokenBestEffort(
    item: LeasedCommand,
    request: { outcome: "completed" | "failed"; errorCode?: string },
    tokenOverride: string | null,
  ): Promise<boolean> {
    if (!tokenOverride && this.options.isStopped?.()) {
      return false;
    }
    try {
      if (tokenOverride) {
        const oneShotClient = new IngestionClient({
          baseUrl: this.options.baseUrl,
          clientVersion: this.options.clientVersion,
          getAccessToken: () => tokenOverride,
          fetchImpl: this.options.fetchImpl,
        });
        await oneShotClient.completeCommand(item.itemId, {
          leaseToken: item.leaseToken,
          ...request,
        });
      } else {
        await this.options.client.completeCommand(item.itemId, {
          leaseToken: item.leaseToken,
          ...request,
        });
      }
      return true;
    } catch (err) {
      if (
        this.options.isStopped?.() &&
        (isAbortError(err) || isDatabaseClosedError(err))
      ) {
        return false;
      }
      if (
        err instanceof IngestionApiClientError &&
        (err.status === 401 ||
          err.status === 403 ||
          err.code === "installation_revoked" ||
          err.code === "stale_generation" ||
          err.code === "tenant_deleted" ||
          err.code === "unauthenticated")
      ) {
        return false;
      }
      this.options.onError?.(err);
      return false;
    }
  }

  private async completeNormalCommand(
    item: LeasedCommand,
    request: { outcome: "completed" | "failed"; errorCode?: string },
  ): Promise<boolean> {
    let retriedAuth = false;
    while (true) {
      if (this.options.isStopped?.()) {
        return false;
      }
      try {
        await this.options.client.completeCommand(item.itemId, {
          leaseToken: item.leaseToken,
          ...request,
        });
        return true;
      } catch (err) {
        if (this.options.isStopped?.() || isAbortError(err) || isDatabaseClosedError(err)) {
          return false;
        }
        if (this.options.errorHandler) {
          const reaction = await this.options.errorHandler.handleError(err);
          if (reaction.handled) {
            if (reaction.action === "retry_once" && !retriedAuth && !this.options.isStopped?.()) {
              retriedAuth = true;
              continue;
            }
            return false;
          }
        }
        if (!this.options.isStopped?.()) {
          this.options.onError?.(err);
        }
        return false;
      }
    }
  }

  private async executeCommand(item: LeasedCommand): Promise<ExecutedCommandRecord> {
    if (this.processedItemIds.has(item.itemId)) {
      const ackSent = await this.completeNormalCommand(item, { outcome: "completed" });
      return {
        itemId: item.itemId,
        command: item.command,
        outcome: "deduplicated",
        ackSent,
      };
    }

    if (
      item.command === "disconnect" ||
      item.command === "purge" ||
      item.command === "takeover"
    ) {
      // Snapshot Bearer token BEFORE wiping safeStorage/SQLite so best-effort :complete still authenticates.
      let capturedToken: string | null = null;
      try {
        capturedToken = await this.options.getActiveToken();
      } catch {
        capturedToken = null;
      }

      try {
        const wipeResult = await this.options.executeWipe({
          reason: item.command,
          takeover: item.command === "takeover",
          captureToken: true,
        });
        this.rememberProcessed(item.itemId);
        const tokenToUse = capturedToken ?? wipeResult.capturedToken;
        const ackSent = await this.completeWithTokenBestEffort(
          item,
          { outcome: "completed" },
          tokenToUse,
        );
        return {
          itemId: item.itemId,
          command: item.command,
          outcome: "completed",
          ackSent,
        };
      } catch (err) {
        const errorCode = sanitizeErrorCode(err);
        const ackSent = await this.completeWithTokenBestEffort(
          item,
          { outcome: "failed", errorCode },
          capturedToken,
        );
        if (
          !(
            this.options.isStopped?.() &&
            (isAbortError(err) || isDatabaseClosedError(err))
          )
        ) {
          this.options.onError?.(err);
        }
        return {
          itemId: item.itemId,
          command: item.command,
          outcome: "failed",
          ackSent,
          errorCode,
        };
      }
    }

    try {
      if (item.command === "stop") {
        await this.options.onPauseCapture("stop");
      } else if (item.command === "config_changed") {
        const policy = await this.options.policySync.refreshNow();
        if (this.options.isStopped?.()) {
          return {
            itemId: item.itemId,
            command: item.command,
            outcome: "failed",
            ackSent: false,
          };
        }
        await this.options.onConfigChanged?.(policy);
      }
      if (this.options.isStopped?.()) {
        return {
          itemId: item.itemId,
          command: item.command,
          outcome: "failed",
          ackSent: false,
        };
      }
      this.rememberProcessed(item.itemId);
      const ackSent = await this.completeNormalCommand(item, { outcome: "completed" });
      return {
        itemId: item.itemId,
        command: item.command,
        outcome: "completed",
        ackSent,
      };
    } catch (err) {
      if (
        this.options.isStopped?.() &&
        (isAbortError(err) || isDatabaseClosedError(err))
      ) {
        return {
          itemId: item.itemId,
          command: item.command,
          outcome: "failed",
          ackSent: false,
        };
      }
      const errorCode = sanitizeErrorCode(err);
      const ackSent = await this.completeNormalCommand(item, {
        outcome: "failed",
        errorCode,
      });
      if (!this.options.isStopped?.()) {
        this.options.onError?.(err);
      }
      return {
        itemId: item.itemId,
        command: item.command,
        outcome: "failed",
        ackSent,
        errorCode,
      };
    }
  }
}
