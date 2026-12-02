import type { IngestionClient } from "@mnevie/ingestion-client";
import type {
  InstallationStatus,
  InstallationStatusAckResponse,
} from "@mnevie/ingestion-protocol";
import { sanitizeErrorCode } from "../diagnostics/sanitizer.js";
import type { ConnectorShell, ConnectorShellStatus } from "../shell/connector-shell.js";
import {
  DEFAULT_MAX_SPOOL_AGE_MS,
  DEFAULT_MAX_SPOOL_BYTES,
  type EncryptedConnectorStore,
} from "../storage/encrypted-db.js";
import type { ErrorReactionHandler } from "./error-handler.js";
import { isAbortError, isDatabaseClosedError } from "./runtime-errors.js";

export const DEFAULT_HEARTBEAT_INTERVAL_MS = 60_000;

export interface StatusHeartbeatLoopOptions {
  store: EncryptedConnectorStore;
  client: Pick<IngestionClient, "updateStatus">;
  clientVersion: string;
  errorHandler?: ErrorReactionHandler;
  shell?: ConnectorShell;
  heartbeatIntervalMs?: number;
  maxSpoolAgeMs?: number;
  maxSpoolBytes?: number;
  now?: () => number;
  getStatus: () => ConnectorShellStatus;
  getLastError?: () => unknown;
  isStopped?: () => boolean;
  onAck?: (ack: InstallationStatusAckResponse) => Promise<void> | void;
  onError?: (err: unknown) => void;
}

export function mapShellStatusToInstallationStatus(
  status: ConnectorShellStatus,
): InstallationStatus {
  if (status === "update_required") {
    return "paused";
  }
  if (status === "takeover_displaced") {
    return "disconnected";
  }
  return status;
}

export class StatusHeartbeatLoop {
  private readonly options: StatusHeartbeatLoopOptions;
  private readonly heartbeatIntervalMs: number;
  private readonly maxSpoolAgeMs: number;
  private readonly maxSpoolBytes: number;
  private readonly now: () => number;
  private timer: ReturnType<typeof setInterval> | null = null;
  private heartbeatChain: Promise<InstallationStatusAckResponse | null> = Promise.resolve(null);

  constructor(options: StatusHeartbeatLoopOptions) {
    this.options = options;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS;
    this.maxSpoolAgeMs = options.maxSpoolAgeMs ?? DEFAULT_MAX_SPOOL_AGE_MS;
    this.maxSpoolBytes = options.maxSpoolBytes ?? DEFAULT_MAX_SPOOL_BYTES;
    this.now = options.now ?? (() => Date.now());
  }

  start(): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      if (this.isHaltedOrClosed()) {
        return;
      }
      void this.sendHeartbeatNow().catch((err) => {
        if (this.isHaltedOrClosed() || isAbortError(err) || isDatabaseClosedError(err)) {
          return;
        }
        this.options.onError?.(err);
      });
    }, this.heartbeatIntervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async waitForIdle(): Promise<void> {
    await this.heartbeatChain.catch(() => {});
  }

  private isHaltedOrClosed(): boolean {
    return Boolean(this.options.isStopped?.() || this.options.store.isClosed?.());
  }

  async sendHeartbeatNow(
    overrideStatus?: InstallationStatus,
    overrideErrorCode?: string,
  ): Promise<InstallationStatusAckResponse | null> {
    const next = this.heartbeatChain.then(
      () => this.runHeartbeatInternal(overrideStatus, overrideErrorCode),
      () => this.runHeartbeatInternal(overrideStatus, overrideErrorCode),
    );
    this.heartbeatChain = next;
    return await next;
  }

  private async runHeartbeatInternal(
    overrideStatus?: InstallationStatus,
    overrideErrorCode?: string,
  ): Promise<InstallationStatusAckResponse | null> {
    if (this.isHaltedOrClosed()) {
      return null;
    }

    const nowMs = this.now();
    let metrics: ReturnType<EncryptedConnectorStore["getSpoolMetrics"]>;
    try {
      this.options.store.evictSpool({
        maxAgeMs: this.maxSpoolAgeMs,
        maxBytes: this.maxSpoolBytes,
        nowMs,
      });
      metrics = this.options.store.getSpoolMetrics(nowMs);
    } catch (err) {
      if (isDatabaseClosedError(err) && this.isHaltedOrClosed()) {
        return null;
      }
      throw err;
    }
    const status =
      overrideStatus ?? mapShellStatusToInstallationStatus(this.options.getStatus());

    const rawError = overrideErrorCode ?? this.options.getLastError?.();
    const errorCode =
      status === "connected" || rawError === undefined || rawError === null
        ? undefined
        : sanitizeErrorCode(rawError);

    let retriedAuth = false;
    while (true) {
      if (this.isHaltedOrClosed()) {
        return null;
      }
      try {
        const ack = await this.options.client.updateStatus({
          status,
          ...(errorCode ? { errorCode } : {}),
          clientVersion: this.options.clientVersion,
          lastSeenAt: new Date(nowMs).toISOString(),
          queueAgeSec: metrics.queueAgeSec,
          queueOverflow: metrics.queueOverflow,
          unrecoverableGap: metrics.unrecoverableGap,
        });

        if (this.isHaltedOrClosed()) {
          return null;
        }

        try {
          this.options.store.markSpoolTelemetryReported(nowMs);
        } catch (dbErr) {
          if (isDatabaseClosedError(dbErr) && this.isHaltedOrClosed()) {
            return null;
          }
          throw dbErr;
        }
        if (this.isHaltedOrClosed()) {
          return null;
        }
        await this.options.shell?.setState({
          queuedEvents: metrics.count,
          queueAgeSec: metrics.queueAgeSec,
        });
        if (this.isHaltedOrClosed()) {
          return null;
        }
        await this.options.onAck?.(ack);
        return this.isHaltedOrClosed() ? null : ack;
      } catch (err) {
        if (
          this.isHaltedOrClosed() ||
          (isAbortError(err) && this.options.isStopped?.()) ||
          (isDatabaseClosedError(err) && this.isHaltedOrClosed())
        ) {
          return null;
        }
        if (this.options.errorHandler) {
          const reaction = await this.options.errorHandler.handleError(err);
          if (reaction.handled) {
            if (reaction.action === "retry_once" && !retriedAuth && !this.isHaltedOrClosed()) {
              retriedAuth = true;
              continue;
            }
            return null;
          }
          if (this.isHaltedOrClosed()) {
            return null;
          }
        }
        throw err;
      }
    }
  }
}
