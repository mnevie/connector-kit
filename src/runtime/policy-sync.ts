import type { IngestionClient } from "@mnevie/ingestion-client";
import type { InstallationPolicyResponse } from "@mnevie/ingestion-protocol";
import type { EncryptedConnectorStore } from "../storage/encrypted-db.js";
import type { ErrorReactionHandler } from "./error-handler.js";
import type { MandatoryUpdateGate } from "./update-gate.js";

export const DEFAULT_POLICY_POLL_INTERVAL_MS = 300_000;

export interface PolicySyncResult {
  policy: InstallationPolicyResponse | null;
  etag: string | null;
  notModified: boolean;
  halted: boolean;
}

export interface PolicySyncManagerOptions {
  store: EncryptedConnectorStore;
  client: Pick<IngestionClient, "getInstallation">;
  updateGate: MandatoryUpdateGate;
  errorHandler?: ErrorReactionHandler;
  pollIntervalMs?: number;
  isStopped?: () => boolean;
  isPaused?: () => boolean;
  onPolicyApplied?: (
    policy: InstallationPolicyResponse,
    meta: { etag: string | null; notModified: boolean },
  ) => Promise<void> | void;
  onError?: (err: unknown) => void;
}

export class PolicySyncManager {
  private readonly options: PolicySyncManagerOptions;
  private readonly pollIntervalMs: number;
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlightSync: Promise<PolicySyncResult> | null = null;

  constructor(options: PolicySyncManagerOptions) {
    this.options = options;
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLICY_POLL_INTERVAL_MS;
  }

  getCachedPolicy(): InstallationPolicyResponse | null {
    try {
      return this.options.store.getPolicyCache()?.policy ?? null;
    } catch {
      return null;
    }
  }

  start(): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      if (this.options.isStopped?.() || this.options.isPaused?.()) {
        return;
      }
      void this.syncNow().catch((err) => {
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

  async syncNow(): Promise<PolicySyncResult> {
    if (this.inFlightSync) {
      return await this.inFlightSync;
    }

    const task = this.runSyncInternal();
    this.inFlightSync = task;
    try {
      return await task;
    } finally {
      this.inFlightSync = null;
    }
  }

  async refreshNow(): Promise<InstallationPolicyResponse | null> {
    const result = await this.syncNow();
    return result.policy;
  }

  private async runSyncInternal(): Promise<PolicySyncResult> {
    if (this.options.isStopped?.()) {
      return {
        policy: this.getCachedPolicy(),
        etag: null,
        notModified: true,
        halted: true,
      };
    }

    const cached = this.options.store.getPolicyCache();
    let retriedAuth = false;

    while (true) {
      try {
        const res = await this.options.client.getInstallation(
          cached?.etag ? { ifNoneMatch: cached.etag } : undefined,
        );

        if (res.notModified) {
          const effectivePolicy = cached?.policy ?? null;
          if (effectivePolicy) {
            await this.options.updateGate.enforcePolicyMinVersion(
              effectivePolicy.minClientVersion,
            );
            await this.options.onPolicyApplied?.(effectivePolicy, {
              etag: res.etag ?? cached?.etag ?? null,
              notModified: true,
            });
          }
          return {
            policy: effectivePolicy,
            etag: res.etag ?? cached?.etag ?? null,
            notModified: true,
            halted: false,
          };
        }

        this.options.store.setPolicyCache(res.etag, res.policy);
        const existingMeta = this.options.store.getInstallationMetadata();
        if (existingMeta) {
          this.options.store.upsertInstallationMetadata({
            ...existingMeta,
            installationId: res.policy.installationId,
            generation: res.policy.generation,
          });
        }

        await this.options.updateGate.enforcePolicyMinVersion(res.policy.minClientVersion);
        await this.options.onPolicyApplied?.(res.policy, {
          etag: res.etag,
          notModified: false,
        });

        return {
          policy: res.policy,
          etag: res.etag,
          notModified: false,
          halted: false,
        };
      } catch (err) {
        if (this.options.errorHandler) {
          const reaction = await this.options.errorHandler.handleError(err);
          if (reaction.handled) {
            if (reaction.action === "retry_once" && !retriedAuth) {
              retriedAuth = true;
              continue;
            }
            return {
              policy: null,
              etag: null,
              notModified: false,
              halted: true,
            };
          }
        }
        throw err;
      }
    }
  }
}
