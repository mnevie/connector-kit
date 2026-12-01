import { IngestionApiClientError } from "@mnevie/ingestion-client";
import { compareSemver } from "../platform/updater.js";
import type { UpdaterAdapter, UpdateVerificationResult } from "../platform/types.js";

export interface MandatoryUpdateGateState {
  updateRequired: boolean;
  ingestionPaused: boolean;
  currentClientVersion: string;
  requiredMinClientVersion: string | null;
  lastVerification: UpdateVerificationResult | null;
}

export interface MandatoryUpdateGateOptions {
  currentClientVersion: string;
  updater: UpdaterAdapter;
  onStateChange?: (state: MandatoryUpdateGateState) => Promise<void> | void;
}

export function isConnectorTooOldError(err: unknown): err is IngestionApiClientError {
  return (
    err instanceof IngestionApiClientError &&
    (err.status === 426 || err.code === "connector_too_old")
  );
}

export class MandatoryUpdateGate {
  private readonly updater: UpdaterAdapter;
  private readonly onStateChange?: (state: MandatoryUpdateGateState) => Promise<void> | void;
  private state: MandatoryUpdateGateState;

  constructor(options: MandatoryUpdateGateOptions) {
    this.updater = options.updater;
    this.onStateChange = options.onStateChange;
    this.state = {
      updateRequired: false,
      ingestionPaused: false,
      currentClientVersion: options.currentClientVersion,
      requiredMinClientVersion: null,
      lastVerification: null,
    };
  }

  getState(): MandatoryUpdateGateState {
    return { ...this.state };
  }

  isIngestionPaused(): boolean {
    return this.state.ingestionPaused;
  }

  evaluateMinClientVersion(minClientVersion: string | null | undefined): boolean {
    if (!minClientVersion) {
      return false;
    }
    const cmp = compareSemver(this.state.currentClientVersion, minClientVersion);
    return cmp !== null && cmp < 0;
  }

  async enforcePolicyMinVersion(minClientVersion: string): Promise<UpdateVerificationResult | null> {
    if (!this.evaluateMinClientVersion(minClientVersion)) {
      return null;
    }
    return await this.triggerMandatoryUpdate(minClientVersion);
  }

  async handleApiError(err: unknown): Promise<boolean> {
    if (!isConnectorTooOldError(err)) {
      return false;
    }
    await this.triggerMandatoryUpdate(err.minClientVersion ?? null);
    return true;
  }

  async triggerMandatoryUpdate(
    minClientVersion: string | null,
  ): Promise<UpdateVerificationResult | null> {
    this.state = {
      ...this.state,
      updateRequired: true,
      ingestionPaused: true,
      requiredMinClientVersion: minClientVersion ?? this.state.requiredMinClientVersion,
    };
    await this.onStateChange?.(this.getState());

    const verification = await this.updater.checkForUpdates();
    this.state = {
      ...this.state,
      lastVerification: verification,
    };
    await this.onStateChange?.(this.getState());
    return verification;
  }
}
