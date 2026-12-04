import { IngestionApiClientError } from "@mnevie/ingestion-client";
import { OAuthAuthError } from "../auth/errors.js";
import type { TokenProvider } from "../auth/types.js";
import { sanitizeErrorCode } from "../diagnostics/sanitizer.js";
import type { MandatoryUpdateGate } from "./update-gate.js";

export type ErrorReactionResult =
  | { handled: true; action: "retry_once" }
  | { handled: true; action: "wiped"; reason: string; takeover: boolean }
  | { handled: true; action: "paused_update_required"; minClientVersion: string | null }
  | { handled: true; action: "paused_requires_reconnect"; errorCode: string }
  | { handled: false };

export interface ErrorReactionHandlerOptions {
  tokenProvider: Pick<TokenProvider, "forceRefresh">;
  updateGate: MandatoryUpdateGate;
  executeWipe: (params: {
    reason: string;
    takeover: boolean;
    captureToken?: boolean;
  }) => Promise<{ wiped: boolean; capturedToken: string | null }>;
  isStopped?: () => boolean;
  onRequiresReconnect?: (params: { errorCode: string; reason: string }) => Promise<void> | void;
  onErrorRecorded?: (entry: { timestamp: string; error: unknown; httpStatus?: number }) => void;
  now?: () => number;
}

export function isTransientOAuthError(err: unknown): boolean {
  if (!(err instanceof OAuthAuthError)) {
    return true;
  }
  return (
    err.reason === "oauth_exchange_failed" &&
    err.httpStatus !== undefined &&
    (err.httpStatus === 429 || err.httpStatus >= 500)
  );
}

export class ErrorReactionHandler {
  private readonly options: ErrorReactionHandlerOptions;
  private readonly now: () => number;

  constructor(options: ErrorReactionHandlerOptions) {
    this.options = options;
    this.now = options.now ?? (() => Date.now());
  }

  async handleError(err: unknown): Promise<ErrorReactionResult> {
    const httpStatus =
      err instanceof IngestionApiClientError
        ? err.status
        : err instanceof OAuthAuthError
          ? err.httpStatus
          : undefined;
    this.options.onErrorRecorded?.({
      timestamp: new Date(this.now()).toISOString(),
      error: err,
      ...(httpStatus !== undefined ? { httpStatus } : {}),
    });

    if (err instanceof IngestionApiClientError) {
      if (err.status === 426 || err.code === "connector_too_old") {
        await this.options.updateGate.handleApiError(err);
        return {
          handled: true,
          action: "paused_update_required",
          minClientVersion: err.minClientVersion ?? null,
        };
      }

      if (err.code === "installation_revoked" || err.code === "tenant_deleted") {
        await this.options.executeWipe({
          reason: err.code,
          takeover: false,
          captureToken: false,
        });
        return {
          handled: true,
          action: "wiped",
          reason: err.code,
          takeover: false,
        };
      }

      if (err.code === "stale_generation") {
        await this.options.executeWipe({
          reason: "stale_generation",
          takeover: true,
          captureToken: false,
        });
        return {
          handled: true,
          action: "wiped",
          reason: "stale_generation",
          takeover: true,
        };
      }

      if (err.code === "scope_missing") {
        if (!this.options.isStopped?.()) {
          await this.options.onRequiresReconnect?.({
            errorCode: "scope_missing",
            reason: "scope_missing",
          });
        }
        return {
          handled: true,
          action: "paused_requires_reconnect",
          errorCode: "scope_missing",
        };
      }

      if (err.status === 401 || err.code === "unauthenticated") {
        return await this.handleUnauthenticated();
      }

      return { handled: false };
    }

    if (err instanceof OAuthAuthError) {
      if (err.wipeRequired) {
        await this.options.executeWipe({
          reason: err.reason,
          takeover: err.takeover,
          captureToken: false,
        });
        return {
          handled: true,
          action: "wiped",
          reason: err.reason,
          takeover: err.takeover,
        };
      }
      if (isTransientOAuthError(err)) {
        return { handled: false };
      }
      if (
        err.reason === "requires_reconnect" ||
        err.reason === "missing_credentials" ||
        err.reason === "invalid_personal_token" ||
        err.reason === "oauth_denied" ||
        err.reason === "oauth_exchange_failed" ||
        err.reason === "oauth_state_mismatch" ||
        err.reason === "oauth_timeout"
      ) {
        const errorCode = sanitizeErrorCode(err);
        if (!this.options.isStopped?.()) {
          await this.options.onRequiresReconnect?.({
            errorCode,
            reason: err.reason,
          });
        }
        return {
          handled: true,
          action: "paused_requires_reconnect",
          errorCode,
        };
      }
    }

    return { handled: false };
  }

  private async handleUnauthenticated(): Promise<ErrorReactionResult> {
    if (this.options.isStopped?.()) {
      return {
        handled: true,
        action: "paused_requires_reconnect",
        errorCode: "unauthenticated",
      };
    }
    try {
      await this.options.tokenProvider.forceRefresh();
      return { handled: true, action: "retry_once" };
    } catch (refreshErr) {
      if (this.options.isStopped?.()) {
        return {
          handled: true,
          action: "paused_requires_reconnect",
          errorCode: "unauthenticated",
        };
      }
      if (refreshErr instanceof OAuthAuthError && refreshErr.wipeRequired) {
        await this.options.executeWipe({
          reason: refreshErr.reason,
          takeover: refreshErr.takeover,
          captureToken: false,
        });
        return {
          handled: true,
          action: "wiped",
          reason: refreshErr.reason,
          takeover: refreshErr.takeover,
        };
      }
      if (isTransientOAuthError(refreshErr)) {
        return { handled: false };
      }
      const errorCode = sanitizeErrorCode(refreshErr);
      if (!this.options.isStopped?.()) {
        await this.options.onRequiresReconnect?.({
          errorCode,
          reason: "unauthenticated",
        });
      }
      return {
        handled: true,
        action: "paused_requires_reconnect",
        errorCode,
      };
    }
  }
}
