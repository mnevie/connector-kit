import { INGESTION_API_BASE_URL } from "@mnevie/ingestion-protocol";
import type { SecretStore } from "../platform/types.js";
import { OAuthAuthError } from "./errors.js";
import {
  DEFAULT_AUTH_BASE_URL,
  refreshOAuthAccessToken,
  startLoopbackOAuthSignIn,
} from "./pkce-oauth.js";
import type {
  AuthLifecycleEvent,
  StoredOAuthCredentials,
  TokenProvider,
  TokenProviderStatus,
} from "./types.js";

export const OAUTH_CREDENTIALS_SECRET_KEY = "oauth_credentials_v1";
export const PERSONAL_TOKEN_SECRET_KEY = "personal_token_v1";

export interface OAuthPkceTokenProviderConfig {
  clientId: string;
  clientVersion: string;
  deviceKey: string;
  deviceName?: string;
  installationId?: string;
  authBaseUrl?: string;
  resourceUrl?: string;
  scopes?: readonly string[];
  secretStore: SecretStore;
  secretKey?: string;
  refreshSkewMs?: number;
  timeoutMs?: number;
  openBrowser?: (authorizeUrl: string) => Promise<void> | void;
  fetchImpl?: typeof fetch;
  now?: () => number;
  onAuthEvent?: (event: AuthLifecycleEvent) => Promise<void> | void;
  onWipeRequired?: (error: OAuthAuthError) => Promise<void> | void;
}

export class OAuthPkceTokenProvider implements TokenProvider {
  readonly mode = "oauth_pkce" as const;
  private readonly config: OAuthPkceTokenProviderConfig;
  private readonly secretKey: string;
  private readonly refreshSkewMs: number;
  private readonly now: () => number;
  private inFlightRefresh: Promise<string> | null = null;
  private refreshAbortController: AbortController | null = null;
  private readonly abortedRefreshControllers = new WeakSet<AbortController>();
  private secretMutexTail: Promise<void> = Promise.resolve();
  private activeClears = 0;
  private clearGeneration = 0;
  private credentialsEpoch = 0;
  private status: TokenProviderStatus = "signed_out";

  constructor(config: OAuthPkceTokenProviderConfig) {
    if (!config.clientId.trim()) {
      throw new Error("OAuthPkceTokenProvider requires an explicit clientId.");
    }
    this.config = config;
    this.secretKey = config.secretKey ?? OAUTH_CREDENTIALS_SECRET_KEY;
    this.refreshSkewMs = config.refreshSkewMs ?? 60_000;
    this.now = config.now ?? (() => Date.now());
  }

  private runWithSecretMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.secretMutexTail.then(fn, fn);
    this.secretMutexTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async loadStored(): Promise<StoredOAuthCredentials | null> {
    const raw = await this.config.secretStore.getSecret(this.secretKey);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as StoredOAuthCredentials;
    if (!parsed.accessToken || !parsed.refreshToken) {
      return null;
    }
    return parsed;
  }

  abortPendingRefresh(): void {
    const controller = this.refreshAbortController;
    if (controller) {
      this.abortedRefreshControllers.add(controller);
      controller.abort();
      this.refreshAbortController = null;
    }
    this.inFlightRefresh = null;
  }

  async peekStoredAccessToken(): Promise<string | null> {
    if (this.activeClears > 0) {
      return null;
    }
    return await this.runWithSecretMutex(async () => {
      if (this.activeClears > 0) {
        return null;
      }
      try {
        const creds = await this.loadStored();
        if (this.activeClears > 0) {
          return null;
        }
        return creds?.accessToken ?? null;
      } catch {
        return null;
      }
    });
  }

  async signIn(): Promise<StoredOAuthCredentials> {
    this.credentialsEpoch += 1;
    const signInEpoch = this.credentialsEpoch;
    const signInClearGen = this.clearGeneration;
    const tokenRes = await startLoopbackOAuthSignIn({
      clientId: this.config.clientId,
      clientVersion: this.config.clientVersion,
      deviceKey: this.config.deviceKey,
      deviceName: this.config.deviceName,
      installationId: this.config.installationId,
      authBaseUrl: this.config.authBaseUrl ?? DEFAULT_AUTH_BASE_URL,
      resourceUrl: this.config.resourceUrl ?? INGESTION_API_BASE_URL,
      scopes: this.config.scopes,
      timeoutMs: this.config.timeoutMs,
      openBrowser: this.config.openBrowser,
      fetchImpl: this.config.fetchImpl,
    });

    if (
      signInEpoch !== this.credentialsEpoch ||
      signInClearGen !== this.clearGeneration ||
      this.activeClears > 0
    ) {
      throw new OAuthAuthError({
        reason: "requires_reconnect",
        wipeRequired: false,
        message: "OAuth credentials were cleared during sign-in.",
      });
    }

    const creds: StoredOAuthCredentials = {
      accessToken: tokenRes.accessToken,
      refreshToken: tokenRes.refreshToken,
      expiresAtMs: this.now() + tokenRes.expiresInSec * 1000,
      scope: tokenRes.scope,
      tokenType: tokenRes.tokenType,
      clientId: this.config.clientId,
      resourceUrl: this.config.resourceUrl ?? INGESTION_API_BASE_URL,
      deviceKey: this.config.deviceKey,
      installationId: this.config.installationId,
    };

    await this.runWithSecretMutex(async () => {
      if (
        signInEpoch !== this.credentialsEpoch ||
        signInClearGen !== this.clearGeneration ||
        this.activeClears > 0
      ) {
        throw new OAuthAuthError({
          reason: "requires_reconnect",
          wipeRequired: false,
          message: "OAuth credentials were cleared during sign-in.",
        });
      }
      await this.config.secretStore.setSecret(this.secretKey, JSON.stringify(creds));
      if (
        signInEpoch !== this.credentialsEpoch ||
        signInClearGen !== this.clearGeneration ||
        this.activeClears > 0
      ) {
        throw new OAuthAuthError({
          reason: "requires_reconnect",
          wipeRequired: false,
          message: "OAuth credentials were cleared during sign-in.",
        });
      }
      this.status = "authenticated";
    });

    if (
      signInEpoch !== this.credentialsEpoch ||
      signInClearGen !== this.clearGeneration ||
      this.activeClears > 0
    ) {
      throw new OAuthAuthError({
        reason: "requires_reconnect",
        wipeRequired: false,
        message: "OAuth credentials were cleared during sign-in.",
      });
    }
    await this.config.onAuthEvent?.({ type: "authenticated" });
    return creds;
  }

  async getStatus(): Promise<TokenProviderStatus> {
    if (this.activeClears > 0) {
      return "signed_out";
    }
    if (this.status !== "signed_out") {
      return this.status;
    }
    return await this.runWithSecretMutex(async () => {
      if (this.activeClears > 0) {
        return "signed_out";
      }
      if (this.status !== "signed_out") {
        return this.status;
      }
      const epoch = this.credentialsEpoch;
      const clearGen = this.clearGeneration;
      const creds = await this.loadStored();
      if (
        creds &&
        epoch === this.credentialsEpoch &&
        clearGen === this.clearGeneration &&
        this.activeClears === 0
      ) {
        this.status = "authenticated";
      }
      return this.status;
    });
  }

  async getAccessToken(): Promise<string> {
    if (this.activeClears > 0) {
      throw new OAuthAuthError({
        reason: "missing_credentials",
        message: "Connector is not signed in.",
      });
    }
    const cachedToken = await this.runWithSecretMutex(async () => {
      if (this.activeClears > 0) {
        throw new OAuthAuthError({
          reason: "missing_credentials",
          message: "Connector is not signed in.",
        });
      }
      const epoch = this.credentialsEpoch;
      const clearGen = this.clearGeneration;
      const creds = await this.loadStored();
      if (
        epoch !== this.credentialsEpoch ||
        clearGen !== this.clearGeneration ||
        this.activeClears > 0
      ) {
        throw new OAuthAuthError({
          reason: "missing_credentials",
          message: "Connector is not signed in.",
        });
      }
      if (!creds) {
        this.status = "signed_out";
        throw new OAuthAuthError({
          reason: "missing_credentials",
          message: "Connector is not signed in.",
        });
      }
      if (this.now() + this.refreshSkewMs < creds.expiresAtMs) {
        this.status = "authenticated";
        return creds.accessToken;
      }
      return null;
    });
    if (cachedToken !== null) {
      return cachedToken;
    }
    return await this.forceRefresh();
  }

  async forceRefresh(): Promise<string> {
    if (this.activeClears > 0) {
      throw new OAuthAuthError({
        reason: "missing_credentials",
        wipeRequired: false,
        message: "OAuth credentials are being cleared.",
      });
    }
    if (this.inFlightRefresh) {
      return await this.inFlightRefresh;
    }

    const refreshEpoch = this.credentialsEpoch;
    const refreshClearGen = this.clearGeneration;
    const abortController = new AbortController();
    this.refreshAbortController = abortController;

    const isInvalidated = (): boolean =>
      this.activeClears > 0 ||
      refreshEpoch !== this.credentialsEpoch ||
      refreshClearGen !== this.clearGeneration ||
      this.abortedRefreshControllers.has(abortController) ||
      abortController.signal.aborted;

    const refreshTask = (async () => {
      const creds = await this.runWithSecretMutex(async () => {
        if (isInvalidated()) {
          throw new OAuthAuthError({
            reason: "requires_reconnect",
            wipeRequired: false,
            message: "OAuth credentials were cleared during token refresh.",
          });
        }
        return await this.loadStored();
      });
      if (isInvalidated()) {
        throw new OAuthAuthError({
          reason: "requires_reconnect",
          wipeRequired: false,
          message: "OAuth credentials were cleared during token refresh.",
        });
      }
      if (!creds) {
        this.status = "signed_out";
        throw new OAuthAuthError({
          reason: "missing_credentials",
          message: "No stored OAuth refresh token available.",
        });
      }

      try {
        const refreshed = await refreshOAuthAccessToken({
          authBaseUrl: this.config.authBaseUrl ?? DEFAULT_AUTH_BASE_URL,
          clientId: creds.clientId,
          refreshToken: creds.refreshToken,
          resourceUrl: creds.resourceUrl,
          fetchImpl: this.config.fetchImpl,
          signal: abortController.signal,
        });

        if (isInvalidated()) {
          throw new OAuthAuthError({
            reason: "requires_reconnect",
            wipeRequired: false,
            message: "OAuth credentials were cleared during token refresh.",
          });
        }

        const updated: StoredOAuthCredentials = {
          ...creds,
          accessToken: refreshed.accessToken,
          refreshToken: refreshed.refreshToken,
          expiresAtMs: this.now() + refreshed.expiresInSec * 1000,
          scope: refreshed.scope,
          tokenType: refreshed.tokenType,
        };
        await this.runWithSecretMutex(async () => {
          if (isInvalidated()) {
            throw new OAuthAuthError({
              reason: "requires_reconnect",
              wipeRequired: false,
              message: "OAuth credentials were cleared during token refresh.",
            });
          }
          await this.config.secretStore.setSecret(this.secretKey, JSON.stringify(updated));
          if (isInvalidated()) {
            throw new OAuthAuthError({
              reason: "requires_reconnect",
              wipeRequired: false,
              message: "OAuth credentials were cleared during token refresh.",
            });
          }
          this.status = "authenticated";
        });
        if (isInvalidated()) {
          throw new OAuthAuthError({
            reason: "requires_reconnect",
            wipeRequired: false,
            message: "OAuth credentials were cleared during token refresh.",
          });
        }
        await this.config.onAuthEvent?.({ type: "refreshed" });
        return updated.accessToken;
      } catch (err) {
        const invalidated = isInvalidated();
        if (invalidated) {
          throw new OAuthAuthError({
            reason: "requires_reconnect",
            message:
              err instanceof Error
                ? err.message
                : String(err),
            wipeRequired: false,
            cause: err,
          });
        }

        // Transient transport/network errors (e.g. TypeError: fetch failed, AbortError)
        // and temporary 429/5xx token-endpoint responses must NOT transition to
        // requires_reconnect so the connector recovers automatically once connectivity returns.
        if (!(err instanceof OAuthAuthError)) {
          throw err;
        }
        if (
          err.reason === "oauth_exchange_failed" &&
          err.httpStatus !== undefined &&
          (err.httpStatus === 429 || err.httpStatus >= 500)
        ) {
          throw err;
        }

        if (err.wipeRequired) {
          this.status = err.takeover ? "takeover_displaced" : "revoked";
          await this.config.onAuthEvent?.({
            type: "wipe_required",
            reason: err.reason,
            takeover: err.takeover,
          });
          await this.config.onWipeRequired?.(err);
        } else {
          this.status = "requires_reconnect";
          await this.config.onAuthEvent?.({
            type: "requires_reconnect",
            reason: err.reason,
          });
        }
        throw err;
      }
    })();

    this.inFlightRefresh = refreshTask;
    try {
      return await refreshTask;
    } finally {
      if (this.inFlightRefresh === refreshTask) {
        this.inFlightRefresh = null;
      }
      if (this.refreshAbortController === abortController) {
        this.refreshAbortController = null;
      }
    }
  }

  async clearCredentials(): Promise<void> {
    this.activeClears += 1;
    this.clearGeneration += 1;
    this.credentialsEpoch += 1;
    this.abortPendingRefresh();
    this.status = "signed_out";
    try {
      await this.runWithSecretMutex(async () => {
        await this.config.secretStore.deleteSecret(this.secretKey);
        this.status = "signed_out";
      });
    } finally {
      this.activeClears -= 1;
    }
    await this.config.onAuthEvent?.({ type: "signed_out" });
  }
}

export interface PersonalTokenProviderConfig {
  token?: string;
  secretStore?: SecretStore;
  secretKey?: string;
  requireMneviePrefix?: boolean;
}

const PERSONAL_TOKEN_PREFIX = ["mnevie", "ing"].join("_") + "_";

export class PersonalTokenProvider implements TokenProvider {
  readonly mode = "personal_token" as const;
  private readonly secretStore?: SecretStore;
  private readonly secretKey: string;
  private readonly requirePrefix: boolean;
  private staticToken: string | null;
  private secretMutexTail: Promise<void> = Promise.resolve();
  private activeClears = 0;

  constructor(config: PersonalTokenProviderConfig) {
    this.secretStore = config.secretStore;
    this.secretKey = config.secretKey ?? PERSONAL_TOKEN_SECRET_KEY;
    this.requirePrefix = config.requireMneviePrefix ?? true;
    if (config.token !== undefined) {
      this.validateToken(config.token);
      this.staticToken = config.token.trim();
    } else {
      this.staticToken = null;
    }
  }

  private runWithSecretMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.secretMutexTail.then(fn, fn);
    this.secretMutexTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private validateToken(token: string): string {
    const trimmed = token.trim();
    if (!trimmed) {
      throw new OAuthAuthError({
        reason: "invalid_personal_token",
        message: "Personal connector token cannot be empty.",
      });
    }
    if (this.requirePrefix && !trimmed.startsWith(PERSONAL_TOKEN_PREFIX)) {
      throw new OAuthAuthError({
        reason: "invalid_personal_token",
        message: `Personal connector token must begin with "${PERSONAL_TOKEN_PREFIX}".`,
      });
    }
    return trimmed;
  }

  async setToken(token: string): Promise<void> {
    const validated = this.validateToken(token);
    await this.runWithSecretMutex(async () => {
      if (this.secretStore) {
        await this.secretStore.setSecret(this.secretKey, validated);
      } else {
        this.staticToken = validated;
      }
    });
  }

  async peekStoredAccessToken(): Promise<string | null> {
    if (this.activeClears > 0) {
      return null;
    }
    return await this.runWithSecretMutex(async () => {
      if (this.activeClears > 0) {
        return null;
      }
      if (this.secretStore) {
        try {
          const stored = await this.secretStore.getSecret(this.secretKey);
          if (this.activeClears > 0) {
            return null;
          }
          if (stored) {
            return this.validateToken(stored);
          }
        } catch {
          return null;
        }
      }
      return this.staticToken;
    });
  }

  async getAccessToken(): Promise<string> {
    if (this.activeClears > 0) {
      throw new OAuthAuthError({
        reason: "missing_credentials",
        message: "No personal connector token configured.",
      });
    }
    return await this.runWithSecretMutex(async () => {
      if (this.activeClears > 0) {
        throw new OAuthAuthError({
          reason: "missing_credentials",
          message: "No personal connector token configured.",
        });
      }
      if (this.secretStore) {
        const stored = await this.secretStore.getSecret(this.secretKey);
        if (this.activeClears > 0) {
          throw new OAuthAuthError({
            reason: "missing_credentials",
            message: "No personal connector token configured.",
          });
        }
        if (stored) {
          return this.validateToken(stored);
        }
      }
      if (this.staticToken) {
        return this.staticToken;
      }
      throw new OAuthAuthError({
        reason: "missing_credentials",
        message: "No personal connector token configured.",
      });
    });
  }

  async forceRefresh(): Promise<string> {
    throw new OAuthAuthError({
      reason: "requires_reconnect",
      message: "Personal connector tokens do not rotate; generate a new token in Mnevie Settings.",
      wipeRequired: false,
    });
  }

  async getStatus(): Promise<TokenProviderStatus> {
    if (this.activeClears > 0) {
      return "signed_out";
    }
    return await this.runWithSecretMutex(async () => {
      if (this.activeClears > 0) {
        return "signed_out";
      }
      if (this.secretStore) {
        const stored = await this.secretStore.getSecret(this.secretKey);
        if (this.activeClears > 0) {
          return "signed_out";
        }
        if (stored) {
          return "authenticated";
        }
      }
      return this.staticToken ? "authenticated" : "signed_out";
    });
  }

  async clearCredentials(): Promise<void> {
    this.activeClears += 1;
    this.staticToken = null;
    try {
      await this.runWithSecretMutex(async () => {
        if (this.secretStore) {
          await this.secretStore.deleteSecret(this.secretKey);
        }
        this.staticToken = null;
      });
    } finally {
      this.activeClears -= 1;
    }
  }
}
