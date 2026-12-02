export type TokenProviderMode = "oauth_pkce" | "personal_token";

export type TokenProviderStatus =
  | "signed_out"
  | "authenticated"
  | "requires_reconnect"
  | "revoked"
  | "takeover_displaced";

export type OAuthAuthErrorReason =
  | "tenant_deleted"
  | "installation_revoked"
  | "device_revoked"
  | "stale_generation_takeover"
  | "requires_reconnect"
  | "oauth_state_mismatch"
  | "oauth_timeout"
  | "oauth_denied"
  | "oauth_exchange_failed"
  | "missing_credentials"
  | "invalid_personal_token";

export interface AuthLifecycleEvent {
  type: "authenticated" | "refreshed" | "requires_reconnect" | "wipe_required" | "signed_out";
  reason?: OAuthAuthErrorReason;
  takeover?: boolean;
}

export interface TokenProvider {
  readonly mode: TokenProviderMode;
  getAccessToken(): Promise<string>;
  peekStoredAccessToken?(): Promise<string | null>;
  abortPendingRefresh?(): void;
  forceRefresh(): Promise<string>;
  getStatus(): Promise<TokenProviderStatus>;
  clearCredentials(): Promise<void>;
}

export interface StoredOAuthCredentials {
  accessToken: string;
  refreshToken: string;
  expiresAtMs: number;
  scope: string;
  tokenType: string;
  clientId: string;
  resourceUrl: string;
  deviceKey: string;
  installationId?: string;
}
