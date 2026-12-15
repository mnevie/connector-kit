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
  | "invalid_personal_token"
  | "access_denied"
  | "expired_token"
  | "invalid_grant"
  | "invalid_client"
  | "purpose_mismatch"
  | "unsupported_grant_type"
  | "device_auth_aborted"
  | "device_auth_invalid_response"
  | "handoff_failed";

export const DEVICE_AUTH_PURPOSES = [
  "ui_login",
  "ui_step_up",
  "profile_enroll",
  "connector_enrollment",
] as const;

export type DeviceAuthPurpose = (typeof DEVICE_AUTH_PURPOSES)[number];

export type DeviceOAuthErrorCode =
  | "access_denied"
  | "expired_token"
  | "invalid_grant"
  | "invalid_client"
  | "purpose_mismatch"
  | "tenant_deleted"
  | "installation_revoked"
  | "unsupported_grant_type"
  | "invalid_request"
  | "invalid_response"
  | "authority_generation_mismatch"
  | "staged_consent_expired"
  | "staged_consent_not_found"
  | "handoff_failed"
  | "aborted";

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
