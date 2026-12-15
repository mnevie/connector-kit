import { INGESTION_API_BASE_URL } from "@mnevie/ingestion-protocol";
import { getPlatformInfo } from "../platform/index.js";
import { DeviceOAuthError, type DeviceOAuthErrorOptions } from "./errors.js";
import {
  CONNECTOR_OAUTH_SCOPES,
  constantTimeEquals,
  normalizeAuthBaseUrl,
  type OAuthTokenResponse,
} from "./pkce-oauth.js";
import {
  DEVICE_AUTH_PURPOSES,
  type DeviceAuthPurpose,
  type DeviceOAuthErrorCode,
  type OAuthAuthErrorReason,
} from "./types.js";

export {
  DEVICE_AUTH_PURPOSES,
  DeviceOAuthError,
  type DeviceAuthPurpose,
  type DeviceOAuthErrorCode,
  type DeviceOAuthErrorOptions,
};

export const DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code" as const;

const DEFAULT_POLL_INTERVAL_SEC = 5;
const SLOW_DOWN_INCREMENT_SEC = 5;
const DEFAULT_MAX_TRANSIENT_BACKOFF_MS = 60_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

const SENSITIVE_FIELD_NAMES = [
  "device_code",
  "deviceCode",
  "user_code",
  "userCode",
  "proof_token",
  "proofToken",
  "ui_proof_token",
  "uiProofToken",
  "step_up_proof_token",
  "stepUpProofToken",
  "access_token",
  "accessToken",
  "refresh_token",
  "refreshToken",
  "id_token",
  "idToken",
  "client_secret",
  "clientSecret",
].join("|");

const JSON_DOUBLE_QUOTED_SECRET_REGEX = new RegExp(
  `("(?:${SENSITIVE_FIELD_NAMES})")\\s*:\\s*"[^"]*"`,
  "gi",
);
const JSON_SINGLE_QUOTED_SECRET_REGEX = new RegExp(
  `('(?:${SENSITIVE_FIELD_NAMES})')\\s*:\\s*'[^']*'`,
  "gi",
);
const KEY_VALUE_SECRET_REGEX = new RegExp(
  `\\b(${SENSITIVE_FIELD_NAMES})\\s*(=|%3D|:)\\s*(?:"[^"]*"|'[^']*'|[^\\s&;,}"']+)`,
  "gi",
);
const BEARER_TOKEN_REGEX = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const JWT_TOKEN_REGEX =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{4,})?(?![A-Za-z0-9_-])/g;
const USER_CODE_PATTERN_REGEX = /(?<![A-Za-z0-9-])[A-Z0-9]{4}-[A-Z0-9]{4}(?![A-Za-z0-9-])/g;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Scrubs sensitive device authorization values (`device_code`, `user_code`, `proof_token`,
 * `access_token`, `refresh_token`, bearer tokens, JWTs, and optional known runtime secrets)
 * from logs, URLs, and error messages.
 */
export function redactDeviceAuthSensitiveData(
  text: string,
  knownSecrets?: readonly (string | null | undefined)[],
): string {
  let scrubbed = text;

  if (knownSecrets && knownSecrets.length > 0) {
    const uniqueSecrets = new Set<string>();
    for (const raw of knownSecrets) {
      if (typeof raw !== "string") continue;
      const trimmed = raw.trim();
      if (trimmed.length >= 4) {
        uniqueSecrets.add(trimmed);
        const encoded = encodeURIComponent(trimmed);
        if (encoded !== trimmed && encoded.length >= 4) {
          uniqueSecrets.add(encoded);
        }
      }
    }
    const sortedSecrets = [...uniqueSecrets].sort((a, b) => b.length - a.length);
    for (const secret of sortedSecrets) {
      scrubbed = scrubbed.replace(new RegExp(escapeRegExp(secret), "g"), "[REDACTED]");
    }
  }

  scrubbed = scrubbed
    .replace(JSON_DOUBLE_QUOTED_SECRET_REGEX, '$1:"[REDACTED]"')
    .replace(JSON_SINGLE_QUOTED_SECRET_REGEX, "$1:'[REDACTED]'")
    .replace(KEY_VALUE_SECRET_REGEX, "$1$2[REDACTED]")
    .replace(BEARER_TOKEN_REGEX, "Bearer [REDACTED]")
    .replace(JWT_TOKEN_REGEX, "[REDACTED]")
    .replace(USER_CODE_PATTERN_REGEX, "[REDACTED]");

  return scrubbed;
}

export interface DeviceAuthorizationRequestOptions {
  authBaseUrl?: string;
  clientId: string;
  purpose: DeviceAuthPurpose;
  scopes?: readonly string[];
  scope?: string;
  resourceUrl?: string;
  applianceId?: string;
  audience?: string;
  browserChallengeHash?: string;
  nonce?: string;
  targetProfileId?: string;
  operationDigest?: string;
  expectedOwnerUserId?: string;
  deviceKey?: string;
  deviceName?: string;
  platform?: string;
  osVersion?: string;
  clientVersion?: string;
  installationId?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  now?: () => number;
  requestTimeoutMs?: number;
}

export interface DeviceAuthorizationResponse {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  verificationUriComplete: string;
  expiresIn: number;
  interval: number;
  purpose: DeviceAuthPurpose;
  expiresAt: string;
}

export interface StagedIncumbentInfo {
  deviceId?: string | null;
  installationId?: string | null;
  authorityGeneration?: number | null;
}

export type DeviceAuthorizationPollResult =
  | {
      kind: "ui_login_proof";
      proofToken: string;
      expiresAt: string;
      nonce: string;
      audience: string;
      canonicalUserId: string;
      cloudSessionId: string;
    }
  | {
      kind: "ui_step_up_proof";
      proofToken: string;
      expiresAt: string;
      nonce: string;
      audience: string;
      canonicalUserId: string;
      operationDigest: string;
      targetProfileId?: string;
    }
  | {
      kind: "enrolled_active";
      uiProofToken: string;
      uiProofExpiresAt: string;
      canonicalUserId: string;
      tokens: OAuthTokenResponse;
      installationId?: string;
      designatedWriterDeviceId?: string;
      authorityGeneration?: number;
    }
  | {
      kind: "enrolled_staged";
      uiProofToken: string;
      uiProofExpiresAt: string;
      canonicalUserId: string;
      stagedConsentId: string;
      stagedConsentExpiresAt: string;
      incumbent: StagedIncumbentInfo;
    }
  | {
      kind: "connector_active";
      tokens: OAuthTokenResponse;
      installationId?: string;
    }
  | {
      kind: "connector_staged";
      stagedConsentId: string;
      stagedConsentExpiresAt: string;
      incumbent: StagedIncumbentInfo;
    };

export interface DeviceAuthorizationPollEvent {
  type:
    | "poll_attempt"
    | "authorization_pending"
    | "slow_down"
    | "transient_retry"
    | "completed"
    | "aborted"
    | "expired"
    | "error";
  purpose: DeviceAuthPurpose;
  attempt: number;
  intervalSec: number;
  nextDelayMs?: number;
  httpStatus?: number;
  errorCode?: string;
  message?: string;
}

export interface PollDeviceAuthorizationOptions {
  authBaseUrl?: string;
  clientId: string;
  deviceCode: string;
  purpose: DeviceAuthPurpose;
  /** Optional user code solely for error redaction; never sent over the wire. */
  userCode?: string;
  intervalSec?: number;
  /** Alias for `intervalSec` matching `DeviceAuthorizationResponse.interval`. */
  interval?: number;
  /** Expiration timestamp as ISO-8601 string, epoch milliseconds, or Date. */
  expiresAt: string | number | Date;
  resourceUrl?: string;
  browserChallengeHash?: string;
  nonce?: string;
  audience?: string;
  operationDigest?: string;
  deviceKey?: string;
  deviceName?: string;
  platform?: string;
  osVersion?: string;
  clientVersion?: string;
  installationId?: string;
  maxTransientBackoffMs?: number;
  requestTimeoutMs?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  onPollEvent?: (event: DeviceAuthorizationPollEvent) => void;
}

export interface ActivateStagedEnrollmentOptions {
  authBaseUrl?: string;
  clientId?: string;
  stagedConsentId: string;
  stepUpProofToken: string;
  expectedAuthorityGeneration: number;
  newDeviceId: string;
  vaultId: string;
  inboxPublicKey?: string;
  deviceKey?: string;
  deviceName?: string;
  platform?: string;
  osVersion?: string;
  clientVersion?: string;
  installationId?: string;
  resourceUrl?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  requestTimeoutMs?: number;
}

export interface ActivateStagedEnrollmentResult {
  tokens: OAuthTokenResponse;
  designatedWriterDeviceId: string;
  authorityGeneration: number;
  writerGeneration: number;
  installationId: string;
}

export interface CancelStagedEnrollmentOptions {
  authBaseUrl?: string;
  clientId?: string;
  stagedConsentId: string;
  reason?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  requestTimeoutMs?: number;
}

class CallerAbortedError extends Error {
  constructor() {
    super("Device authorization operation was aborted.");
    this.name = "AbortError";
  }
}

class RequestTimeoutError extends Error {
  constructor(timeoutMs: number) {
    super(`Device authorization HTTP request timed out after ${timeoutMs}ms.`);
    this.name = "TimeoutError";
  }
}

function isDeviceAuthPurpose(value: unknown): value is DeviceAuthPurpose {
  return typeof value === "string" && (DEVICE_AUTH_PURPOSES as readonly string[]).includes(value);
}

function isUiProofPurpose(purpose: DeviceAuthPurpose): boolean {
  return purpose === "ui_login" || purpose === "ui_step_up";
}

function isEnrollmentPurpose(purpose: DeviceAuthPurpose): boolean {
  return purpose === "profile_enroll" || purpose === "connector_enrollment";
}

function readNonEmptyString(
  obj: Record<string, unknown> | null,
  ...keys: string[]
): string | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    }
  }
  return undefined;
}

function readFiniteNumber(
  obj: Record<string, unknown> | null,
  ...keys: string[]
): number | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "number" && Number.isFinite(val)) {
      return val;
    }
  }
  return undefined;
}

function readNullableString(
  obj: Record<string, unknown> | null,
  ...keys: string[]
): string | null | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    if (key in obj) {
      const val = obj[key];
      if (val === null) return null;
      if (typeof val === "string") {
        const trimmed = val.trim();
        return trimmed.length > 0 ? trimmed : null;
      }
    }
  }
  return undefined;
}

function readNullableNumber(
  obj: Record<string, unknown> | null,
  ...keys: string[]
): number | null | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    if (key in obj) {
      const val = obj[key];
      if (val === null) return null;
      if (typeof val === "number" && Number.isFinite(val)) {
        return val;
      }
    }
  }
  return undefined;
}

function resolveIsoTimestamp(
  obj: Record<string, unknown> | null,
  isoKeys: readonly string[],
  expiresInKeys: readonly string[],
  nowMs: number,
): string | undefined {
  const isoStr = readNonEmptyString(obj, ...isoKeys);
  if (isoStr) {
    const parsedMs = Date.parse(isoStr);
    if (Number.isFinite(parsedMs)) {
      return new Date(parsedMs).toISOString();
    }
  }
  const expiresIn = readFiniteNumber(obj, ...expiresInKeys);
  if (expiresIn !== undefined && expiresIn > 0) {
    return new Date(nowMs + expiresIn * 1000).toISOString();
  }
  return undefined;
}

function parseExpiresAtMs(expiresAt: string | number | Date): number {
  if (expiresAt instanceof Date) {
    return expiresAt.getTime();
  }
  if (typeof expiresAt === "number") {
    return expiresAt;
  }
  return Date.parse(expiresAt);
}

function parseHttpUrlStrict(raw: string): URL | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function uriLeaksDeviceCode(rawUri: string, parsedUri: URL, deviceCode: string): boolean {
  if (rawUri.includes(deviceCode)) {
    return true;
  }
  const encoded = encodeURIComponent(deviceCode);
  if (encoded && rawUri.includes(encoded)) {
    return true;
  }
  for (const [key, value] of parsedUri.searchParams.entries()) {
    if (key.toLowerCase() === "device_code") {
      return true;
    }
    if (value === deviceCode || value.includes(deviceCode)) {
      return true;
    }
  }
  return false;
}

async function parseJsonSafe(response: Response): Promise<Record<string, unknown> | null> {
  const text = await response.text();
  if (!text) {
    return null;
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function fetchWithTimeoutAndAbort(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  callerSignal?: AbortSignal,
): Promise<Response> {
  if (callerSignal?.aborted) {
    throw new CallerAbortedError();
  }

  const controller = new AbortController();
  let timedOut = false;
  let onCallerAbort: (() => void) | undefined;

  if (callerSignal) {
    onCallerAbort = () => controller.abort();
    callerSignal.addEventListener("abort", onCallerAbort, { once: true });
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const fetchPromise = fetchFn(url, {
      ...init,
      signal: controller.signal,
    });
    fetchPromise.catch(() => {});

    return await Promise.race([
      fetchPromise,
      new Promise<never>((_resolve, reject) => {
        const onAbort = () => {
          if (callerSignal?.aborted) {
            reject(new CallerAbortedError());
          } else if (timedOut) {
            reject(new RequestTimeoutError(timeoutMs));
          } else {
            reject(new CallerAbortedError());
          }
        };
        if (controller.signal.aborted) {
          onAbort();
        } else {
          controller.signal.addEventListener("abort", onAbort, { once: true });
        }
      }),
    ]);
  } catch (err) {
    if (callerSignal?.aborted) {
      throw new CallerAbortedError();
    }
    if (timedOut) {
      throw new RequestTimeoutError(timeoutMs);
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (callerSignal && onCallerAbort) {
      callerSignal.removeEventListener("abort", onCallerAbort);
    }
  }
}

async function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw new CallerAbortedError();
  }
  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new CallerAbortedError());
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      resolve();
    }, Math.max(0, ms));
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

function createRedactedDeviceError(
  options: DeviceOAuthErrorOptions,
  knownSecrets?: readonly (string | null | undefined)[],
): DeviceOAuthError {
  return new DeviceOAuthError({
    ...options,
    message: redactDeviceAuthSensitiveData(options.message, knownSecrets),
    ...(options.oauthErrorDescription !== undefined
      ? {
          oauthErrorDescription: redactDeviceAuthSensitiveData(
            options.oauthErrorDescription,
            knownSecrets,
          ),
        }
      : {}),
  });
}

const TERMINAL_OAUTH_ERROR_CODES = new Set<string>([
  "access_denied",
  "expired_token",
  "invalid_grant",
  "invalid_client",
  "purpose_mismatch",
  "tenant_deleted",
  "installation_revoked",
  "unsupported_grant_type",
  "authority_generation_mismatch",
  "staged_consent_expired",
  "staged_consent_not_found",
]);

function mapOAuthErrorToDeviceError(
  status: number,
  body: Record<string, unknown> | null,
  purpose: DeviceAuthPurpose | undefined,
  knownSecrets: readonly (string | null | undefined)[],
): DeviceOAuthError {
  const oauthError = readNonEmptyString(body, "error");
  const rawDescription = readNonEmptyString(body, "error_description", "message");
  const safeDescription = rawDescription
    ? redactDeviceAuthSensitiveData(rawDescription, knownSecrets)
    : undefined;

  if (oauthError === "tenant_deleted") {
    return createRedactedDeviceError(
      {
        code: "tenant_deleted",
        reason: "tenant_deleted",
        message: safeDescription ?? "Tenant deletion fence active.",
        wipeRequired: true,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "installation_revoked") {
    return createRedactedDeviceError(
      {
        code: "installation_revoked",
        reason: "installation_revoked",
        message: safeDescription ?? "Connector installation has been revoked.",
        wipeRequired: true,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "access_denied") {
    return createRedactedDeviceError(
      {
        code: "access_denied",
        reason: "access_denied",
        message: safeDescription ?? "Device authorization request was denied by the user.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "expired_token") {
    return createRedactedDeviceError(
      {
        code: "expired_token",
        reason: "expired_token",
        message: safeDescription ?? "Device authorization code has expired.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "purpose_mismatch") {
    return createRedactedDeviceError(
      {
        code: "purpose_mismatch",
        reason: "purpose_mismatch",
        message: safeDescription ?? "Device authorization purpose mismatch.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "invalid_client") {
    return createRedactedDeviceError(
      {
        code: "invalid_client",
        reason: "invalid_client",
        message: safeDescription ?? "OAuth client is invalid or not authorized for device grant.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "unsupported_grant_type") {
    return createRedactedDeviceError(
      {
        code: "unsupported_grant_type",
        reason: "unsupported_grant_type",
        message: safeDescription ?? "Authorization server does not support device_code grant.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "invalid_grant") {
    if (rawDescription === "stale_generation_takeover") {
      return createRedactedDeviceError(
        {
          code: "invalid_grant",
          reason: "stale_generation_takeover",
          message: "Connector installation is active on another device (stale generation takeover).",
          wipeRequired: true,
          takeover: true,
          httpStatus: status,
          oauthError,
          oauthErrorDescription: safeDescription,
          purpose,
        },
        knownSecrets,
      );
    }
    if (rawDescription === "installation_revoked") {
      return createRedactedDeviceError(
        {
          code: "installation_revoked",
          reason: "installation_revoked",
          message: "Connector installation has been revoked.",
          wipeRequired: true,
          httpStatus: status,
          oauthError,
          oauthErrorDescription: safeDescription,
          purpose,
        },
        knownSecrets,
      );
    }
    if (rawDescription === "device_revoked") {
      return createRedactedDeviceError(
        {
          code: "invalid_grant",
          reason: "device_revoked",
          message: "Connector device has been revoked.",
          wipeRequired: true,
          httpStatus: status,
          oauthError,
          oauthErrorDescription: safeDescription,
          purpose,
        },
        knownSecrets,
      );
    }
    return createRedactedDeviceError(
      {
        code: "invalid_grant",
        reason: "invalid_grant",
        message: safeDescription ?? "Device authorization grant is invalid or already consumed.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "authority_generation_mismatch") {
    return createRedactedDeviceError(
      {
        code: "authority_generation_mismatch",
        reason: "handoff_failed",
        message: safeDescription ?? "Writer authority generation mismatch during handoff.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "staged_consent_expired") {
    return createRedactedDeviceError(
      {
        code: "staged_consent_expired",
        reason: "expired_token",
        message: safeDescription ?? "Staged enrollment consent has expired.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  if (oauthError === "staged_consent_not_found") {
    return createRedactedDeviceError(
      {
        code: "staged_consent_not_found",
        reason: "handoff_failed",
        message: safeDescription ?? "Staged enrollment consent was not found or already consumed.",
        wipeRequired: false,
        httpStatus: status,
        oauthError,
        oauthErrorDescription: safeDescription,
        purpose,
      },
      knownSecrets,
    );
  }

  const code: DeviceOAuthErrorCode =
    oauthError === "invalid_request" ? "invalid_request" : "handoff_failed";
  const reason: OAuthAuthErrorReason = "oauth_exchange_failed";
  return createRedactedDeviceError(
    {
      code,
      reason,
      message:
        safeDescription ??
        `Device authorization endpoint returned HTTP ${status}${oauthError ? ` (${oauthError})` : ""}.`,
      wipeRequired: false,
      httpStatus: status,
      oauthError,
      oauthErrorDescription: safeDescription,
      purpose,
    },
    knownSecrets,
  );
}

function extractTokensFromPayload(
  payload: Record<string, unknown>,
  status: number,
  purpose: DeviceAuthPurpose | undefined,
  knownSecrets: readonly (string | null | undefined)[],
): OAuthTokenResponse {
  const nestedTokens =
    typeof payload.tokens === "object" && payload.tokens !== null && !Array.isArray(payload.tokens)
      ? (payload.tokens as Record<string, unknown>)
      : null;
  const source = nestedTokens ?? payload;

  const accessToken = readNonEmptyString(source, "access_token", "accessToken") ?? "";
  const refreshToken = readNonEmptyString(source, "refresh_token", "refreshToken") ?? "";
  const expiresInSec = readFiniteNumber(source, "expires_in", "expiresInSec", "expiresIn") ?? 3600;
  const scope =
    readNonEmptyString(source, "scope") ?? CONNECTOR_OAUTH_SCOPES.join(" ");
  const tokenType = readNonEmptyString(source, "token_type", "tokenType") ?? "Bearer";

  if (!accessToken || !refreshToken) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message: "OAuth device token response omitted access_token or refresh_token.",
        httpStatus: status,
        purpose,
      },
      [...knownSecrets, accessToken, refreshToken],
    );
  }

  return {
    accessToken,
    refreshToken,
    expiresInSec,
    scope,
    tokenType,
  };
}

function extractIncumbentInfo(payload: Record<string, unknown>): StagedIncumbentInfo {
  const incumbentObj =
    typeof payload.incumbent === "object" &&
    payload.incumbent !== null &&
    !Array.isArray(payload.incumbent)
      ? (payload.incumbent as Record<string, unknown>)
      : null;

  const nestedDeviceId = readNullableString(incumbentObj, "device_id", "deviceId");
  const deviceId =
    nestedDeviceId !== undefined
      ? nestedDeviceId
      : readNullableString(payload, "incumbent_device_id", "incumbentDeviceId");

  const nestedInstallationId = readNullableString(
    incumbentObj,
    "installation_id",
    "installationId",
  );
  const installationId =
    nestedInstallationId !== undefined
      ? nestedInstallationId
      : readNullableString(payload, "incumbent_installation_id", "incumbentInstallationId");

  const nestedAuthorityGeneration = readNullableNumber(
    incumbentObj,
    "authority_generation",
    "authorityGeneration",
  );
  const authorityGeneration =
    nestedAuthorityGeneration !== undefined
      ? nestedAuthorityGeneration
      : readNullableNumber(
          payload,
          "incumbent_authority_generation",
          "incumbentAuthorityGeneration",
        );

  return {
    ...(deviceId !== undefined ? { deviceId } : {}),
    ...(installationId !== undefined ? { installationId } : {}),
    ...(authorityGeneration !== undefined ? { authorityGeneration } : {}),
  };
}

function isStagedEnrollmentResponse(payload: Record<string, unknown>): boolean {
  const status = readNonEmptyString(payload, "enrollment_status", "enrollmentStatus", "status");
  if (status === "staged") {
    return true;
  }
  const hasStagedId = Boolean(readNonEmptyString(payload, "staged_consent_id", "stagedConsentId"));
  const hasAccessToken = Boolean(readNonEmptyString(payload, "access_token", "accessToken"));
  return hasStagedId && !hasAccessToken;
}

function parsePollSuccessPayload(
  payload: Record<string, unknown> | null,
  status: number,
  options: PollDeviceAuthorizationOptions,
  nowMs: number,
  knownSecrets: readonly (string | null | undefined)[],
): DeviceAuthorizationPollResult {
  if (!payload) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message: "Device authorization poll returned an empty or non-JSON response.",
        httpStatus: status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  const echoedPurpose = readNonEmptyString(payload, "purpose");
  if (echoedPurpose !== undefined && echoedPurpose !== options.purpose) {
    throw createRedactedDeviceError(
      {
        code: "purpose_mismatch",
        reason: "purpose_mismatch",
        message: `Device authorization poll response purpose "${echoedPurpose}" did not match expected "${options.purpose}".`,
        httpStatus: status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  const responseSecrets: (string | null | undefined)[] = [
    ...knownSecrets,
    readNonEmptyString(payload, "proof_token", "proofToken"),
    readNonEmptyString(payload, "ui_proof_token", "uiProofToken"),
    readNonEmptyString(payload, "access_token", "accessToken"),
    readNonEmptyString(payload, "refresh_token", "refreshToken"),
  ];

  switch (options.purpose) {
    case "ui_login": {
      const proofToken = readNonEmptyString(payload, "proof_token", "proofToken");
      const expiresAt = resolveIsoTimestamp(
        payload,
        ["expires_at", "expiresAt"],
        ["expires_in", "expiresIn"],
        nowMs,
      );
      const nonce = readNonEmptyString(payload, "nonce");
      const audience = readNonEmptyString(payload, "audience");
      const canonicalUserId = readNonEmptyString(payload, "canonical_user_id", "canonicalUserId");
      const cloudSessionId = readNonEmptyString(payload, "cloud_session_id", "cloudSessionId");

      if (!proofToken || !expiresAt || !nonce || !audience || !canonicalUserId || !cloudSessionId) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI login proof response is missing required fields.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }
      if (options.nonce && !constantTimeEquals(nonce, options.nonce)) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI login proof response nonce mismatch.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }
      if (options.audience && audience !== options.audience) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI login proof response audience mismatch.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }

      return {
        kind: "ui_login_proof",
        proofToken,
        expiresAt,
        nonce,
        audience,
        canonicalUserId,
        cloudSessionId,
      };
    }

    case "ui_step_up": {
      const proofToken = readNonEmptyString(payload, "proof_token", "proofToken");
      const expiresAt = resolveIsoTimestamp(
        payload,
        ["expires_at", "expiresAt"],
        ["expires_in", "expiresIn"],
        nowMs,
      );
      const nonce = readNonEmptyString(payload, "nonce");
      const audience = readNonEmptyString(payload, "audience");
      const canonicalUserId = readNonEmptyString(payload, "canonical_user_id", "canonicalUserId");
      const operationDigest = readNonEmptyString(payload, "operation_digest", "operationDigest");
      const targetProfileId = readNonEmptyString(payload, "target_profile_id", "targetProfileId");

      if (!proofToken || !expiresAt || !nonce || !audience || !canonicalUserId || !operationDigest) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI step-up proof response is missing required fields.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }
      if (options.nonce && !constantTimeEquals(nonce, options.nonce)) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI step-up proof response nonce mismatch.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }
      if (options.audience && audience !== options.audience) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI step-up proof response audience mismatch.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }
      if (options.operationDigest && !constantTimeEquals(operationDigest, options.operationDigest)) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "UI step-up proof response operation_digest mismatch.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }

      return {
        kind: "ui_step_up_proof",
        proofToken,
        expiresAt,
        nonce,
        audience,
        canonicalUserId,
        operationDigest,
        ...(targetProfileId ? { targetProfileId } : {}),
      };
    }

    case "profile_enroll": {
      const uiProofToken = readNonEmptyString(
        payload,
        "ui_proof_token",
        "uiProofToken",
        "proof_token",
        "proofToken",
      );
      const uiProofExpiresAt = resolveIsoTimestamp(
        payload,
        ["ui_proof_expires_at", "uiProofExpiresAt", "proof_expires_at", "proofExpiresAt"],
        ["ui_proof_expires_in", "uiProofExpiresIn"],
        nowMs,
      );
      const canonicalUserId = readNonEmptyString(payload, "canonical_user_id", "canonicalUserId");

      if (!uiProofToken || !uiProofExpiresAt || !canonicalUserId) {
        throw createRedactedDeviceError(
          {
            code: "invalid_response",
            reason: "device_auth_invalid_response",
            message: "Profile enrollment response is missing required UI proof or canonical user ID.",
            httpStatus: status,
            purpose: options.purpose,
          },
          responseSecrets,
        );
      }

      if (isStagedEnrollmentResponse(payload)) {
        const stagedConsentId = readNonEmptyString(payload, "staged_consent_id", "stagedConsentId");
        const stagedConsentExpiresAt = resolveIsoTimestamp(
          payload,
          ["staged_consent_expires_at", "stagedConsentExpiresAt"],
          ["staged_consent_expires_in", "stagedConsentExpiresIn"],
          nowMs,
        );
        if (!stagedConsentId || !stagedConsentExpiresAt) {
          throw createRedactedDeviceError(
            {
              code: "invalid_response",
              reason: "device_auth_invalid_response",
              message: "Staged profile enrollment response is missing staged_consent_id or expiry.",
              httpStatus: status,
              purpose: options.purpose,
            },
            responseSecrets,
          );
        }
        return {
          kind: "enrolled_staged",
          uiProofToken,
          uiProofExpiresAt,
          canonicalUserId,
          stagedConsentId,
          stagedConsentExpiresAt,
          incumbent: extractIncumbentInfo(payload),
        };
      }

      const tokens = extractTokensFromPayload(payload, status, options.purpose, responseSecrets);
      const installationId = readNonEmptyString(payload, "installation_id", "installationId");
      const designatedWriterDeviceId = readNonEmptyString(
        payload,
        "designated_writer_device_id",
        "designatedWriterDeviceId",
      );
      const authorityGeneration = readFiniteNumber(
        payload,
        "authority_generation",
        "authorityGeneration",
      );

      return {
        kind: "enrolled_active",
        uiProofToken,
        uiProofExpiresAt,
        canonicalUserId,
        tokens,
        ...(installationId ? { installationId } : {}),
        ...(designatedWriterDeviceId ? { designatedWriterDeviceId } : {}),
        ...(authorityGeneration !== undefined ? { authorityGeneration } : {}),
      };
    }

    case "connector_enrollment": {
      if (isStagedEnrollmentResponse(payload)) {
        const stagedConsentId = readNonEmptyString(payload, "staged_consent_id", "stagedConsentId");
        const stagedConsentExpiresAt = resolveIsoTimestamp(
          payload,
          ["staged_consent_expires_at", "stagedConsentExpiresAt"],
          ["staged_consent_expires_in", "stagedConsentExpiresIn"],
          nowMs,
        );
        if (!stagedConsentId || !stagedConsentExpiresAt) {
          throw createRedactedDeviceError(
            {
              code: "invalid_response",
              reason: "device_auth_invalid_response",
              message:
                "Staged connector enrollment response is missing staged_consent_id or expiry.",
              httpStatus: status,
              purpose: options.purpose,
            },
            responseSecrets,
          );
        }
        return {
          kind: "connector_staged",
          stagedConsentId,
          stagedConsentExpiresAt,
          incumbent: extractIncumbentInfo(payload),
        };
      }

      const tokens = extractTokensFromPayload(payload, status, options.purpose, responseSecrets);
      const installationId = readNonEmptyString(payload, "installation_id", "installationId");
      return {
        kind: "connector_active",
        tokens,
        ...(installationId ? { installationId } : {}),
      };
    }
  }
}

/**
 * Initiates an RFC 8628 Device Authorization Grant with ADR 008 purpose binding
 * at `POST ${normalizedAuthBase}/oauth2/device-authorization`.
 */
export async function startDeviceAuthorization(
  options: DeviceAuthorizationRequestOptions,
): Promise<DeviceAuthorizationResponse> {
  if (!options.clientId.trim()) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "invalid_client",
      message: "OAuth clientId is required for device authorization.",
      purpose: isDeviceAuthPurpose(options.purpose) ? options.purpose : undefined,
    });
  }
  if (!isDeviceAuthPurpose(options.purpose)) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "purpose_mismatch",
      message: "Invalid device authorization purpose.",
    });
  }

  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const platformInfo = getPlatformInfo();
  const now = options.now ?? (() => Date.now());
  const timeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const fetchFn = options.fetchImpl ?? fetch;

  const form = new URLSearchParams();
  form.set("client_id", options.clientId.trim());
  form.set("purpose", options.purpose);

  const scopeValue =
    options.scope?.trim() ||
    (options.scopes && options.scopes.length > 0 ? options.scopes.join(" ") : "") ||
    (isEnrollmentPurpose(options.purpose) ? CONNECTOR_OAUTH_SCOPES.join(" ") : "");
  if (scopeValue) {
    form.set("scope", scopeValue);
  }

  const resourceValue =
    options.resourceUrl?.trim() ||
    (isEnrollmentPurpose(options.purpose) ? INGESTION_API_BASE_URL : "");
  if (resourceValue) {
    form.set("resource", resourceValue);
  }

  if (options.applianceId?.trim()) {
    form.set("appliance_id", options.applianceId.trim());
  }
  if (options.audience?.trim()) {
    form.set("audience", options.audience.trim());
  }
  if (options.browserChallengeHash?.trim()) {
    form.set("browser_challenge_hash", options.browserChallengeHash.trim());
  }
  if (options.nonce?.trim()) {
    form.set("nonce", options.nonce.trim());
  }
  if (options.targetProfileId?.trim()) {
    form.set("target_profile_id", options.targetProfileId.trim());
  }
  if (options.operationDigest?.trim()) {
    form.set("operation_digest", options.operationDigest.trim());
  }
  if (options.expectedOwnerUserId?.trim()) {
    form.set("expected_owner_user_id", options.expectedOwnerUserId.trim());
  }
  if (options.deviceKey?.trim()) {
    form.set("device_key", options.deviceKey.trim().slice(0, 128));
  }
  form.set("device_name", (options.deviceName ?? platformInfo.deviceName).slice(0, 128));
  form.set("platform", options.platform ?? platformInfo.platform);
  form.set("os_version", (options.osVersion ?? platformInfo.osVersion).slice(0, 64));
  if (options.clientVersion?.trim()) {
    form.set("client_version", options.clientVersion.trim().slice(0, 64));
  }
  if (options.installationId?.trim()) {
    form.set("installation_id", options.installationId.trim());
  }

  let response: Response;
  try {
    response = await fetchWithTimeoutAndAbort(
      fetchFn,
      `${normalizedBase}/oauth2/device-authorization`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: form.toString(),
      },
      timeoutMs,
      options.signal,
    );
  } catch (err) {
    if (err instanceof CallerAbortedError || options.signal?.aborted) {
      throw createRedactedDeviceError({
        code: "aborted",
        reason: "device_auth_aborted",
        message: "Device authorization initiation was aborted.",
        purpose: options.purpose,
      });
    }
    throw createRedactedDeviceError({
      code: "handoff_failed",
      reason: "oauth_exchange_failed",
      message: `Device authorization initiation failed: ${err instanceof Error ? err.message : "network error"}`,
      purpose: options.purpose,
    });
  }

  const payload = await parseJsonSafe(response);
  if (!response.ok) {
    throw mapOAuthErrorToDeviceError(response.status, payload, options.purpose, []);
  }

  const deviceCode = readNonEmptyString(payload, "device_code");
  const userCode = readNonEmptyString(payload, "user_code");
  const verificationUriComplete = readNonEmptyString(payload, "verification_uri_complete");
  const rawVerificationUri = payload?.verification_uri;
  const knownSecrets = [deviceCode, userCode];

  if (!deviceCode || !userCode || !verificationUriComplete) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message:
          "Device authorization response is missing device_code, user_code, or verification_uri_complete.",
        httpStatus: response.status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  const parsedCompleteUri = parseHttpUrlStrict(verificationUriComplete);
  if (!parsedCompleteUri) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message: "Device authorization response returned an invalid verification_uri_complete.",
        httpStatus: response.status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  if (uriLeaksDeviceCode(verificationUriComplete, parsedCompleteUri, deviceCode)) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message: "Device authorization response leaked device_code in verification_uri_complete.",
        httpStatus: response.status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  let verificationUri: string;
  if (rawVerificationUri !== undefined) {
    if (typeof rawVerificationUri !== "string" || !rawVerificationUri.trim()) {
      throw createRedactedDeviceError(
        {
          code: "invalid_response",
          reason: "device_auth_invalid_response",
          message: "Device authorization response returned an empty or invalid verification_uri.",
          httpStatus: response.status,
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }
    const parsedUri = parseHttpUrlStrict(rawVerificationUri.trim());
    if (!parsedUri) {
      throw createRedactedDeviceError(
        {
          code: "invalid_response",
          reason: "device_auth_invalid_response",
          message: "Device authorization response returned an invalid verification_uri.",
          httpStatus: response.status,
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }
    if (uriLeaksDeviceCode(rawVerificationUri.trim(), parsedUri, deviceCode)) {
      throw createRedactedDeviceError(
        {
          code: "invalid_response",
          reason: "device_auth_invalid_response",
          message: "Device authorization response leaked device_code in verification_uri.",
          httpStatus: response.status,
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }
    verificationUri = rawVerificationUri.trim();
  } else {
    const derived = new URL(parsedCompleteUri.toString());
    derived.search = "";
    derived.hash = "";
    verificationUri = derived.toString();
  }

  const echoedPurpose = readNonEmptyString(payload, "purpose");
  if (echoedPurpose !== undefined && echoedPurpose !== options.purpose) {
    throw createRedactedDeviceError(
      {
        code: "purpose_mismatch",
        reason: "purpose_mismatch",
        message: `Device authorization response purpose "${echoedPurpose}" did not match requested "${options.purpose}".`,
        httpStatus: response.status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  const expiresIn = readFiniteNumber(payload, "expires_in");
  if (expiresIn === undefined || expiresIn <= 0) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message: "Device authorization response omitted a positive expires_in value.",
        httpStatus: response.status,
        purpose: options.purpose,
      },
      knownSecrets,
    );
  }

  const rawInterval = payload?.interval;
  let interval = DEFAULT_POLL_INTERVAL_SEC;
  if (rawInterval !== undefined) {
    if (typeof rawInterval !== "number" || !Number.isFinite(rawInterval) || rawInterval <= 0) {
      throw createRedactedDeviceError(
        {
          code: "invalid_response",
          reason: "device_auth_invalid_response",
          message: "Device authorization response returned an invalid polling interval.",
          httpStatus: response.status,
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }
    interval = rawInterval;
  }

  const expiresAt =
    resolveIsoTimestamp(payload, ["expires_at", "expiresAt"], ["expires_in"], now()) ??
    new Date(now() + expiresIn * 1000).toISOString();

  return {
    deviceCode,
    userCode,
    verificationUri,
    verificationUriComplete,
    expiresIn,
    interval,
    purpose: options.purpose,
    expiresAt,
  };
}

/**
 * Polls for RFC 8628 / ADR 008 device authorization completion.
 *
 * - `ui_login` and `ui_step_up` poll ONLY `POST ${normalizedAuthBase}/oauth2/device-result`.
 * - `profile_enroll` and `connector_enrollment` poll `POST ${normalizedAuthBase}/oauth2/token`
 *   with `grant_type=urn:ietf:params:oauth:grant-type:device_code` and `device_code` in POST body.
 */
export async function pollDeviceAuthorization(
  options: PollDeviceAuthorizationOptions,
): Promise<DeviceAuthorizationPollResult> {
  if (!options.clientId.trim()) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "invalid_client",
      message: "OAuth clientId is required for device authorization polling.",
      purpose: isDeviceAuthPurpose(options.purpose) ? options.purpose : undefined,
    });
  }
  if (!options.deviceCode.trim()) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "invalid_grant",
      message: "deviceCode is required for device authorization polling.",
      purpose: isDeviceAuthPurpose(options.purpose) ? options.purpose : undefined,
    });
  }
  if (!isDeviceAuthPurpose(options.purpose)) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "purpose_mismatch",
      message: "Invalid device authorization purpose.",
    });
  }

  const expiresAtMs = parseExpiresAtMs(options.expiresAt);
  if (!Number.isFinite(expiresAtMs)) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "expired_token",
      message: "A valid expiresAt timestamp is required for device authorization polling.",
      purpose: options.purpose,
    });
  }

  const knownSecrets: (string | null | undefined)[] = [options.deviceCode, options.userCode];
  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const fetchFn = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const sleepFn = options.sleep ?? defaultSleep;
  const maxTransientBackoffMs = Math.max(
    1,
    options.maxTransientBackoffMs ?? DEFAULT_MAX_TRANSIENT_BACKOFF_MS,
  );
  const requestTimeoutMs = Math.max(1, options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS);

  const initialInterval = options.intervalSec ?? options.interval;
  let currentIntervalSec =
    typeof initialInterval === "number" && Number.isFinite(initialInterval) && initialInterval > 0
      ? initialInterval
      : DEFAULT_POLL_INTERVAL_SEC;

  const uiProofFlow = isUiProofPurpose(options.purpose);
  const endpointUrl = uiProofFlow
    ? `${normalizedBase}/oauth2/device-result`
    : `${normalizedBase}/oauth2/token`;

  const emitEvent = (event: DeviceAuthorizationPollEvent): void => {
    if (!options.onPollEvent) return;
    options.onPollEvent({
      ...event,
      ...(event.message !== undefined
        ? { message: redactDeviceAuthSensitiveData(event.message, knownSecrets) }
        : {}),
    });
  };

  const buildRequestInit = (): RequestInit => {
    if (uiProofFlow) {
      const jsonBody: Record<string, unknown> = {
        client_id: options.clientId.trim(),
        device_code: options.deviceCode,
        purpose: options.purpose,
      };
      if (options.browserChallengeHash?.trim()) {
        jsonBody.browser_challenge_hash = options.browserChallengeHash.trim();
      }
      if (options.nonce?.trim()) {
        jsonBody.nonce = options.nonce.trim();
      }
      if (options.audience?.trim()) {
        jsonBody.audience = options.audience.trim();
      }
      return {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(jsonBody),
      };
    }

    const form = new URLSearchParams();
    form.set("grant_type", DEVICE_CODE_GRANT_TYPE);
    form.set("client_id", options.clientId.trim());
    form.set("device_code", options.deviceCode);
    form.set("purpose", options.purpose);
    if (options.resourceUrl?.trim()) {
      form.set("resource", options.resourceUrl.trim());
    }
    if (options.deviceKey?.trim()) {
      form.set("device_key", options.deviceKey.trim().slice(0, 128));
    }
    if (options.deviceName?.trim()) {
      form.set("device_name", options.deviceName.trim().slice(0, 128));
    }
    if (options.platform?.trim()) {
      form.set("platform", options.platform.trim());
    }
    if (options.osVersion?.trim()) {
      form.set("os_version", options.osVersion.trim().slice(0, 64));
    }
    if (options.clientVersion?.trim()) {
      form.set("client_version", options.clientVersion.trim().slice(0, 64));
    }
    if (options.installationId?.trim()) {
      form.set("installation_id", options.installationId.trim());
    }
    if (options.browserChallengeHash?.trim()) {
      form.set("browser_challenge_hash", options.browserChallengeHash.trim());
    }
    return {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
    };
  };

  let attempt = 0;
  let consecutiveTransientFailures = 0;

  const waitForNextPoll = async (delayMs: number): Promise<void> => {
    if (options.signal?.aborted) {
      emitEvent({
        type: "aborted",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        message: "Device authorization polling aborted.",
      });
      throw createRedactedDeviceError(
        {
          code: "aborted",
          reason: "device_auth_aborted",
          message: "Device authorization polling was aborted.",
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }

    const remainingMs = expiresAtMs - now();
    if (remainingMs <= 0 || delayMs >= remainingMs) {
      emitEvent({
        type: "expired",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        message: "Device authorization expired before next poll.",
      });
      throw createRedactedDeviceError(
        {
          code: "expired_token",
          reason: "expired_token",
          message: "Device authorization expired before approval completed.",
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }

    try {
      await sleepFn(delayMs, options.signal);
    } catch (err) {
      if (
        err instanceof CallerAbortedError ||
        options.signal?.aborted ||
        (err instanceof Error && err.name === "AbortError")
      ) {
        emitEvent({
          type: "aborted",
          purpose: options.purpose,
          attempt,
          intervalSec: currentIntervalSec,
          message: "Device authorization polling aborted while waiting.",
        });
        throw createRedactedDeviceError(
          {
            code: "aborted",
            reason: "device_auth_aborted",
            message: "Device authorization polling was aborted.",
            purpose: options.purpose,
          },
          knownSecrets,
        );
      }
      throw err;
    }
  };

  for (;;) {
    if (options.signal?.aborted) {
      emitEvent({
        type: "aborted",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        message: "Device authorization polling aborted.",
      });
      throw createRedactedDeviceError(
        {
          code: "aborted",
          reason: "device_auth_aborted",
          message: "Device authorization polling was aborted.",
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }

    if (now() >= expiresAtMs) {
      emitEvent({
        type: "expired",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        message: "Device authorization expired.",
      });
      throw createRedactedDeviceError(
        {
          code: "expired_token",
          reason: "expired_token",
          message: "Device authorization expired before approval completed.",
          purpose: options.purpose,
        },
        knownSecrets,
      );
    }

    attempt += 1;
    emitEvent({
      type: "poll_attempt",
      purpose: options.purpose,
      attempt,
      intervalSec: currentIntervalSec,
    });

    let response: Response;
    try {
      response = await fetchWithTimeoutAndAbort(
        fetchFn,
        endpointUrl,
        buildRequestInit(),
        requestTimeoutMs,
        options.signal,
      );
    } catch (err) {
      if (err instanceof CallerAbortedError || options.signal?.aborted) {
        emitEvent({
          type: "aborted",
          purpose: options.purpose,
          attempt,
          intervalSec: currentIntervalSec,
          message: "Device authorization polling aborted during request.",
        });
        throw createRedactedDeviceError(
          {
            code: "aborted",
            reason: "device_auth_aborted",
            message: "Device authorization polling was aborted.",
            purpose: options.purpose,
          },
          knownSecrets,
        );
      }

      consecutiveTransientFailures += 1;
      const baseMs = currentIntervalSec * 1000;
      const backoffMs = Math.min(
        maxTransientBackoffMs,
        Math.round(baseMs * Math.pow(2, consecutiveTransientFailures)),
      );
      emitEvent({
        type: "transient_retry",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        nextDelayMs: backoffMs,
        message: err instanceof Error ? err.message : "Transient network error during polling.",
      });
      await waitForNextPoll(backoffMs);
      continue;
    }

    const payload = await parseJsonSafe(response);

    if (response.ok) {
      const result = parsePollSuccessPayload(payload, response.status, options, now(), knownSecrets);
      emitEvent({
        type: "completed",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
      });
      return result;
    }

    const oauthError = readNonEmptyString(payload, "error");

    if (oauthError === "authorization_pending") {
      consecutiveTransientFailures = 0;
      const delayMs = Math.round(currentIntervalSec * 1000);
      emitEvent({
        type: "authorization_pending",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        nextDelayMs: delayMs,
        httpStatus: response.status,
        errorCode: "authorization_pending",
      });
      await waitForNextPoll(delayMs);
      continue;
    }

    if (oauthError === "slow_down") {
      consecutiveTransientFailures = 0;
      const serverInterval = readFiniteNumber(payload, "interval") ?? 0;
      currentIntervalSec = Math.max(currentIntervalSec + SLOW_DOWN_INCREMENT_SEC, serverInterval);
      const delayMs = Math.round(currentIntervalSec * 1000);
      emitEvent({
        type: "slow_down",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        nextDelayMs: delayMs,
        httpStatus: response.status,
        errorCode: "slow_down",
      });
      await waitForNextPoll(delayMs);
      continue;
    }

    const isTransientHttp =
      response.status >= 500 ||
      response.status === 408 ||
      (response.status === 429 && (!oauthError || !TERMINAL_OAUTH_ERROR_CODES.has(oauthError)));

    if (isTransientHttp) {
      consecutiveTransientFailures += 1;
      const baseMs = currentIntervalSec * 1000;
      const backoffMs = Math.min(
        maxTransientBackoffMs,
        Math.round(baseMs * Math.pow(2, consecutiveTransientFailures)),
      );
      emitEvent({
        type: "transient_retry",
        purpose: options.purpose,
        attempt,
        intervalSec: currentIntervalSec,
        nextDelayMs: backoffMs,
        httpStatus: response.status,
        errorCode: oauthError,
        message: `Transient HTTP ${response.status} during device authorization polling.`,
      });
      await waitForNextPoll(backoffMs);
      continue;
    }

    const terminalErr = mapOAuthErrorToDeviceError(
      response.status,
      payload,
      options.purpose,
      knownSecrets,
    );
    emitEvent({
      type: "error",
      purpose: options.purpose,
      attempt,
      intervalSec: currentIntervalSec,
      httpStatus: response.status,
      errorCode: terminalErr.code,
      message: terminalErr.message,
    });
    throw terminalErr;
  }
}

/**
 * Completes a staged 12-hour device enrollment handoff at
 * `POST ${normalizedAuthBase}/oauth2/handoff-activate` using a fresh `ui_step_up` proof,
 * atomically executing the writer switch and minting active connector tokens.
 */
export async function activateStagedEnrollment(
  options: ActivateStagedEnrollmentOptions,
): Promise<ActivateStagedEnrollmentResult> {
  if (!options.stagedConsentId.trim()) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "handoff_failed",
      message: "stagedConsentId is required to activate staged enrollment.",
    });
  }
  if (!options.stepUpProofToken.trim()) {
    throw createRedactedDeviceError(
      {
        code: "invalid_request",
        reason: "handoff_failed",
        message: "stepUpProofToken is required to activate staged enrollment.",
      },
      [options.stagedConsentId],
    );
  }
  if (
    !Number.isInteger(options.expectedAuthorityGeneration) ||
    options.expectedAuthorityGeneration < 0
  ) {
    throw createRedactedDeviceError(
      {
        code: "invalid_request",
        reason: "handoff_failed",
        message: "expectedAuthorityGeneration must be a non-negative integer.",
      },
      [options.stagedConsentId, options.stepUpProofToken],
    );
  }
  if (!options.newDeviceId.trim() || !options.vaultId.trim()) {
    throw createRedactedDeviceError(
      {
        code: "invalid_request",
        reason: "handoff_failed",
        message: "newDeviceId and vaultId are required to activate staged enrollment.",
      },
      [options.stagedConsentId, options.stepUpProofToken],
    );
  }

  const knownSecrets: (string | null | undefined)[] = [
    options.stagedConsentId,
    options.stepUpProofToken,
  ];
  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const platformInfo = getPlatformInfo();
  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;

  const body: Record<string, unknown> = {
    staged_consent_id: options.stagedConsentId.trim(),
    step_up_proof_token: options.stepUpProofToken.trim(),
    expected_authority_generation: options.expectedAuthorityGeneration,
    new_device_id: options.newDeviceId.trim(),
    vault_id: options.vaultId.trim(),
    device_name: (options.deviceName ?? platformInfo.deviceName).slice(0, 128),
    platform: options.platform ?? platformInfo.platform,
    os_version: (options.osVersion ?? platformInfo.osVersion).slice(0, 64),
  };

  if (options.clientId?.trim()) {
    body.client_id = options.clientId.trim();
  }
  if (options.inboxPublicKey?.trim()) {
    body.inbox_public_key = options.inboxPublicKey.trim();
  }
  if (options.deviceKey?.trim()) {
    body.device_key = options.deviceKey.trim().slice(0, 128);
  }
  if (options.clientVersion?.trim()) {
    body.client_version = options.clientVersion.trim().slice(0, 64);
  }
  if (options.installationId?.trim()) {
    body.installation_id = options.installationId.trim();
  }
  if (options.resourceUrl?.trim()) {
    body.resource = options.resourceUrl.trim();
  }

  let response: Response;
  try {
    response = await fetchWithTimeoutAndAbort(
      fetchFn,
      `${normalizedBase}/oauth2/handoff-activate`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
      },
      timeoutMs,
      options.signal,
    );
  } catch (err) {
    if (err instanceof CallerAbortedError || options.signal?.aborted) {
      throw createRedactedDeviceError(
        {
          code: "aborted",
          reason: "device_auth_aborted",
          message: "Staged enrollment activation was aborted.",
        },
        knownSecrets,
      );
    }
    throw createRedactedDeviceError(
      {
        code: "handoff_failed",
        reason: "handoff_failed",
        message: `Staged enrollment activation failed: ${err instanceof Error ? err.message : "network error"}`,
      },
      knownSecrets,
    );
  }

  const payload = await parseJsonSafe(response);
  if (!response.ok) {
    throw mapOAuthErrorToDeviceError(response.status, payload, undefined, knownSecrets);
  }

  if (!payload) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message: "Staged enrollment activation returned an empty or non-JSON response.",
        httpStatus: response.status,
      },
      knownSecrets,
    );
  }

  const tokens = extractTokensFromPayload(payload, response.status, undefined, knownSecrets);
  const responseSecrets = [...knownSecrets, tokens.accessToken, tokens.refreshToken];

  const designatedWriterDeviceId = readNonEmptyString(
    payload,
    "designated_writer_device_id",
    "designatedWriterDeviceId",
  );
  const authorityGeneration = readFiniteNumber(
    payload,
    "authority_generation",
    "authorityGeneration",
  );
  const writerGeneration =
    readFiniteNumber(payload, "writer_generation", "writerGeneration") ?? authorityGeneration;
  const installationId = readNonEmptyString(payload, "installation_id", "installationId");

  if (
    !designatedWriterDeviceId ||
    authorityGeneration === undefined ||
    writerGeneration === undefined ||
    !installationId
  ) {
    throw createRedactedDeviceError(
      {
        code: "invalid_response",
        reason: "device_auth_invalid_response",
        message:
          "Staged enrollment activation response is missing writer switch or installation fields.",
        httpStatus: response.status,
      },
      responseSecrets,
    );
  }

  return {
    tokens,
    designatedWriterDeviceId,
    authorityGeneration,
    writerGeneration,
    installationId,
  };
}

/**
 * Cancels a pending staged enrollment consent at
 * `POST ${normalizedAuthBase}/oauth2/handoff-cancel`, leaving any incumbent installation untouched.
 */
export async function cancelStagedEnrollment(
  options: CancelStagedEnrollmentOptions,
): Promise<void> {
  if (!options.stagedConsentId.trim()) {
    throw createRedactedDeviceError({
      code: "invalid_request",
      reason: "handoff_failed",
      message: "stagedConsentId is required to cancel staged enrollment.",
    });
  }

  const knownSecrets: (string | null | undefined)[] = [options.stagedConsentId];
  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;

  const body: Record<string, unknown> = {
    staged_consent_id: options.stagedConsentId.trim(),
  };
  if (options.clientId?.trim()) {
    body.client_id = options.clientId.trim();
  }
  if (options.reason?.trim()) {
    body.reason = options.reason.trim();
  }

  let response: Response;
  try {
    response = await fetchWithTimeoutAndAbort(
      fetchFn,
      `${normalizedBase}/oauth2/handoff-cancel`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
      },
      timeoutMs,
      options.signal,
    );
  } catch (err) {
    if (err instanceof CallerAbortedError || options.signal?.aborted) {
      throw createRedactedDeviceError(
        {
          code: "aborted",
          reason: "device_auth_aborted",
          message: "Staged enrollment cancellation was aborted.",
        },
        knownSecrets,
      );
    }
    throw createRedactedDeviceError(
      {
        code: "handoff_failed",
        reason: "handoff_failed",
        message: `Staged enrollment cancellation failed: ${err instanceof Error ? err.message : "network error"}`,
      },
      knownSecrets,
    );
  }

  if (!response.ok) {
    const payload = await parseJsonSafe(response);
    throw mapOAuthErrorToDeviceError(response.status, payload, undefined, knownSecrets);
  }
}
