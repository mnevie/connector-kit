import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { INGESTION_API_BASE_URL, INGESTION_SCOPES } from "@mnevie/ingestion-protocol";
import { getPlatformInfo, openExternalUrl } from "../platform/index.js";
import { OAuthAuthError } from "./errors.js";

export const DEFAULT_AUTH_BASE_URL = "https://mnevie.com";
export const CONNECTOR_OAUTH_SCOPES = [...INGESTION_SCOPES, "offline_access"] as const;

export function createCodeVerifier(): string {
  return crypto.randomBytes(32).toString("base64url");
}

export function computeS256Challenge(codeVerifier: string): string {
  return crypto.createHash("sha256").update(codeVerifier).digest("base64url");
}

export function normalizeAuthBaseUrl(authBaseUrl = DEFAULT_AUTH_BASE_URL): string {
  const parsed = new URL(authBaseUrl);
  const trimmedPath = parsed.pathname.replace(/\/+$/, "");
  const authPath = trimmedPath.endsWith("/api/auth") ? trimmedPath : `${trimmedPath}/api/auth`;
  parsed.pathname = authPath;
  parsed.search = "";
  parsed.hash = "";
  return parsed.toString().replace(/\/+$/, "");
}

export function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface BuildAuthorizeUrlOptions {
  authBaseUrl?: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  resourceUrl?: string;
  scopes?: readonly string[];
}

export function buildAuthorizeUrl(options: BuildAuthorizeUrlOptions): string {
  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const authorizeUrl = new URL(`${normalizedBase}/oauth2/authorize`);
  const scopes = options.scopes ?? CONNECTOR_OAUTH_SCOPES;
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", options.clientId);
  authorizeUrl.searchParams.set("redirect_uri", options.redirectUri);
  authorizeUrl.searchParams.set("scope", scopes.join(" "));
  authorizeUrl.searchParams.set("resource", options.resourceUrl ?? INGESTION_API_BASE_URL);
  authorizeUrl.searchParams.set("code_challenge", options.codeChallenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  authorizeUrl.searchParams.set("state", options.state);
  return authorizeUrl.toString();
}

export interface OAuthTokenResponse {
  accessToken: string;
  refreshToken: string;
  expiresInSec: number;
  scope: string;
  tokenType: string;
}

export interface StartLoopbackOAuthSignInOptions {
  clientId: string;
  clientVersion: string;
  deviceKey: string;
  deviceName?: string;
  installationId?: string;
  authBaseUrl?: string;
  resourceUrl?: string;
  scopes?: readonly string[];
  timeoutMs?: number;
  openBrowser?: (authorizeUrl: string) => Promise<void> | void;
  fetchImpl?: typeof fetch;
}

const CALLBACK_SUCCESS_HTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Mnevie Connector Sign-In</title></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 48px; color: #111827;">
  <h1>Sign-in complete</h1>
  <p>You can close this browser tab and return to the Mnevie Connector app.</p>
</body>
</html>`;

const CALLBACK_ERROR_HTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Mnevie Connector Sign-In</title></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 48px; color: #991b1b;">
  <h1>Sign-in failed</h1>
  <p>Please return to the Mnevie Connector app and try again.</p>
</body>
</html>`;

export function parseTokenEndpointError(
  status: number,
  body: Record<string, unknown> | null,
): OAuthAuthError {
  const oauthError = typeof body?.error === "string" ? body.error : undefined;
  const oauthErrorDescription =
    typeof body?.error_description === "string" ? body.error_description : undefined;

  if (status === 403 && oauthError === "tenant_deleted") {
    return new OAuthAuthError({
      reason: "tenant_deleted",
      message: oauthErrorDescription ?? "Tenant deletion fence active.",
      wipeRequired: true,
      httpStatus: status,
      oauthError,
      oauthErrorDescription,
    });
  }

  if (status === 403 && oauthError === "installation_revoked") {
    return new OAuthAuthError({
      reason: "installation_revoked",
      message: oauthErrorDescription ?? "Connector installation has been revoked.",
      wipeRequired: true,
      httpStatus: status,
      oauthError,
      oauthErrorDescription,
    });
  }

  if (oauthError === "invalid_grant") {
    if (oauthErrorDescription === "stale_generation_takeover") {
      return new OAuthAuthError({
        reason: "stale_generation_takeover",
        message: "Connector installation is active on another device (stale generation takeover).",
        wipeRequired: true,
        takeover: true,
        httpStatus: status,
        oauthError,
        oauthErrorDescription,
      });
    }
    if (oauthErrorDescription === "installation_revoked") {
      return new OAuthAuthError({
        reason: "installation_revoked",
        message: "Connector installation has been revoked.",
        wipeRequired: true,
        httpStatus: status,
        oauthError,
        oauthErrorDescription,
      });
    }
    if (oauthErrorDescription === "device_revoked") {
      return new OAuthAuthError({
        reason: "device_revoked",
        message: "Connector device has been revoked.",
        wipeRequired: true,
        httpStatus: status,
        oauthError,
        oauthErrorDescription,
      });
    }
    return new OAuthAuthError({
      reason: "requires_reconnect",
      message: oauthErrorDescription ?? "OAuth refresh token expired or invalid; sign in again.",
      wipeRequired: false,
      httpStatus: status,
      oauthError,
      oauthErrorDescription,
    });
  }

  return new OAuthAuthError({
    reason: "oauth_exchange_failed",
    message: `OAuth token endpoint returned HTTP ${status}${oauthError ? ` (${oauthError})` : ""}.`,
    wipeRequired: false,
    httpStatus: status,
    oauthError,
    oauthErrorDescription,
  });
}

function createAbortError(message = "The operation was aborted."): Error {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

async function raceWithAbortSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) {
    return await promise;
  }
  if (signal.aborted) {
    throw createAbortError();
  }
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        onAbort = () => reject(createAbortError());
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    if (onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

async function parseJsonSafe(response: Response): Promise<Record<string, unknown> | null> {
  const text = await response.text();
  if (!text) {
    return null;
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    return typeof parsed === "object" && parsed !== null
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export async function exchangeAuthorizationCode(options: {
  authBaseUrl?: string;
  clientId: string;
  code: string;
  redirectUri: string;
  codeVerifier: string;
  resourceUrl?: string;
  deviceKey: string;
  deviceName?: string;
  clientVersion: string;
  installationId?: string;
  fetchImpl?: typeof fetch;
}): Promise<OAuthTokenResponse> {
  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const platformInfo = getPlatformInfo();
  const form = new URLSearchParams();
  form.set("grant_type", "authorization_code");
  form.set("client_id", options.clientId);
  form.set("code", options.code);
  form.set("redirect_uri", options.redirectUri);
  form.set("code_verifier", options.codeVerifier);
  form.set("resource", options.resourceUrl ?? INGESTION_API_BASE_URL);
  form.set("device_key", options.deviceKey.slice(0, 128));
  form.set("device_name", (options.deviceName ?? platformInfo.deviceName).slice(0, 128));
  form.set("platform", platformInfo.platform);
  form.set("os_version", platformInfo.osVersion.slice(0, 64));
  form.set("client_version", options.clientVersion.slice(0, 64));
  if (options.installationId) {
    form.set("installation_id", options.installationId);
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const response = await fetchFn(`${normalizedBase}/oauth2/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: form.toString(),
  });

  const payload = await parseJsonSafe(response);
  if (!response.ok) {
    throw parseTokenEndpointError(response.status, payload);
  }

  const accessToken = typeof payload?.access_token === "string" ? payload.access_token : "";
  const refreshToken = typeof payload?.refresh_token === "string" ? payload.refresh_token : "";
  const expiresInSec =
    typeof payload?.expires_in === "number" && Number.isFinite(payload.expires_in)
      ? payload.expires_in
      : 3600;
  const scope =
    typeof payload?.scope === "string"
      ? payload.scope
      : CONNECTOR_OAUTH_SCOPES.join(" ");
  const tokenType = typeof payload?.token_type === "string" ? payload.token_type : "Bearer";

  if (!accessToken || !refreshToken) {
    throw new OAuthAuthError({
      reason: "oauth_exchange_failed",
      message: "OAuth token endpoint omitted access_token or refresh_token.",
      httpStatus: response.status,
    });
  }

  return {
    accessToken,
    refreshToken,
    expiresInSec,
    scope,
    tokenType,
  };
}

export async function refreshOAuthAccessToken(options: {
  authBaseUrl?: string;
  clientId: string;
  refreshToken: string;
  resourceUrl?: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}): Promise<OAuthTokenResponse> {
  const normalizedBase = normalizeAuthBaseUrl(options.authBaseUrl);
  const form = new URLSearchParams();
  form.set("grant_type", "refresh_token");
  form.set("client_id", options.clientId);
  form.set("refresh_token", options.refreshToken);
  form.set("resource", options.resourceUrl ?? INGESTION_API_BASE_URL);

  if (options.signal?.aborted) {
    throw createAbortError();
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const fetchPromise = fetchFn(`${normalizedBase}/oauth2/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: form.toString(),
    ...(options.signal ? { signal: options.signal } : {}),
  });
  fetchPromise.catch(() => {});
  const response = await raceWithAbortSignal(fetchPromise, options.signal);

  const payloadPromise = parseJsonSafe(response);
  payloadPromise.catch(() => {});
  const payload = await raceWithAbortSignal(payloadPromise, options.signal);
  if (!response.ok) {
    throw parseTokenEndpointError(response.status, payload);
  }

  const accessToken = typeof payload?.access_token === "string" ? payload.access_token : "";
  const rotatedRefreshToken =
    typeof payload?.refresh_token === "string" ? payload.refresh_token : "";
  const expiresInSec =
    typeof payload?.expires_in === "number" && Number.isFinite(payload.expires_in)
      ? payload.expires_in
      : 3600;
  const scope =
    typeof payload?.scope === "string"
      ? payload.scope
      : CONNECTOR_OAUTH_SCOPES.join(" ");
  const tokenType = typeof payload?.token_type === "string" ? payload.token_type : "Bearer";

  if (!accessToken || !rotatedRefreshToken) {
    throw new OAuthAuthError({
      reason: "requires_reconnect",
      message: "OAuth refresh response omitted rotated tokens.",
      wipeRequired: false,
      httpStatus: response.status,
    });
  }

  return {
    accessToken,
    refreshToken: rotatedRefreshToken,
    expiresInSec,
    scope,
    tokenType,
  };
}

export async function startLoopbackOAuthSignIn(
  options: StartLoopbackOAuthSignInOptions,
): Promise<OAuthTokenResponse> {
  if (!options.clientId.trim()) {
    throw new Error("OAuth clientId is required (connector-kit never hardcodes a client ID).");
  }

  const codeVerifier = createCodeVerifier();
  const codeChallenge = computeS256Challenge(codeVerifier);
  const expectedState = crypto.randomBytes(24).toString("base64url");
  const timeoutMs = options.timeoutMs ?? 5 * 60 * 1000;

  let resolveCallback!: (value: { code: string }) => void;
  let rejectCallback!: (reason: unknown) => void;
  const callbackPromise = new Promise<{ code: string }>((resolve, reject) => {
    resolveCallback = resolve;
    rejectCallback = reject;
  });

  let settled = false;
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (reqUrl.pathname !== "/callback") {
      res.writeHead(404, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
      res.end("Not found");
      return;
    }
    if (settled) {
      res.writeHead(409, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
      res.end("Sign-in already completed.");
      return;
    }

    const receivedState = reqUrl.searchParams.get("state") ?? "";
    if (!receivedState || !constantTimeEquals(receivedState, expectedState)) {
      settled = true;
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(CALLBACK_ERROR_HTML);
      rejectCallback(
        new OAuthAuthError({
          reason: "oauth_state_mismatch",
          message: "OAuth callback state validation failed.",
        }),
      );
      return;
    }

    const oauthError = reqUrl.searchParams.get("error");
    if (oauthError) {
      settled = true;
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(CALLBACK_ERROR_HTML);
      rejectCallback(
        new OAuthAuthError({
          reason: "oauth_denied",
          message: `OAuth authorization denied: ${oauthError}`,
          oauthError,
          oauthErrorDescription: reqUrl.searchParams.get("error_description") ?? undefined,
        }),
      );
      return;
    }

    const code = reqUrl.searchParams.get("code");
    if (!code) {
      settled = true;
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(CALLBACK_ERROR_HTML);
      rejectCallback(
        new OAuthAuthError({
          reason: "oauth_exchange_failed",
          message: "OAuth callback missing authorization code.",
        }),
      );
      return;
    }

    settled = true;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(CALLBACK_SUCCESS_HTML);
    resolveCallback({ code });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });

  const timer = setTimeout(() => {
    if (!settled) {
      settled = true;
      rejectCallback(
        new OAuthAuthError({
          reason: "oauth_timeout",
          message: "Timed out waiting for OAuth browser callback.",
        }),
      );
    }
  }, timeoutMs);

  try {
    const address = server.address() as AddressInfo | null;
    if (!address || typeof address.port !== "number") {
      throw new Error("Failed to bind loopback OAuth callback server.");
    }
    const redirectUri = `http://127.0.0.1:${address.port}/callback`;
    const authorizeUrl = buildAuthorizeUrl({
      authBaseUrl: options.authBaseUrl,
      clientId: options.clientId,
      redirectUri,
      codeChallenge,
      state: expectedState,
      resourceUrl: options.resourceUrl,
      scopes: options.scopes,
    });

    const opener = options.openBrowser ?? ((url: string) => openExternalUrl(url));
    const [, { code }] = await Promise.all([
      Promise.resolve().then(() => opener(authorizeUrl)),
      callbackPromise,
    ]);

    return await exchangeAuthorizationCode({
      authBaseUrl: options.authBaseUrl,
      clientId: options.clientId,
      code,
      redirectUri,
      codeVerifier,
      resourceUrl: options.resourceUrl,
      deviceKey: options.deviceKey,
      deviceName: options.deviceName,
      clientVersion: options.clientVersion,
      installationId: options.installationId,
      fetchImpl: options.fetchImpl,
    });
  } finally {
    clearTimeout(timer);
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }
}
