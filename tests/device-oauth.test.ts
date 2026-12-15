import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { INGESTION_API_BASE_URL, INGESTION_SCOPES } from "@mnevie/ingestion-protocol";
import {
  DEVICE_AUTH_PURPOSES,
  DEVICE_CODE_GRANT_TYPE,
  DeviceOAuthError,
  OAuthAuthError,
  activateStagedEnrollment,
  cancelStagedEnrollment,
  pollDeviceAuthorization,
  redactDeviceAuthSensitiveData,
  startDeviceAuthorization,
  type DeviceAuthorizationPollEvent,
  type DeviceAuthPurpose,
} from "../src/index.js";
import { getPlatformKind } from "../src/platform/index.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function readRequestBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function withLocalServer(
  handler: http.RequestListener,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });

  try {
    const address = server.address() as AddressInfo;
    await fn(`http://127.0.0.1:${address.port}`);
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }
}

describe("RFC 8628 Device Authorization Grant with ADR 008 extensions", () => {
  it("exports canonical grant type and all four ADR 008 purposes", () => {
    expect(DEVICE_CODE_GRANT_TYPE).toBe("urn:ietf:params:oauth:grant-type:device_code");
    expect(DEVICE_AUTH_PURPOSES).toEqual([
      "ui_login",
      "ui_step_up",
      "profile_enroll",
      "connector_enrollment",
    ]);
  });

  it("redacts device_code, user_code, proof_token, access_token, and refresh_token from logs and errors", () => {
    const rawJson = JSON.stringify({
      device_code: "dc_secret_value_001",
      user_code: "WDJB-MJHT",
      proof_token: "pt_secret_002",
      access_token: "at_secret_003",
      refresh_token: "rt_secret_004",
      error: "access_denied",
    });
    const scrubbedJson = redactDeviceAuthSensitiveData(rawJson);
    expect(scrubbedJson).not.toContain("dc_secret_value_001");
    expect(scrubbedJson).not.toContain("WDJB-MJHT");
    expect(scrubbedJson).not.toContain("pt_secret_002");
    expect(scrubbedJson).not.toContain("at_secret_003");
    expect(scrubbedJson).not.toContain("rt_secret_004");
    expect(scrubbedJson).toContain("access_denied");

    const rawUrlAndQuery =
      "Failed GET https://mnevie.com/activate?user_code=QWER-TYUI&device_code=dc_leak_999 Authorization: Bearer tok_bearer_xyz";
    const scrubbedQuery = redactDeviceAuthSensitiveData(rawUrlAndQuery);
    expect(scrubbedQuery).not.toContain("QWER-TYUI");
    expect(scrubbedQuery).not.toContain("dc_leak_999");
    expect(scrubbedQuery).not.toContain("tok_bearer_xyz");

    const rawJwt = "header.payload.sig eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1XzEifQ.c2lnbmF0dXJl";
    const scrubbedJwt = redactDeviceAuthSensitiveData(rawJwt);
    expect(scrubbedJwt).not.toContain("eyJhbGciOiJFZERTQSJ9");

    const rawKnown = "Server echoed raw secret opaque_dc_777 and url%20encoded%2Fval";
    const scrubbedKnown = redactDeviceAuthSensitiveData(rawKnown, [
      "opaque_dc_777",
      "url encoded/val",
    ]);
    expect(scrubbedKnown).not.toContain("opaque_dc_777");
    expect(scrubbedKnown).not.toContain("url%20encoded%2Fval");
  });

  it("sends all ADR 008 device-authorization parameters and validates response strictly", async () => {
    let seenUrl = "";
    let seenForm: Record<string, string> = {};
    const fixedNow = Date.parse("2026-12-15T10:00:00.000Z");

    const res = await startDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain-appliance",
      purpose: "profile_enroll",
      scopes: [...INGESTION_SCOPES, "offline_access"],
      resourceUrl: INGESTION_API_BASE_URL,
      applianceId: "app_01",
      audience: "https://home-box.local:8443",
      browserChallengeHash: "bch_sha256_abc",
      nonce: "nonce_xyz",
      targetProfileId: "prof_01",
      operationDigest: "sha256:op_digest",
      expectedOwnerUserId: "usr_canonical_1",
      deviceKey: "dev_key_1",
      deviceName: "Family Mac Mini",
      platform: "macos",
      osVersion: "15.2",
      clientVersion: "0.2.0",
      now: () => fixedNow,
      fetchImpl: async (input, init) => {
        seenUrl = String(input);
        const params = new URLSearchParams(String(init?.body ?? ""));
        seenForm = Object.fromEntries(params.entries());
        return jsonResponse({
          device_code: "dc_high_entropy_123456",
          user_code: "ABCD-EFGH",
          verification_uri: "https://mnevie.com/activate",
          verification_uri_complete: "https://mnevie.com/activate?user_code=ABCD-EFGH",
          expires_in: 600,
          interval: 5,
          purpose: "profile_enroll",
        });
      },
    });

    expect(seenUrl).toBe("https://mnevie.com/api/auth/oauth2/device-authorization");
    expect(seenForm).toMatchObject({
      client_id: "mnevie-brain-appliance",
      purpose: "profile_enroll",
      scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
      resource: INGESTION_API_BASE_URL,
      appliance_id: "app_01",
      audience: "https://home-box.local:8443",
      browser_challenge_hash: "bch_sha256_abc",
      nonce: "nonce_xyz",
      target_profile_id: "prof_01",
      operation_digest: "sha256:op_digest",
      expected_owner_user_id: "usr_canonical_1",
      device_key: "dev_key_1",
      device_name: "Family Mac Mini",
      platform: "macos",
      os_version: "15.2",
      client_version: "0.2.0",
    });

    expect(res).toEqual({
      deviceCode: "dc_high_entropy_123456",
      userCode: "ABCD-EFGH",
      verificationUri: "https://mnevie.com/activate",
      verificationUriComplete: "https://mnevie.com/activate?user_code=ABCD-EFGH",
      expiresIn: 600,
      interval: 5,
      purpose: "profile_enroll",
      expiresAt: "2026-12-15T10:10:00.000Z",
    });
  });

  it("rejects malformed device-authorization responses and verification_uri_complete leaking device_code", async () => {
    // Missing required fields
    for (const payload of [
      { user_code: "ABCD-EFGH", verification_uri_complete: "https://mnevie.com/activate?user_code=ABCD-EFGH", expires_in: 300 },
      { device_code: "dc_12345", verification_uri_complete: "https://mnevie.com/activate", expires_in: 300 },
      { device_code: "dc_12345", user_code: "ABCD-EFGH", expires_in: 300 },
    ]) {
      await expect(
        startDeviceAuthorization({
          clientId: "mnevie-brain",
          purpose: "ui_login",
          fetchImpl: async () => jsonResponse(payload),
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof DeviceOAuthError &&
          err instanceof OAuthAuthError &&
          err.code === "invalid_response",
      );
    }

    // verification_uri_complete leaks device_code
    const secretDeviceCode = "dc_never_put_in_url_secret_9876";
    const secretUserCode = "ZXCV-BNML";
    await expect(
      startDeviceAuthorization({
        clientId: "mnevie-brain",
        purpose: "ui_login",
        fetchImpl: async () =>
          jsonResponse({
            device_code: secretDeviceCode,
            user_code: secretUserCode,
            verification_uri: "https://mnevie.com/activate",
            verification_uri_complete: `https://mnevie.com/activate?user_code=${secretUserCode}&device_code=${secretDeviceCode}`,
            expires_in: 300,
          }),
      }),
    ).rejects.toSatisfy((err: unknown) => {
      if (!(err instanceof DeviceOAuthError)) return false;
      return (
        err.code === "invalid_response" &&
        !err.message.includes(secretDeviceCode) &&
        !err.message.includes(secretUserCode)
      );
    });

    // Purpose echo mismatch
    await expect(
      startDeviceAuthorization({
        clientId: "mnevie-brain",
        purpose: "ui_login",
        fetchImpl: async () =>
          jsonResponse({
            device_code: "dc_purpose_test",
            user_code: "QWER-ASDF",
            verification_uri: "https://mnevie.com/activate",
            verification_uri_complete: "https://mnevie.com/activate?user_code=QWER-ASDF",
            expires_in: 300,
            purpose: "connector_enrollment",
          }),
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof DeviceOAuthError &&
        err.code === "purpose_mismatch" &&
        err.reason === "purpose_mismatch",
    );
  });

  it("routes ui_login and ui_step_up ONLY to /oauth2/device-result and NEVER to /oauth2/token", async () => {
    const visitedPaths: string[] = [];

    const loginResult = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain",
      deviceCode: "dc_ui_login_1",
      purpose: "ui_login",
      nonce: "nonce_login_1",
      audience: "https://box.local:8443",
      browserChallengeHash: "bch_1",
      expiresAt: Date.now() + 60_000,
      sleep: async () => {},
      fetchImpl: async (input, init) => {
        const parsed = new URL(String(input));
        visitedPaths.push(parsed.pathname);
        expect(parsed.search).toBe("");
        expect(parsed.pathname).toBe("/api/auth/oauth2/device-result");
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        expect(body.device_code).toBe("dc_ui_login_1");
        expect(body.purpose).toBe("ui_login");
        return jsonResponse({
          purpose: "ui_login",
          proof_token: "proof_login_tok_1",
          expires_at: "2026-12-15T10:01:00.000Z",
          nonce: "nonce_login_1",
          audience: "https://box.local:8443",
          canonical_user_id: "usr_alice",
          cloud_session_id: "csess_123",
        });
      },
    });

    expect(loginResult).toEqual({
      kind: "ui_login_proof",
      proofToken: "proof_login_tok_1",
      expiresAt: "2026-12-15T10:01:00.000Z",
      nonce: "nonce_login_1",
      audience: "https://box.local:8443",
      canonicalUserId: "usr_alice",
      cloudSessionId: "csess_123",
    });

    const stepUpResult = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain",
      deviceCode: "dc_ui_step_up_1",
      purpose: "ui_step_up",
      nonce: "nonce_stepup_1",
      audience: "https://box.local:8443",
      operationDigest: "sha256:switch_writer_42",
      expiresAt: Date.now() + 60_000,
      sleep: async () => {},
      fetchImpl: async (input, init) => {
        const parsed = new URL(String(input));
        visitedPaths.push(parsed.pathname);
        expect(parsed.search).toBe("");
        expect(parsed.pathname).toBe("/api/auth/oauth2/device-result");
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        expect(body.purpose).toBe("ui_step_up");
        return jsonResponse({
          purpose: "ui_step_up",
          proof_token: "proof_stepup_tok_1",
          expires_at: "2026-12-15T10:01:00.000Z",
          nonce: "nonce_stepup_1",
          audience: "https://box.local:8443",
          canonical_user_id: "usr_alice",
          operation_digest: "sha256:switch_writer_42",
          target_profile_id: "prof_alice",
        });
      },
    });

    expect(stepUpResult).toEqual({
      kind: "ui_step_up_proof",
      proofToken: "proof_stepup_tok_1",
      expiresAt: "2026-12-15T10:01:00.000Z",
      nonce: "nonce_stepup_1",
      audience: "https://box.local:8443",
      canonicalUserId: "usr_alice",
      operationDigest: "sha256:switch_writer_42",
      targetProfileId: "prof_alice",
    });

    expect(visitedPaths.every((p) => p === "/api/auth/oauth2/device-result")).toBe(true);
    expect(visitedPaths.some((p) => p.includes("/oauth2/token"))).toBe(false);
  });

  it("handles profile_enroll active & 12h staged, and connector_enrollment active & staged via /oauth2/token", async () => {
    // 1. profile_enroll active
    const enrolledActive = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain",
      deviceCode: "dc_enroll_active",
      purpose: "profile_enroll",
      expiresAt: Date.now() + 60_000,
      fetchImpl: async (input, init) => {
        const parsed = new URL(String(input));
        expect(parsed.pathname).toBe("/api/auth/oauth2/token");
        expect(parsed.search).toBe("");
        const params = new URLSearchParams(String(init?.body ?? ""));
        expect(params.get("grant_type")).toBe(DEVICE_CODE_GRANT_TYPE);
        expect(params.get("device_code")).toBe("dc_enroll_active");
        return jsonResponse({
          purpose: "profile_enroll",
          ui_proof_token: "ui_proof_enroll_1",
          ui_proof_expires_at: "2026-12-15T10:01:00.000Z",
          canonical_user_id: "usr_bob",
          access_token: "at_bob_1",
          refresh_token: "rt_bob_1",
          expires_in: 3600,
          scope: "ingest:events offline_access",
          token_type: "Bearer",
          installation_id: "inst_bob_1",
          designated_writer_device_id: "dev_bob_new",
          authority_generation: 1,
        });
      },
    });

    expect(enrolledActive).toEqual({
      kind: "enrolled_active",
      uiProofToken: "ui_proof_enroll_1",
      uiProofExpiresAt: "2026-12-15T10:01:00.000Z",
      canonicalUserId: "usr_bob",
      tokens: {
        accessToken: "at_bob_1",
        refreshToken: "rt_bob_1",
        expiresInSec: 3600,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
      },
      installationId: "inst_bob_1",
      designatedWriterDeviceId: "dev_bob_new",
      authorityGeneration: 1,
    });

    // 2. profile_enroll 12h staged
    const enrolledStaged = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain",
      deviceCode: "dc_enroll_staged",
      purpose: "profile_enroll",
      expiresAt: Date.now() + 60_000,
      fetchImpl: async () =>
        jsonResponse({
          purpose: "profile_enroll",
          enrollment_status: "staged",
          ui_proof_token: "ui_proof_staged_1",
          ui_proof_expires_at: "2026-12-15T10:01:00.000Z",
          canonical_user_id: "usr_bob",
          staged_consent_id: "sc_12h_001",
          staged_consent_expires_at: "2026-12-15T22:00:00.000Z",
          incumbent: {
            device_id: "dev_old_mac",
            installation_id: "inst_old_mac",
            authority_generation: 4,
          },
        }),
    });

    expect(enrolledStaged).toEqual({
      kind: "enrolled_staged",
      uiProofToken: "ui_proof_staged_1",
      uiProofExpiresAt: "2026-12-15T10:01:00.000Z",
      canonicalUserId: "usr_bob",
      stagedConsentId: "sc_12h_001",
      stagedConsentExpiresAt: "2026-12-15T22:00:00.000Z",
      incumbent: {
        deviceId: "dev_old_mac",
        installationId: "inst_old_mac",
        authorityGeneration: 4,
      },
    });

    // 3. connector_enrollment active
    const connectorActive = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-texting-connector",
      deviceCode: "dc_conn_active",
      purpose: "connector_enrollment",
      expiresAt: Date.now() + 60_000,
      fetchImpl: async () =>
        jsonResponse({
          purpose: "connector_enrollment",
          access_token: "at_conn_1",
          refresh_token: "rt_conn_1",
          expires_in: 1800,
          scope: "ingest:events offline_access",
          token_type: "Bearer",
          installation_id: "inst_conn_1",
        }),
    });

    expect(connectorActive).toEqual({
      kind: "connector_active",
      tokens: {
        accessToken: "at_conn_1",
        refreshToken: "rt_conn_1",
        expiresInSec: 1800,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
      },
      installationId: "inst_conn_1",
    });

    // 4. connector_enrollment staged
    const connectorStaged = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-texting-connector",
      deviceCode: "dc_conn_staged",
      purpose: "connector_enrollment",
      expiresAt: Date.now() + 60_000,
      fetchImpl: async () =>
        jsonResponse({
          purpose: "connector_enrollment",
          status: "staged",
          staged_consent_id: "sc_conn_12h_002",
          staged_consent_expires_at: "2026-12-15T22:00:00.000Z",
          incumbent: {
            device_id: null,
            installation_id: "inst_incumbent_conn",
            authority_generation: null,
          },
        }),
    });

    expect(connectorStaged).toEqual({
      kind: "connector_staged",
      stagedConsentId: "sc_conn_12h_002",
      stagedConsentExpiresAt: "2026-12-15T22:00:00.000Z",
      incumbent: {
        deviceId: null,
        installationId: "inst_incumbent_conn",
        authorityGeneration: null,
      },
    });
  });

  it("handles authorization_pending, cumulative +5s slow_down, and bounded exponential backoff on transient failures", async () => {
    let fakeNow = 1_000_000;
    const sleepDelays: number[] = [];
    const events: DeviceAuthorizationPollEvent[] = [];
    let attempt = 0;

    const result = await pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-texting-connector",
      deviceCode: "dc_poll_sequence",
      purpose: "connector_enrollment",
      intervalSec: 5,
      maxTransientBackoffMs: 45_000,
      requestTimeoutMs: 25,
      expiresAt: fakeNow + 600_000,
      now: () => fakeNow,
      sleep: async (ms) => {
        sleepDelays.push(ms);
        fakeNow += ms;
      },
      onPollEvent: (ev) => {
        events.push(ev);
      },
      fetchImpl: async (_input, init) => {
        attempt += 1;
        if (attempt === 1) {
          return jsonResponse({ error: "authorization_pending" }, 400);
        }
        if (attempt === 2) {
          // +5s -> 10s
          return jsonResponse({ error: "slow_down" }, 400);
        }
        if (attempt === 3) {
          // +5s -> 15s
          return jsonResponse({ error: "slow_down" }, 400);
        }
        if (attempt === 4) {
          // Transient network error -> 15s * 2^1 = 30s
          throw new TypeError("fetch failed");
        }
        if (attempt === 5) {
          // Per-request timeout -> 15s * 2^2 = 60s -> capped at 45s
          return await new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              const abortErr = new Error("Aborted");
              abortErr.name = "AbortError";
              reject(abortErr);
            });
          });
        }
        if (attempt === 6) {
          // Transient HTTP 503 -> capped at 45s
          return jsonResponse({ error: "temporarily_unavailable" }, 503);
        }
        if (attempt === 7) {
          // authorization_pending resets transient backoff back to 15s
          return jsonResponse({ error: "authorization_pending" }, 400);
        }
        return jsonResponse({
          access_token: "at_recovered",
          refresh_token: "rt_recovered",
          expires_in: 3600,
          scope: "ingest:events offline_access",
          token_type: "Bearer",
        });
      },
    });

    expect(attempt).toBe(8);
    expect(sleepDelays).toEqual([5_000, 10_000, 15_000, 30_000, 45_000, 45_000, 15_000]);
    expect(result.kind).toBe("connector_active");
    expect(events.map((e) => e.type)).toContain("slow_down");
    expect(events.map((e) => e.type)).toContain("transient_retry");
    expect(events.at(-1)?.type).toBe("completed");
  });

  it("stops cleanly on AbortSignal cancellation and on expiresAt expiry", async () => {
    // 1. Abort mid-sleep
    const controller = new AbortController();
    let calls = 0;
    const abortPromise = pollDeviceAuthorization({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain",
      deviceCode: "dc_abort_secret_123",
      userCode: "ABRT-CODE",
      purpose: "ui_login",
      intervalSec: 5,
      expiresAt: Date.now() + 60_000,
      signal: controller.signal,
      fetchImpl: async () => {
        calls += 1;
        setTimeout(() => controller.abort(), 15);
        return jsonResponse({ error: "authorization_pending" }, 400);
      },
    });

    await expect(abortPromise).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof DeviceOAuthError &&
        err instanceof OAuthAuthError &&
        err.code === "aborted" &&
        err.reason === "device_auth_aborted" &&
        !err.message.includes("dc_abort_secret_123") &&
        !err.message.includes("ABRT-CODE"),
    );
    expect(calls).toBe(1);

    // 2. Expiry before next poll
    let fakeNow = 50_000;
    let expiryCalls = 0;
    await expect(
      pollDeviceAuthorization({
        authBaseUrl: "https://mnevie.com",
        clientId: "mnevie-brain",
        deviceCode: "dc_expire_1",
        purpose: "ui_login",
        intervalSec: 5,
        expiresAt: 58_000,
        now: () => fakeNow,
        sleep: async (ms) => {
          fakeNow += ms;
        },
        fetchImpl: async () => {
          expiryCalls += 1;
          return jsonResponse({ error: "authorization_pending" }, 400);
        },
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof DeviceOAuthError &&
        err.code === "expired_token" &&
        err.reason === "expired_token",
    );
    // Attempt 1 at t=50s -> sleeps 5s to t=55s; Attempt 2 at t=55s -> next delay 5s would reach 60s >= 58s -> expires cleanly
    expect(expiryCalls).toBe(2);
  });

  it("stops immediately with typed DeviceOAuthError on all terminal errors and never leaks secrets", async () => {
    const secretDeviceCode = "dc_terminal_super_secret_xyz";
    const secretUserCode = "TERM-9999";

    const cases: Array<{
      status: number;
      error: string;
      purpose: DeviceAuthPurpose;
      expectedCode: string;
      expectedReason: string;
      expectedWipe: boolean;
    }> = [
      {
        status: 400,
        error: "access_denied",
        purpose: "ui_login",
        expectedCode: "access_denied",
        expectedReason: "access_denied",
        expectedWipe: false,
      },
      {
        status: 400,
        error: "expired_token",
        purpose: "ui_step_up",
        expectedCode: "expired_token",
        expectedReason: "expired_token",
        expectedWipe: false,
      },
      {
        status: 400,
        error: "invalid_grant",
        purpose: "profile_enroll",
        expectedCode: "invalid_grant",
        expectedReason: "invalid_grant",
        expectedWipe: false,
      },
      {
        status: 401,
        error: "invalid_client",
        purpose: "connector_enrollment",
        expectedCode: "invalid_client",
        expectedReason: "invalid_client",
        expectedWipe: false,
      },
      {
        status: 400,
        error: "purpose_mismatch",
        purpose: "ui_login",
        expectedCode: "purpose_mismatch",
        expectedReason: "purpose_mismatch",
        expectedWipe: false,
      },
      {
        status: 403,
        error: "tenant_deleted",
        purpose: "profile_enroll",
        expectedCode: "tenant_deleted",
        expectedReason: "tenant_deleted",
        expectedWipe: true,
      },
      {
        status: 403,
        error: "installation_revoked",
        purpose: "connector_enrollment",
        expectedCode: "installation_revoked",
        expectedReason: "installation_revoked",
        expectedWipe: true,
      },
      {
        status: 400,
        error: "unsupported_grant_type",
        purpose: "connector_enrollment",
        expectedCode: "unsupported_grant_type",
        expectedReason: "unsupported_grant_type",
        expectedWipe: false,
      },
    ];

    for (const tc of cases) {
      let fetchCalls = 0;
      const pollEvents: DeviceAuthorizationPollEvent[] = [];

      await expect(
        pollDeviceAuthorization({
          authBaseUrl: "https://mnevie.com",
          clientId: "mnevie-brain",
          deviceCode: secretDeviceCode,
          userCode: secretUserCode,
          purpose: tc.purpose,
          expiresAt: Date.now() + 60_000,
          onPollEvent: (ev) => {
            pollEvents.push(ev);
          },
          fetchImpl: async () => {
            fetchCalls += 1;
            return jsonResponse(
              {
                error: tc.error,
                // Simulate a buggy server echoing sensitive values into error_description.
                error_description: `Rejected device_code=${secretDeviceCode} user_code=${secretUserCode} access_token=at_leaked_123`,
              },
              tc.status,
            );
          },
        }),
      ).rejects.toSatisfy((err: unknown) => {
        if (!(err instanceof DeviceOAuthError) || !(err instanceof OAuthAuthError)) {
          return false;
        }
        return (
          err.code === tc.expectedCode &&
          err.reason === tc.expectedReason &&
          err.wipeRequired === tc.expectedWipe &&
          err.purpose === tc.purpose &&
          !err.message.includes(secretDeviceCode) &&
          !err.message.includes(secretUserCode) &&
          !err.message.includes("at_leaked_123") &&
          !(err.oauthErrorDescription ?? "").includes(secretDeviceCode) &&
          !(err.oauthErrorDescription ?? "").includes(secretUserCode) &&
          !(err.oauthErrorDescription ?? "").includes("at_leaked_123")
        );
      });

      expect(fetchCalls).toBe(1);
      for (const ev of pollEvents) {
        const serialized = JSON.stringify(ev);
        expect(serialized).not.toContain(secretDeviceCode);
        expect(serialized).not.toContain(secretUserCode);
        expect(serialized).not.toContain("at_leaked_123");
      }
    }
  });

  it("activates and cancels staged enrollments via handoff endpoints with secret redaction", async () => {
    let seenActivateUrl = "";
    let seenActivateBody: Record<string, unknown> = {};

    const activated = await activateStagedEnrollment({
      authBaseUrl: "https://mnevie.com",
      clientId: "mnevie-brain",
      stagedConsentId: "sc_handoff_123",
      stepUpProofToken: "stepup_proof_secret_456",
      expectedAuthorityGeneration: 4,
      newDeviceId: "dev_new_appliance",
      vaultId: "vault_01",
      inboxPublicKey: "ed25519:pubkey_abc",
      deviceKey: "dev_key_new",
      deviceName: "New Home Box",
      clientVersion: "0.2.0",
      fetchImpl: async (input, init) => {
        seenActivateUrl = String(input);
        seenActivateBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return jsonResponse({
          access_token: "at_activated_1",
          refresh_token: "rt_activated_1",
          expires_in: 3600,
          scope: "ingest:events offline_access",
          token_type: "Bearer",
          designated_writer_device_id: "dev_new_appliance",
          authority_generation: 5,
          writer_generation: 5,
          installation_id: "inst_activated_1",
        });
      },
    });

    expect(seenActivateUrl).toBe("https://mnevie.com/api/auth/oauth2/handoff-activate");
    expect(seenActivateBody).toMatchObject({
      staged_consent_id: "sc_handoff_123",
      step_up_proof_token: "stepup_proof_secret_456",
      expected_authority_generation: 4,
      new_device_id: "dev_new_appliance",
      vault_id: "vault_01",
      inbox_public_key: "ed25519:pubkey_abc",
      device_key: "dev_key_new",
      device_name: "New Home Box",
      platform: getPlatformKind(),
      client_version: "0.2.0",
    });
    expect(activated).toEqual({
      tokens: {
        accessToken: "at_activated_1",
        refreshToken: "rt_activated_1",
        expiresInSec: 3600,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
      },
      designatedWriterDeviceId: "dev_new_appliance",
      authorityGeneration: 5,
      writerGeneration: 5,
      installationId: "inst_activated_1",
    });

    // Generation mismatch error redacts staged_consent_id and step_up_proof_token
    await expect(
      activateStagedEnrollment({
        authBaseUrl: "https://mnevie.com",
        stagedConsentId: "sc_secret_mismatch",
        stepUpProofToken: "proof_secret_mismatch",
        expectedAuthorityGeneration: 4,
        newDeviceId: "dev_new",
        vaultId: "vault_01",
        fetchImpl: async () =>
          jsonResponse(
            {
              error: "authority_generation_mismatch",
              error_description:
                "Mismatch for staged_consent_id=sc_secret_mismatch proof_token=proof_secret_mismatch",
            },
            409,
          ),
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof DeviceOAuthError &&
        err.code === "authority_generation_mismatch" &&
        !err.message.includes("sc_secret_mismatch") &&
        !err.message.includes("proof_secret_mismatch"),
    );

    // Cancel staged enrollment
    let seenCancelUrl = "";
    let seenCancelBody: Record<string, unknown> = {};
    await cancelStagedEnrollment({
      authBaseUrl: "https://mnevie.com",
      stagedConsentId: "sc_cancel_789",
      reason: "user_cancelled",
      fetchImpl: async (input, init) => {
        seenCancelUrl = String(input);
        seenCancelBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(null, { status: 204 });
      },
    });
    expect(seenCancelUrl).toBe("https://mnevie.com/api/auth/oauth2/handoff-cancel");
    expect(seenCancelBody).toEqual({
      staged_consent_id: "sc_cancel_789",
      reason: "user_cancelled",
    });
  });

  it("executes full flows end-to-end against a real local Node HTTP server without leaking secrets in URLs", async () => {
    const observedRequests: Array<{ method: string; url: string; contentType: string }> = [];
    let uiLoginPolls = 0;
    let enrollPolls = 0;

    await withLocalServer(
      async (req, res) => {
        const rawUrl = req.url ?? "/";
        const contentType = String(req.headers["content-type"] ?? "");
        observedRequests.push({ method: req.method ?? "", url: rawUrl, contentType });
        const bodyText = await readRequestBody(req);

        const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
        if (parsedUrl.pathname === "/api/auth/oauth2/device-authorization") {
          const form = new URLSearchParams(bodyText);
          const purpose = form.get("purpose");
          const deviceCode = `dc_live_${purpose}_998877`;
          const userCode = purpose === "ui_login" ? "LIVE-1111" : "LIVE-2222";
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              device_code: deviceCode,
              user_code: userCode,
              verification_uri: "https://mnevie.com/activate",
              verification_uri_complete: `https://mnevie.com/activate?user_code=${userCode}`,
              expires_in: 600,
              interval: 0.01,
              purpose,
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/api/auth/oauth2/device-result") {
          const json = JSON.parse(bodyText) as Record<string, unknown>;
          uiLoginPolls += 1;
          if (uiLoginPolls === 1) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "authorization_pending" }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              purpose: json.purpose,
              proof_token: "live_proof_token_abc",
              expires_at: "2026-12-15T10:05:00.000Z",
              nonce: json.nonce,
              audience: json.audience,
              canonical_user_id: "usr_live_1",
              cloud_session_id: "csess_live_1",
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/api/auth/oauth2/token") {
          const form = new URLSearchParams(bodyText);
          expect(form.get("grant_type")).toBe(DEVICE_CODE_GRANT_TYPE);
          enrollPolls += 1;
          if (enrollPolls === 1) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "authorization_pending" }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              purpose: "profile_enroll",
              enrollment_status: "staged",
              ui_proof_token: "live_ui_proof_enroll",
              ui_proof_expires_at: "2026-12-15T10:05:00.000Z",
              canonical_user_id: "usr_live_1",
              staged_consent_id: "sc_live_12h",
              staged_consent_expires_at: "2026-12-15T22:00:00.000Z",
              incumbent: {
                device_id: "dev_incumbent_live",
                installation_id: "inst_incumbent_live",
                authority_generation: 2,
              },
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/api/auth/oauth2/handoff-activate") {
          const json = JSON.parse(bodyText) as Record<string, unknown>;
          expect(json.staged_consent_id).toBe("sc_live_12h");
          expect(json.expected_authority_generation).toBe(2);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              access_token: "at_live_final",
              refresh_token: "rt_live_final",
              expires_in: 3600,
              scope: "ingest:events offline_access",
              token_type: "Bearer",
              designated_writer_device_id: String(json.new_device_id),
              authority_generation: 3,
              writer_generation: 3,
              installation_id: "inst_live_final",
            }),
          );
          return;
        }

        if (parsedUrl.pathname === "/api/auth/oauth2/handoff-cancel") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ cancelled: true }));
          return;
        }

        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not_found" }));
      },
      async (baseUrl) => {
        // 1. Live ui_login flow (never touches /oauth2/token)
        const startLogin = await startDeviceAuthorization({
          authBaseUrl: baseUrl,
          clientId: "mnevie-brain",
          purpose: "ui_login",
          nonce: "live_nonce_1",
          audience: "https://appliance.local:8443",
        });
        const polledLogin = await pollDeviceAuthorization({
          authBaseUrl: baseUrl,
          clientId: "mnevie-brain",
          deviceCode: startLogin.deviceCode,
          userCode: startLogin.userCode,
          purpose: "ui_login",
          nonce: "live_nonce_1",
          audience: "https://appliance.local:8443",
          intervalSec: startLogin.interval,
          expiresAt: startLogin.expiresAt,
        });
        expect(polledLogin.kind).toBe("ui_login_proof");
        expect(observedRequests.some((r) => r.url.includes("/oauth2/token"))).toBe(false);

        // 2. Live profile_enroll (staged) -> handoff-activate -> handoff-cancel
        const startEnroll = await startDeviceAuthorization({
          authBaseUrl: baseUrl,
          clientId: "mnevie-brain",
          purpose: "profile_enroll",
          deviceKey: "dev_key_live",
          clientVersion: "0.2.0",
        });
        const polledEnroll = await pollDeviceAuthorization({
          authBaseUrl: baseUrl,
          clientId: "mnevie-brain",
          deviceCode: startEnroll.deviceCode,
          userCode: startEnroll.userCode,
          purpose: "profile_enroll",
          intervalSec: startEnroll.interval,
          expiresAt: startEnroll.expiresAt,
        });
        expect(polledEnroll.kind).toBe("enrolled_staged");
        if (polledEnroll.kind !== "enrolled_staged") {
          throw new Error("Expected enrolled_staged");
        }

        const activated = await activateStagedEnrollment({
          authBaseUrl: baseUrl,
          stagedConsentId: polledEnroll.stagedConsentId,
          stepUpProofToken: "live_stepup_proof",
          expectedAuthorityGeneration: polledEnroll.incumbent.authorityGeneration ?? 0,
          newDeviceId: "dev_live_new",
          vaultId: "vault_live_1",
        });
        expect(activated.designatedWriterDeviceId).toBe("dev_live_new");
        expect(activated.authorityGeneration).toBe(3);
        expect(activated.tokens.accessToken).toBe("at_live_final");

        await cancelStagedEnrollment({
          authBaseUrl: baseUrl,
          stagedConsentId: "sc_live_other",
        });

        // Assert zero secrets ever appeared in any HTTP request URL
        for (const reqInfo of observedRequests) {
          expect(reqInfo.url).not.toContain("dc_live_");
          expect(reqInfo.url).not.toContain("LIVE-1111");
          expect(reqInfo.url).not.toContain("LIVE-2222");
          expect(reqInfo.url).not.toContain("live_stepup_proof");
          expect(reqInfo.url).not.toContain("at_live_final");
          expect(reqInfo.url).not.toContain("rt_live_final");
          expect(reqInfo.url).not.toContain("?");
        }
      },
    );
  });
});
