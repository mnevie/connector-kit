import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { INGESTION_SCOPES } from "@mnevie/ingestion-protocol";
import {
  OAuthAuthError,
  OAuthPkceTokenProvider,
  PersonalTokenProvider,
  computeS256Challenge,
  normalizeAuthBaseUrl,
  startLoopbackOAuthSignIn,
  type AuthLifecycleEvent,
} from "../src/auth/index.js";
import { createInMemorySecretStore, getPlatformKind, type SecretStore } from "../src/platform/index.js";

describe("Better Auth OAuth 2.1 PKCE + Personal Token providers", () => {
  it("normalizes authBaseUrl with or without /api/auth", () => {
    expect(normalizeAuthBaseUrl("https://mnevie.com")).toBe("https://mnevie.com/api/auth");
    expect(normalizeAuthBaseUrl("https://mnevie.com/")).toBe("https://mnevie.com/api/auth");
    expect(normalizeAuthBaseUrl("https://mnevie.com/api/auth")).toBe(
      "https://mnevie.com/api/auth",
    );
    expect(normalizeAuthBaseUrl("https://mnevie.com/api/auth/")).toBe(
      "https://mnevie.com/api/auth",
    );
  });

  it("completes loopback PKCE S256 sign-in and sends connector enrollment fields", async () => {
    let seenCodeChallenge = "";
    let seenCodeVerifier = "";
    let seenForm: Record<string, string> = {};

    const tokens = await startLoopbackOAuthSignIn({
      clientId: "mnevie-texting-connector",
      clientVersion: "0.1.0",
      deviceKey: "dev_mac_1",
      deviceName: "Work MacBook",
      installationId: "11111111-1111-4111-8111-111111111111",
      authBaseUrl: "https://mnevie.com",
      openBrowser: async (authUrl) => {
        const parsed = new URL(authUrl);
        expect(parsed.pathname).toBe("/api/auth/oauth2/authorize");
        expect(parsed.searchParams.get("code_challenge_method")).toBe("S256");
        expect(parsed.searchParams.get("resource")).toBe("https://ingest.mnevie.com/v1");
        expect(parsed.searchParams.get("scope")).toContain("offline_access");
        seenCodeChallenge = parsed.searchParams.get("code_challenge") ?? "";

        const redirectUri = parsed.searchParams.get("redirect_uri")!;
        const state = parsed.searchParams.get("state")!;
        expect(redirectUri.startsWith("http://127.0.0.1:")).toBe(true);

        const callbackRes = await fetch(
          `${redirectUri}?code=auth_code_123&state=${encodeURIComponent(state)}`,
        );
        expect(callbackRes.status).toBe(200);
      },
      fetchImpl: async (input, init) => {
        expect(String(input)).toBe("https://mnevie.com/api/auth/oauth2/token");
        const params = new URLSearchParams(String(init?.body ?? ""));
        seenForm = Object.fromEntries(params.entries());
        seenCodeVerifier = params.get("code_verifier") ?? "";
        return new Response(
          JSON.stringify({
            access_token: "jwt_access_1",
            refresh_token: "rt_1",
            expires_in: 3600,
            token_type: "Bearer",
            scope: [...INGESTION_SCOPES, "offline_access"].join(" "),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    expect(tokens.accessToken).toBe("jwt_access_1");
    expect(tokens.refreshToken).toBe("rt_1");
    expect(computeS256Challenge(seenCodeVerifier)).toBe(seenCodeChallenge);
    expect(seenForm.grant_type).toBe("authorization_code");
    expect(seenForm.client_id).toBe("mnevie-texting-connector");
    expect(seenForm.device_key).toBe("dev_mac_1");
    expect(seenForm.device_name).toBe("Work MacBook");
    expect(seenForm.platform).toBe(getPlatformKind());
    expect(seenForm.client_version).toBe("0.1.0");
    expect(seenForm.installation_id).toBe("11111111-1111-4111-8111-111111111111");
  });

  it("rejects OAuth callback with mismatched state", async () => {
    await expect(
      startLoopbackOAuthSignIn({
        clientId: "mnevie-texting-connector",
        clientVersion: "0.1.0",
        deviceKey: "dev_1",
        openBrowser: async (authUrl) => {
          const parsed = new URL(authUrl);
          const redirectUri = parsed.searchParams.get("redirect_uri")!;
          const res = await fetch(`${redirectUri}?code=abc&state=wrong_state`);
          expect(res.status).toBe(400);
        },
      }),
    ).rejects.toMatchObject({ reason: "oauth_state_mismatch" });
  });

  it("serializes concurrent rotating refresh calls (single-flight) and maps revocation/takeover errors", async () => {
    const secretStore = createInMemorySecretStore({
      oauth_credentials_v1: JSON.stringify({
        accessToken: "expired_1",
        refreshToken: "rt_1",
        expiresAtMs: 1_000,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
        clientId: "mnevie-custom-client",
        resourceUrl: "https://ingest.mnevie.com/v1",
        deviceKey: "dev_1",
      }),
    });

    let refreshCalls = 0;
    const provider = new OAuthPkceTokenProvider({
      clientId: "mnevie-custom-client",
      clientVersion: "0.1.0",
      deviceKey: "dev_1",
      secretStore,
      now: () => 2_000,
      fetchImpl: async () => {
        refreshCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 20));
        return new Response(
          JSON.stringify({
            access_token: "access_2",
            refresh_token: "rt_2",
            expires_in: 3600,
            token_type: "Bearer",
            scope: "ingest:events offline_access",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    const results = await Promise.all([
      provider.getAccessToken(),
      provider.getAccessToken(),
      provider.getAccessToken(),
      provider.getAccessToken(),
      provider.getAccessToken(),
    ]);
    expect(refreshCalls).toBe(1);
    expect(results.every((t) => t === "access_2")).toBe(true);
    const saved = JSON.parse((await secretStore.getSecret("oauth_credentials_v1"))!);
    expect(saved.refreshToken).toBe("rt_2");

    // Verify generic invalid_grant -> non-wiping requires_reconnect.
    const genericProvider = new OAuthPkceTokenProvider({
      clientId: "mnevie-custom-client",
      clientVersion: "0.1.0",
      deviceKey: "dev_1",
      secretStore,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error: "invalid_grant",
            error_description: "invalid refresh token",
          }),
          { status: 400, headers: { "Content-Type": "application/json" } },
        ),
    });
    await expect(genericProvider.forceRefresh()).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof OAuthAuthError &&
        err.reason === "requires_reconnect" &&
        err.wipeRequired === false,
    );

    // Verify tenant_deleted / installation_revoked / stale_generation_takeover trigger wipeRequired.
    for (const [status, body, expectedReason, expectedTakeover] of [
      [403, { error: "tenant_deleted" }, "tenant_deleted", false],
      [403, { error: "installation_revoked" }, "installation_revoked", false],
      [
        400,
        { error: "invalid_grant", error_description: "device_revoked" },
        "device_revoked",
        false,
      ],
      [
        400,
        { error: "invalid_grant", error_description: "stale_generation_takeover" },
        "stale_generation_takeover",
        true,
      ],
    ] as const) {
      let wipeCalls = 0;
      const errProvider = new OAuthPkceTokenProvider({
        clientId: "mnevie-custom-client",
        clientVersion: "0.1.0",
        deviceKey: "dev_1",
        secretStore,
        onWipeRequired: () => {
          wipeCalls += 1;
        },
        fetchImpl: async () =>
          new Response(JSON.stringify(body), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
      });
      await expect(errProvider.forceRefresh()).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof OAuthAuthError &&
          err.reason === expectedReason &&
          err.wipeRequired === true &&
          err.takeover === expectedTakeover,
      );
      expect(wipeCalls).toBe(1);
    }
  });

  it("supports headless PersonalTokenProvider backed by SecretStore", async () => {
    const secretStore = createInMemorySecretStore();
    const prefix = ["mnevie", "ing"].join("_");
    const syntheticToken = `${prefix}_${crypto.randomBytes(6).toString("hex")}`;

    const provider = new PersonalTokenProvider({ secretStore });
    expect(await provider.getStatus()).toBe("signed_out");

    await expect(provider.setToken("invalid-prefix-token")).rejects.toMatchObject({
      reason: "invalid_personal_token",
    });

    await provider.setToken(syntheticToken);
    expect(await provider.getStatus()).toBe("authenticated");
    expect(await provider.getAccessToken()).toBe(syntheticToken);
    await expect(provider.forceRefresh()).rejects.toMatchObject({
      reason: "requires_reconnect",
      wipeRequired: false,
    });

    await provider.clearCredentials();
    expect(await provider.getStatus()).toBe("signed_out");
  });

  it("prevents concurrent forceRefresh() from resurrecting credentials cleared mid-flight", async () => {
    const baseStore = createInMemorySecretStore({
      oauth_credentials_v1: JSON.stringify({
        accessToken: "expired_1",
        refreshToken: "rt_1",
        expiresAtMs: 1_000,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
        clientId: "mnevie-custom-client",
        resourceUrl: "https://ingest.mnevie.com/v1",
        deviceKey: "dev_1",
      }),
    });

    // Case 1: clearCredentials() runs while refresh HTTP request is in flight (delayed 200).
    let fetchStarted!: () => void;
    const fetchStartedPromise = new Promise<void>((resolve) => {
      fetchStarted = resolve;
    });
    let releaseFetch!: () => void;
    const fetchGate = new Promise<void>((resolve) => {
      releaseFetch = resolve;
    });
    const events: AuthLifecycleEvent[] = [];

    const provider = new OAuthPkceTokenProvider({
      clientId: "mnevie-custom-client",
      clientVersion: "0.1.0",
      deviceKey: "dev_1",
      secretStore: baseStore,
      now: () => 2_000,
      onAuthEvent: (ev) => {
        events.push(ev);
      },
      // Ignores AbortSignal to test the worst-case race where the HTTP call resolves anyway.
      fetchImpl: async () => {
        fetchStarted();
        await fetchGate;
        return new Response(
          JSON.stringify({
            access_token: "resurrected_tok",
            refresh_token: "resurrected_rt",
            expires_in: 3600,
            token_type: "Bearer",
            scope: "ingest:events offline_access",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    const refreshSettled = provider.forceRefresh().then(
      (value) => ({ status: "fulfilled" as const, value }),
      (reason) => ({ status: "rejected" as const, reason }),
    );
    await fetchStartedPromise;
    await provider.clearCredentials();
    expect(await baseStore.hasSecret("oauth_credentials_v1")).toBe(false);

    releaseFetch();
    const settled = await refreshSettled;
    expect(settled.status).toBe("rejected");
    if (settled.status === "rejected") {
      expect(settled.reason).toBeInstanceOf(OAuthAuthError);
      expect((settled.reason as OAuthAuthError).reason).toBe("requires_reconnect");
    }
    expect(await baseStore.hasSecret("oauth_credentials_v1")).toBe(false);
    expect(await provider.getStatus()).toBe("signed_out");
    expect(events).toEqual([{ type: "signed_out" }]);

    // Case 2: clearCredentials() runs while async secretStore.setSecret() is already awaiting.
    const backing = createInMemorySecretStore({
      oauth_credentials_v1: JSON.stringify({
        accessToken: "expired_2",
        refreshToken: "rt_2",
        expiresAtMs: 1_000,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
        clientId: "mnevie-custom-client",
        resourceUrl: "https://ingest.mnevie.com/v1",
        deviceKey: "dev_2",
      }),
    });
    let setStarted!: () => void;
    const setStartedPromise = new Promise<void>((resolve) => {
      setStarted = resolve;
    });
    let releaseSet!: () => void;
    const setGate = new Promise<void>((resolve) => {
      releaseSet = resolve;
    });
    const slowSecretStore: SecretStore = {
      getSecret: (k) => backing.getSecret(k),
      hasSecret: (k) => backing.hasSecret(k),
      deleteSecret: (k) => backing.deleteSecret(k),
      clearAll: () => backing.clearAll(),
      setSecret: async (k, v) => {
        setStarted();
        await setGate;
        await backing.setSecret(k, v);
      },
    };

    const provider2 = new OAuthPkceTokenProvider({
      clientId: "mnevie-custom-client",
      clientVersion: "0.1.0",
      deviceKey: "dev_2",
      secretStore: slowSecretStore,
      now: () => 2_000,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            access_token: "late_write_tok",
            refresh_token: "late_write_rt",
            expires_in: 3600,
            token_type: "Bearer",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });

    const refresh2 = provider2.forceRefresh();
    await setStartedPromise;
    const clear2 = provider2.clearCredentials();
    releaseSet();

    const [r2, c2] = await Promise.allSettled([refresh2, clear2]);
    expect(c2.status).toBe("fulfilled");
    expect(r2.status).toBe("rejected");
    expect(await backing.hasSecret("oauth_credentials_v1")).toBe(false);
    expect(await provider2.getStatus()).toBe("signed_out");
  });

  it("prevents forceRefresh(), getAccessToken(), peekStoredAccessToken(), and getStatus() from resurrecting credentials during async deleteSecret()", async () => {
    const backing = createInMemorySecretStore({
      oauth_credentials_v1: JSON.stringify({
        accessToken: "expired_del_1",
        refreshToken: "rt_del_1",
        expiresAtMs: 1_000,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
        clientId: "mnevie-custom-client",
        resourceUrl: "https://ingest.mnevie.com/v1",
        deviceKey: "dev_del_1",
      }),
    });

    let deleteStarted!: () => void;
    const deleteStartedPromise = new Promise<void>((resolve) => {
      deleteStarted = resolve;
    });
    let releaseDelete!: () => void;
    const deleteGate = new Promise<void>((resolve) => {
      releaseDelete = resolve;
    });

    const slowDeleteStore: SecretStore = {
      getSecret: (k) => backing.getSecret(k),
      setSecret: (k, v) => backing.setSecret(k, v),
      hasSecret: (k) => backing.hasSecret(k),
      clearAll: () => backing.clearAll(),
      deleteSecret: async (k) => {
        deleteStarted();
        await deleteGate;
        await backing.deleteSecret(k);
      },
    };

    let fetchCalls = 0;
    const events: AuthLifecycleEvent[] = [];
    const provider = new OAuthPkceTokenProvider({
      clientId: "mnevie-custom-client",
      clientVersion: "0.1.0",
      deviceKey: "dev_del_1",
      secretStore: slowDeleteStore,
      now: () => 2_000,
      onAuthEvent: (ev) => {
        events.push(ev);
      },
      fetchImpl: async () => {
        fetchCalls += 1;
        return new Response(
          JSON.stringify({
            access_token: "resurrected_tok",
            refresh_token: "resurrected_rt",
            expires_in: 3600,
            token_type: "Bearer",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    const clearPromise = provider.clearCredentials();
    await deleteStartedPromise;

    expect(await provider.peekStoredAccessToken()).toBeNull();
    expect(await provider.getStatus()).toBe("signed_out");

    const refreshSettled = provider.forceRefresh().then(
      (value) => ({ status: "fulfilled" as const, value }),
      (reason) => ({ status: "rejected" as const, reason }),
    );
    const getTokenSettled = provider.getAccessToken().then(
      (value) => ({ status: "fulfilled" as const, value }),
      (reason) => ({ status: "rejected" as const, reason }),
    );

    releaseDelete();
    const [, refreshRes, tokenRes] = await Promise.all([
      clearPromise,
      refreshSettled,
      getTokenSettled,
    ]);

    expect(refreshRes.status).toBe("rejected");
    if (refreshRes.status === "rejected") {
      expect(refreshRes.reason).toBeInstanceOf(OAuthAuthError);
      expect((refreshRes.reason as OAuthAuthError).wipeRequired).toBe(false);
    }
    expect(tokenRes.status).toBe("rejected");
    if (tokenRes.status === "rejected") {
      expect(tokenRes.reason).toBeInstanceOf(OAuthAuthError);
    }
    expect(fetchCalls).toBe(0);
    expect(await backing.hasSecret("oauth_credentials_v1")).toBe(false);
    expect(await provider.getStatus()).toBe("signed_out");
    expect(events).toEqual([{ type: "signed_out" }]);

    // Also verify PersonalTokenProvider fencing during slow deleteSecret().
    const pPrefix = ["mnevie", "ing"].join("_");
    const pBacking = createInMemorySecretStore({
      personal_token_v1: `${pPrefix}_${crypto.randomBytes(6).toString("hex")}`,
    });
    let pDeleteStarted!: () => void;
    const pDeleteStartedPromise = new Promise<void>((resolve) => {
      pDeleteStarted = resolve;
    });
    let pReleaseDelete!: () => void;
    const pDeleteGate = new Promise<void>((resolve) => {
      pReleaseDelete = resolve;
    });
    const pSlowStore: SecretStore = {
      getSecret: (k) => pBacking.getSecret(k),
      setSecret: (k, v) => pBacking.setSecret(k, v),
      hasSecret: (k) => pBacking.hasSecret(k),
      clearAll: () => pBacking.clearAll(),
      deleteSecret: async (k) => {
        pDeleteStarted();
        await pDeleteGate;
        await pBacking.deleteSecret(k);
      },
    };
    const pProvider = new PersonalTokenProvider({ secretStore: pSlowStore });
    const pClear = pProvider.clearCredentials();
    await pDeleteStartedPromise;
    expect(await pProvider.peekStoredAccessToken()).toBeNull();
    expect(await pProvider.getStatus()).toBe("signed_out");
    const pTokenSettled = pProvider.getAccessToken().then(
      (value) => ({ status: "fulfilled" as const, value }),
      (reason) => ({ status: "rejected" as const, reason }),
    );
    pReleaseDelete();
    const [, pTokenRes] = await Promise.all([pClear, pTokenSettled]);
    expect(pTokenRes.status).toBe("rejected");
    expect(await pBacking.hasSecret("personal_token_v1")).toBe(false);
    expect(await pProvider.getStatus()).toBe("signed_out");
  });

  it("does not transition to requires_reconnect on transient network errors or 429/5xx token endpoint errors", async () => {
    const store = createInMemorySecretStore({
      oauth_credentials_v1: JSON.stringify({
        accessToken: "expired_tok",
        refreshToken: "rt_valid",
        expiresAtMs: 1_000,
        scope: "ingest:events offline_access",
        tokenType: "Bearer",
        clientId: "mnevie-custom-client",
        resourceUrl: "https://ingest.mnevie.com/v1",
        deviceKey: "dev_transient",
      }),
    });

    const events: AuthLifecycleEvent[] = [];
    let attempt = 0;
    const provider = new OAuthPkceTokenProvider({
      clientId: "mnevie-custom-client",
      clientVersion: "0.1.0",
      deviceKey: "dev_transient",
      secretStore: store,
      now: () => 2_000,
      onAuthEvent: (ev) => {
        events.push(ev);
      },
      fetchImpl: async () => {
        attempt += 1;
        if (attempt === 1) {
          throw new TypeError("fetch failed");
        }
        if (attempt === 2) {
          return new Response(
            JSON.stringify({ error: "temporarily_unavailable" }),
            { status: 503, headers: { "Content-Type": "application/json" } },
          );
        }
        if (attempt === 3) {
          return new Response(
            JSON.stringify({ error: "rate_limited" }),
            { status: 429, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            access_token: "recovered_tok",
            refresh_token: "rt_recovered",
            expires_in: 3600,
            token_type: "Bearer",
            scope: "ingest:events offline_access",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    await expect(provider.forceRefresh()).rejects.toThrow(TypeError);
    expect(await provider.getStatus()).toBe("authenticated");
    expect(events).toEqual([]);

    await expect(provider.forceRefresh()).rejects.toMatchObject({
      reason: "oauth_exchange_failed",
      httpStatus: 503,
    });
    expect(await provider.getStatus()).toBe("authenticated");
    expect(events).toEqual([]);

    await expect(provider.forceRefresh()).rejects.toMatchObject({
      reason: "oauth_exchange_failed",
      httpStatus: 429,
    });
    expect(await provider.getStatus()).toBe("authenticated");
    expect(events).toEqual([]);

    const tok = await provider.forceRefresh();
    expect(tok).toBe("recovered_tok");
    expect(await provider.getStatus()).toBe("authenticated");
    expect(events).toEqual([{ type: "refreshed" }]);
  });
});
