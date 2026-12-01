import crypto from "node:crypto";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { IngestionApiClientError } from "@mnevie/ingestion-client";
import { INGESTION_SCOPES } from "@mnevie/ingestion-protocol";
import {
  MandatoryUpdateGate,
  MediaUploadError,
  buildSanitizedDiagnosticsSnapshot,
  createConnectorIngestionClient,
  createConnectorShell,
  createContentFreeCrashReporter,
  createInMemoryLoginItemAdapter,
  createInMemorySecretStore,
  createNoopTrayAdapter,
  createNoopUpdaterAdapter,
  getPlatformInfo,
  hasSevenOrMoreDigits,
  normalizeMediaMimeType,
  redactSensitiveText,
  renderStatusPopoverHtml,
  sanitizeErrorCode,
  uploadAttachmentMedia,
} from "../src/index.js";
import { InMemoryIngestionMockServer, runConnectorKitConformance } from "../src/testing/index.js";

describe("ConnectorShell, Sanitized Diagnostics, 426 Gate, Media Upload & Conformance", () => {
  it("renders status popover safely, toggles login item, and exposes custom host menu items", async () => {
    const loginItem = createInMemoryLoginItemAdapter(false);
    const tray = createNoopTrayAdapter();
    let capturedItems: Array<{ id?: string; checked?: boolean }> = [];
    const trackedTray: typeof tray = {
      ...tray,
      setContextMenu(items) {
        capturedItems = items.map((i) => ({ id: i.id, checked: i.checked }));
      },
    };
    const loadedHtml: string[] = [];
    let secondInstanceTrigger: (() => void) | null = null;
    let unlinkCalled = false;

    const shell = createConnectorShell({
      appName: "Mnevie Texting Connector",
      clientVersion: "0.1.0",
      platformInfo: getPlatformInfo(),
      tray: trackedTray,
      loginItem,
      permissions: {
        getSettingsUrl: () => null,
        openSettings: async () => false,
      },
      updater: createNoopUpdaterAdapter(),
      acquireSingleInstanceLock: (onSecond) => {
        secondInstanceTrigger = onSecond;
        return { acquired: true, release: () => {} };
      },
      windowFactory: {
        createPopoverWindow: () => ({
          isDestroyed: () => false,
          isVisible: () => true,
          show: () => {},
          focus: () => {},
          hide: () => {},
          close: () => {},
          loadHtml: async (html) => {
            loadedHtml.push(html);
          },
        }),
        quitApp: () => {},
      },
      hooks: {
        getCustomMenuItems: () => [{ id: "grant-fda", label: "Grant Full Disk Access" }],
        onUnlink: () => {
          unlinkCalled = true;
        },
      },
    });

    const startRes = await shell.start();
    expect(startRes.singleInstanceAcquired).toBe(true);
    expect(capturedItems.some((i) => i.id === "grant-fda")).toBe(true);

    // Trigger second instance -> opens & renders popover with strict CSP.
    secondInstanceTrigger!();
    await new Promise((r) => setTimeout(r, 10));
    expect(loadedHtml.length).toBeGreaterThan(0);
    expect(loadedHtml[0]).toContain("Content-Security-Policy");

    await shell.setState({
      status: "update_required",
      requiredMinClientVersion: "0.2.0",
      queuedEvents: 3,
    });
    const html = renderStatusPopoverHtml(
      "Mnevie Texting Connector",
      "0.1.0",
      getPlatformInfo(),
      shell.getState(),
    );
    expect(html).toContain("Update Required (minimum v0.2.0)");
    expect(unlinkCalled).toBe(false);
    shell.dispose();
  });

  it("handles 426 connector_too_old mandatory update gate and pauses ingestion", async () => {
    let updaterChecks = 0;
    const gate = new MandatoryUpdateGate({
      currentClientVersion: "0.1.0",
      updater: {
        async checkForUpdates() {
          updaterChecks += 1;
          return { trusted: true, reason: "verified" };
        },
        quitAndInstall() {},
        onStatus: () => () => {},
      },
    });

    expect(gate.isIngestionPaused()).toBe(false);
    const handled = await gate.handleApiError(
      new IngestionApiClientError({
        status: 426,
        code: "connector_too_old",
        message: "Upgrade required",
        minClientVersion: "0.2.0",
      }),
    );
    expect(handled).toBe(true);
    expect(gate.isIngestionPaused()).toBe(true);
    expect(gate.getState().requiredMinClientVersion).toBe("0.2.0");
    expect(updaterChecks).toBe(1);
    expect(gate.evaluateMinClientVersion("0.2.0")).toBe(true);
    expect(gate.evaluateMinClientVersion("0.1.0")).toBe(false);
  });

  it("strips >=7-digit runs, PII, tokens, and home paths in diagnostics & crash reports", async () => {
    const piiSampleEmail = ["alice", "example.org"].join("@");
    const piiSamplePhone = ["+1", "555", "123", "4567"].join("-");
    const tokPrefix = ["mnevie", "ing"].join("_");
    const syntheticToken = `${tokPrefix}_${"x".repeat(12)}`;

    const sanitizedCode = sanitizeErrorCode(`ERR_${piiSamplePhone}_TOKEN`);
    expect(hasSevenOrMoreDigits(sanitizedCode)).toBe(false);
    expect(sanitizedCode).toMatch(/^[a-z0-9_.:-]+$/);

    const redacted = redactSensitiveText(
      `User ${piiSampleEmail} phone ${piiSamplePhone} Bearer abc123 ${syntheticToken} /Users/alice/docs?token=secret`,
    );
    expect(redacted).not.toContain(piiSampleEmail);
    expect(redacted).not.toContain("4567");
    expect(redacted).not.toContain(syntheticToken);
    expect(redacted).not.toContain("/Users/alice/");
    expect(redacted).not.toContain("token=secret");

    const snapshot = buildSanitizedDiagnosticsSnapshot({
      appId: "com.mnevie.test",
      clientVersion: "0.1.0",
      installationId: "inst_1",
      deviceId: "dev_1",
      generation: 1,
      status: "reconnecting",
      error: new Error(`Failed for 9876543210 ${piiSampleEmail}`),
      counters: {
        queuedEvents: 4,
        quarantinedEvents: 1,
        uploadedEvents: 20,
        failedBatches: 2,
        queueAgeSec: 120,
        queueOverflow: false,
        unrecoverableGap: false,
      },
      recentErrors: [{ timestamp: new Date().toISOString(), error: "code_12345678", httpStatus: 503 }],
    });
    expect(hasSevenOrMoreDigits(snapshot.errorCode ?? "")).toBe(false);
    expect(hasSevenOrMoreDigits(snapshot.recentErrors[0]!.errorCode)).toBe(false);

    const crashDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-crash-"));
    try {
      const reporter = createContentFreeCrashReporter({
        appId: "com.mnevie.test",
        clientVersion: "0.1.0",
        crashDir,
      });
      const err = new Error(`Private message text from ${piiSampleEmail}`);
      err.stack = `Error: Private\n    at send (/Users/bob/src/worker.ts:42:7)`;
      const report = await reporter.captureException(err);
      const serialized = JSON.stringify(report);
      expect(serialized).not.toContain("Private message text");
      expect(serialized).not.toContain(piiSampleEmail);
      expect(serialized).not.toContain("/Users/bob/");
      expect(report.frames[0]?.module).toBe("worker.ts");

      // Probe 4 adversarial inputs: JWTs, mnevie_ing tokens, emails, OS home paths, and underscore-delimited phones/digits.
      const fakeJwt = [
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiJ1c2VyXzEyMyJ9",
        "signature_abcdef1234",
      ].join(".");
      const probeEmail = ["alice.smith", "example.com"].join("@");
      const probeMacPath = "/Users/alice/secret/chat.db";
      const probeWinPath = "C:\\Users\\Alice\\secret\\chat.db";

      expect(sanitizeErrorCode(`Bearer ${fakeJwt}`)).toBe("unknown_error");
      expect(sanitizeErrorCode(syntheticToken)).toBe("unknown_error");
      expect(sanitizeErrorCode(probeEmail)).toBe("unknown_error");
      expect(sanitizeErrorCode(probeMacPath)).toBe("unknown_error");
      expect(sanitizeErrorCode(probeWinPath)).toBe("unknown_error");

      const underscorePhoneRedacted = redactSensitiveText("ERR_415-555-0199_1234567");
      expect(hasSevenOrMoreDigits(underscorePhoneRedacted)).toBe(false);
      expect(underscorePhoneRedacted).not.toContain("415");

      const underscoreDigitsRedacted = redactSensitiveText("user_12345678");
      expect(hasSevenOrMoreDigits(underscoreDigitsRedacted)).toBe(false);
      expect(underscoreDigitsRedacted).not.toContain("12345678");

      const parenPhoneRedacted = redactSensitiveText("(415) 555-0199");
      expect(parenPhoneRedacted).toBe("[redacted_phone]");
      expect(parenPhoneRedacted).not.toContain("(");

      const probeSnapshot = buildSanitizedDiagnosticsSnapshot({
        appId: "com.mnevie.test",
        clientVersion: "0.1.0",
        status: "reconnecting",
        error: `Failed calling +15551234567 with Bearer ${fakeJwt} (${syntheticToken}) for ${probeEmail}`,
        counters: {},
        recentErrors: [
          { timestamp: new Date().toISOString(), error: probeMacPath },
          { timestamp: new Date().toISOString(), error: probeWinPath },
        ],
      });
      const snapshotJson = JSON.stringify(probeSnapshot);
      expect(snapshotJson).not.toContain("eyj");
      expect(snapshotJson).not.toContain("alice");
      expect(snapshotJson).not.toContain("example.com");
      expect(snapshotJson).not.toContain(tokPrefix);
      expect(snapshotJson).not.toContain("chat.db");

      const emailCrash = await reporter.captureException(
        Object.assign(new Error("boom"), { code: probeEmail }),
      );
      expect(emailCrash.errorCode).toBe("unknown_error");

      const tokenCrash = await reporter.captureException(
        Object.assign(new Error("boom"), { code: syntheticToken }),
      );
      expect(tokenCrash.errorCode).toBe("unknown_error");
    } finally {
      fs.rmSync(crashDir, { recursive: true, force: true });
    }
  });

  it("uploads media with SHA-256, checks size before MIME, normalizes heif, and sends only signed PUT headers", async () => {
    expect(normalizeMediaMimeType("Image/HEIF; charset=utf-8")).toBe("image/heic");

    const mockServer = new InMemoryIngestionMockServer();
    mockServer.seedInstallation({
      installationId: "inst_media_1",
      provider: "whatsapp",
      captureEnabled: true,
      generation: 1,
      minClientVersion: "0.1.0",
      revoked: false,
      tenantDeleted: false,
      filterMode: "opt_out",
      excludedConversationIds: [],
      attachmentsEnabledConversationIds: ["chat_media_on"],
      status: "connected",
    });
    const bearer = "tok_media_test";
    mockServer.seedToken({
      token: bearer,
      installationId: "inst_media_1",
      generation: 1,
      scopes: [...INGESTION_SCOPES],
    });

    const putRequests: Array<{ url: string; headers: Record<string, string> }> = [];
    const client = createConnectorIngestionClient({
      baseUrl: "https://ingest.mnevie.test/v1",
      clientVersion: "0.1.0",
      getAccessToken: () => bearer,
      fetchImpl: async (input, init) => {
        const url = String(input);
        if (url.includes("/ingest/media-uploads")) {
          return new Response(
            JSON.stringify({
              mediaRef: "media_ref_123",
              uploadUrl: "https://storage.googleapis.test/upload/123",
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
              headers: {
                "Content-Type": "image/heic",
                "x-goog-content-length-range": "0,5",
              },
              maxBytes: 25 * 1024 * 1024,
            }),
            { status: 201, headers: { "Content-Type": "application/json" } },
          );
        }
        return await mockServer.handleRequest(new Request(input, init));
      },
    });

    const bytes = Buffer.from("hello", "utf8");
    const expectedSha = crypto.createHash("sha256").update(bytes).digest("hex");

    // Size check runs BEFORE MIME check.
    await expect(
      uploadAttachmentMedia({
        client,
        conversationExternalId: "chat_media_on",
        kind: "other",
        fileName: "huge.exe",
        mimeType: "application/x-msdownload",
        bytes,
        maxAttachmentBytes: 2,
      }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof MediaUploadError && err.code === "payload_too_large",
    );

    const uploaded = await uploadAttachmentMedia({
      client,
      conversationExternalId: "chat_media_on",
      kind: "image",
      fileName: "photo.heif",
      mimeType: "image/heif",
      bytes,
      fetchImpl: async (input, init) => {
        const hdrs: Record<string, string> = {};
        new Headers(init?.headers).forEach((v, k) => {
          hdrs[k.toLowerCase()] = v;
        });
        putRequests.push({ url: String(input), headers: hdrs });
        return new Response("", { status: 200 });
      },
    });

    expect(uploaded).toEqual({
      kind: "image",
      uploaded: true,
      mediaRef: "media_ref_123",
      mimeType: "image/heic",
      fileName: "photo.heif",
      sizeBytes: 5,
      sha256: expectedSha,
    });
    expect(putRequests).toHaveLength(1);
    expect(putRequests[0]!.headers.authorization).toBeUndefined();
    expect(putRequests[0]!.headers["x-goog-content-length-range"]).toBe("0,5");

    // Confirm createInMemorySecretStore export from testing entrypoint works cleanly.
    const memStore = createInMemorySecretStore();
    await memStore.setSecret("k", "v");
    expect(await memStore.getSecret("k")).toBe("v");
  });

  it("passes the reusable @mnevie/connector-kit/testing conformance suite", async () => {
    await runConnectorKitConformance();
  });
});
