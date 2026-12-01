import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ElectronAutoUpdaterAdapter,
  ElectronSafeStorageSecretStore,
  SecretDecryptionError,
  SecretStoreUnavailableError,
  acquireSingleInstanceLock,
  assertAllowedExternalUrl,
  compareSemver,
  createDirectoryAppPaths,
  createElectronAppPaths,
  createElectronLoginItemAdapter,
  createElectronPermissionAdapter,
  createInMemoryLoginItemAdapter,
  getPermissionSettingsUrl,
  getPlatformInfo,
  getPlatformKind,
  verifyUpdateCandidate,
  type SafeStorageLike,
} from "../src/platform/index.js";

describe("src/platform OS abstraction & adapters", () => {
  it("resolves platform info and directory paths", () => {
    const kind = getPlatformKind();
    expect(["macos", "windows", "linux"]).toContain(kind);
    const info = getPlatformInfo();
    expect(info.platform).toBe(kind);
    expect(info.kind).toBe(kind);
    expect(info.deviceName.length).toBeGreaterThan(0);

    const dirPaths = createDirectoryAppPaths("/tmp/mnevie-test-dir");
    expect(dirPaths.dbPath.endsWith("connector.db")).toBe(true);
    expect(dirPaths.secretsDir.endsWith("secrets")).toBe(true);

    const electronPaths = createElectronAppPaths(
      {
        getPath: (name) => (name === "logs" ? "/var/logs/mnevie" : "/var/data/mnevie"),
      },
      "whatsapp",
    );
    expect(electronPaths.baseDir).toBe(path.resolve("/var/data/mnevie", "whatsapp"));
    expect(electronPaths.logsDir).toBe(path.resolve("/var/logs/mnevie"));
  });

  it("encrypts, decrypts, re-encrypts, and shreds secrets via Electron async safeStorage", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mnevie-sec-"));
    try {
      let shouldReEncrypt = false;
      const reEncryptedValues: string[] = [];
      const mockSafeStorage: SafeStorageLike = {
        async isAsyncEncryptionAvailable() {
          return true;
        },
        async encryptStringAsync(plainText) {
          reEncryptedValues.push(plainText);
          return Buffer.from(`enc:${Buffer.from(plainText, "utf8").toString("base64")}`, "utf8");
        },
        async decryptStringAsync(buf) {
          const raw = buf.toString("utf8");
          if (!raw.startsWith("enc:")) {
            throw new Error("corrupt ciphertext");
          }
          const decoded = Buffer.from(raw.slice(4), "base64").toString("utf8");
          return { shouldReEncrypt, result: decoded };
        },
      };

      const store = new ElectronSafeStorageSecretStore({
        secretsDir: tempDir,
        safeStorage: mockSafeStorage,
      });

      await store.setSecret("sqlite_dek_v1", "secret-dek-value");
      expect(await store.hasSecret("sqlite_dek_v1")).toBe(true);
      expect(await store.getSecret("sqlite_dek_v1")).toBe("secret-dek-value");

      const files = fs.readdirSync(tempDir);
      expect(files.length).toBe(1);
      const rawFile = fs.readFileSync(path.join(tempDir, files[0]!), "utf8");
      expect(rawFile.includes("secret-dek-value")).toBe(false);

      // Verify transparent re-encryption when shouldReEncrypt is true.
      shouldReEncrypt = true;
      expect(await store.getSecret("sqlite_dek_v1")).toBe("secret-dek-value");
      expect(reEncryptedValues.length).toBe(2);

      // Verify tampered ciphertext fails closed (zero plaintext fallback).
      fs.writeFileSync(path.join(tempDir, files[0]!), Buffer.from("tampered-bytes"));
      await expect(store.getSecret("sqlite_dek_v1")).rejects.toThrow(SecretDecryptionError);

      await store.clearAll();
      expect(fs.readdirSync(tempDir).length).toBe(0);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("fails closed when safeStorage encryption is unavailable", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mnevie-sec-unavail-"));
    try {
      const store = new ElectronSafeStorageSecretStore({
        secretsDir: tempDir,
        safeStorage: {
          async isAsyncEncryptionAvailable() {
            return false;
          },
          async encryptStringAsync() {
            throw new Error("should not be called");
          },
          async decryptStringAsync() {
            throw new Error("should not be called");
          },
        },
      });

      await expect(store.setSecret("oauth_credentials_v1", "token")).rejects.toThrow(
        SecretStoreUnavailableError,
      );
      expect(fs.readdirSync(tempDir).length).toBe(0);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("maps macOS and Windows permission deep-links and enforces scheme allowlist", async () => {
    expect(getPermissionSettingsUrl("full_disk_access", "macos")).toBe(
      "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
    );
    expect(getPermissionSettingsUrl("full_disk_access", "windows")).toBeNull();
    expect(getPermissionSettingsUrl("notifications", "windows")).toBe("ms-settings:notifications");
    expect(getPermissionSettingsUrl("startup_apps", "windows")).toBe("ms-settings:startupapps");

    const opened: string[] = [];
    const perms = createElectronPermissionAdapter(
      {
        openExternal: async (url) => {
          opened.push(url);
        },
      },
      "windows",
    );
    expect(await perms.openSettings("notifications")).toBe(true);
    expect(await perms.openSettings("full_disk_access")).toBe(false);
    expect(opened).toEqual(["ms-settings:notifications"]);

    expect(() => assertAllowedExternalUrl("javascript:alert(1)")).toThrow(/Disallowed/);
    expect(() => assertAllowedExternalUrl("file:///etc/passwd")).toThrow(/Disallowed/);
  });

  it("manages login item and single-instance lock adapters", async () => {
    const memLogin = createInMemoryLoginItemAdapter(false);
    expect(await memLogin.isLoginItemEnabled()).toBe(false);
    await memLogin.setLoginItemEnabled(true);
    expect(await memLogin.isLoginItemEnabled()).toBe(true);

    let storedSettings = { openAtLogin: false };
    const electronLogin = createElectronLoginItemAdapter({
      getLoginItemSettings: () => storedSettings,
      setLoginItemSettings: (s) => {
        storedSettings = { openAtLogin: s.openAtLogin };
      },
    });
    await electronLogin.setLoginItemEnabled(true);
    expect(await electronLogin.isLoginItemEnabled()).toBe(true);

    let secondInstanceCalls = 0;
    let released = false;
    const listeners: Array<() => void> = [];
    const handle = acquireSingleInstanceLock(
      () => {
        secondInstanceCalls += 1;
      },
      {
        requestSingleInstanceLock: () => true,
        releaseSingleInstanceLock: () => {
          released = true;
        },
        on: (_event, cb) => {
          listeners.push(cb);
        },
      },
    );
    expect(handle.acquired).toBe(true);
    for (const cb of listeners) cb();
    expect(secondInstanceCalls).toBe(1);
    handle.release();
    expect(released).toBe(true);
  });

  it("rejects unsigned, mismatched-publisher, downgrade, and non-HTTPS updates (F07-T2-05)", async () => {
    expect(compareSemver("0.2.0", "0.1.0")).toBe(1);
    expect(compareSemver("0.1.0", "0.1.0")).toBe(0);
    expect(compareSemver("0.1.0-rc.1", "0.1.0")).toBe(-1);

    const policy = {
      currentVersion: "0.2.0",
      expectedPublishers: ["Mnevie Inc."],
      expectedTeamIds: ["TEAM123456"],
    };

    expect(
      verifyUpdateCandidate(
        {
          version: "0.3.0",
          feedUrl: "http://downloads.mnevie.com/releases",
          sha512: "a".repeat(64),
          signatureStatus: "valid",
          publisher: "Mnevie Inc.",
          teamId: "TEAM123456",
        },
        policy,
      ),
    ).toMatchObject({ trusted: false, reason: "insecure_feed_url" });

    expect(
      verifyUpdateCandidate(
        {
          version: "0.2.0",
          feedUrl: "https://downloads.mnevie.com/releases",
          sha512: "a".repeat(64),
          signatureStatus: "valid",
          publisher: "Mnevie Inc.",
          teamId: "TEAM123456",
        },
        policy,
      ),
    ).toMatchObject({ trusted: false, reason: "downgrade_rejected" });

    expect(
      verifyUpdateCandidate(
        {
          version: "0.3.0",
          feedUrl: "https://downloads.mnevie.com/releases",
          sha512: "a".repeat(64),
          signatureStatus: "unsigned",
          publisher: "Mnevie Inc.",
          teamId: "TEAM123456",
        },
        policy,
      ),
    ).toMatchObject({ trusted: false, reason: "unsigned_update" });

    expect(
      verifyUpdateCandidate(
        {
          version: "0.3.0",
          feedUrl: "https://downloads.mnevie.com/releases",
          sha512: "a".repeat(64),
          signatureStatus: "valid",
          publisher: "Evil Corp",
          teamId: "TEAM123456",
        },
        policy,
      ),
    ).toMatchObject({ trusted: false, reason: "publisher_mismatch" });

    expect(
      verifyUpdateCandidate(
        {
          version: "0.3.0",
          feedUrl: "https://downloads.mnevie.com/releases",
          sha512: "a".repeat(64),
          signatureStatus: "valid",
          publisher: "Mnevie Inc.",
          teamId: "TEAM123456",
        },
        policy,
      ),
    ).toEqual({ trusted: true, reason: "verified" });

    let downloadCalled = false;
    const adapter = new ElectronAutoUpdaterAdapter({
      currentVersion: "0.2.0",
      feedUrl: "https://downloads.mnevie.com/releases",
      expectedPublishers: ["Mnevie Inc."],
      updaterLoader: async () => ({
        autoDownload: true,
        allowDowngrade: true,
        setFeedURL: () => {},
        checkForUpdates: async () => ({
          updateInfo: {
            version: "0.3.0",
            sha512: "b".repeat(64),
            signatureStatus: "unsigned",
            publisherName: [],
          },
        }),
        downloadUpdate: async () => {
          downloadCalled = true;
          return [];
        },
        quitAndInstall: () => {},
      }),
    });

    const events: string[] = [];
    adapter.onStatus((e) => events.push(e.state));
    const check = await adapter.checkForUpdates();
    expect(check).toMatchObject({ trusted: false, reason: "unsigned_update" });
    expect(events).toContain("rejected");
    await expect(adapter.downloadAndInstall()).rejects.toThrow(/unverified/);
    expect(downloadCalled).toBe(false);
  });
});
