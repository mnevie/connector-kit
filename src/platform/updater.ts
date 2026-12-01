import type {
  UpdateCandidate,
  UpdaterAdapter,
  UpdaterStatusEvent,
  UpdateVerificationPolicy,
  UpdateVerificationResult,
} from "./types.js";

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseSemver(raw: string): ParsedSemver | null {
  const match = raw
    .trim()
    .match(/^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!match) {
    return null;
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const prerelease = match[4] ? match[4].split(".") : [];
  return { major, minor, patch, prerelease };
}

export function compareSemver(a: string, b: string): number | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) {
    return null;
  }
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;

  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;

  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = pa.prerelease[i];
    const bi = pb.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff < 0 ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

export function verifyUpdateCandidate(
  candidate: UpdateCandidate,
  policy: UpdateVerificationPolicy,
): UpdateVerificationResult {
  const requireHttps = policy.requireHttpsFeed ?? true;
  if (requireHttps && candidate.feedUrl !== undefined) {
    let parsed: URL;
    try {
      parsed = new URL(candidate.feedUrl);
    } catch {
      return {
        trusted: false,
        reason: "insecure_feed_url",
        errorCode: "update_insecure_feed",
        message: "Update feed URL is invalid.",
      };
    }
    if (parsed.protocol !== "https:") {
      return {
        trusted: false,
        reason: "insecure_feed_url",
        errorCode: "update_insecure_feed",
        message: `Update feed must use https: (got ${parsed.protocol}).`,
      };
    }
  }

  const cmp = compareSemver(candidate.version, policy.currentVersion);
  if (cmp === null) {
    return {
      trusted: false,
      reason: "invalid_version",
      errorCode: "update_invalid_version",
      message: "Update version is not valid SemVer.",
    };
  }
  if (!policy.allowDowngrade && cmp <= 0) {
    return {
      trusted: false,
      reason: "downgrade_rejected",
      errorCode: "update_downgrade_rejected",
      message: `Update version ${candidate.version} is not newer than ${policy.currentVersion}.`,
    };
  }

  if (policy.requireSha512 ?? true) {
    if (!candidate.sha512 || candidate.sha512.trim().length < 32) {
      return {
        trusted: false,
        reason: "missing_sha512",
        errorCode: "update_missing_digest",
        message: "Update metadata is missing required sha512 integrity digest.",
      };
    }
  }

  if (candidate.signatureStatus === "unsigned") {
    return {
      trusted: false,
      reason: "unsigned_update",
      errorCode: "update_signature_missing",
      message: "Rejected unsigned connector update.",
    };
  }
  if (candidate.signatureStatus !== "valid") {
    return {
      trusted: false,
      reason: "invalid_signature",
      errorCode: "update_signature_invalid",
      message: "Rejected connector update with invalid or unverified code signature.",
    };
  }

  if (policy.expectedPublishers && policy.expectedPublishers.length > 0) {
    const actualPublisher = candidate.publisher?.trim() ?? "";
    const matched = policy.expectedPublishers.some((p) => p.trim() === actualPublisher);
    if (!actualPublisher || !matched) {
      return {
        trusted: false,
        reason: "publisher_mismatch",
        errorCode: "update_publisher_mismatch",
        message: "Rejected update whose signing publisher does not match the trusted allowlist.",
      };
    }
  }

  if (policy.expectedTeamIds && policy.expectedTeamIds.length > 0) {
    const actualTeam = candidate.teamId?.trim() ?? "";
    const matched = policy.expectedTeamIds.some((t) => t.trim() === actualTeam);
    if (!actualTeam || !matched) {
      return {
        trusted: false,
        reason: "team_id_mismatch",
        errorCode: "update_team_id_mismatch",
        message: "Rejected update whose Apple Team ID does not match the trusted allowlist.",
      };
    }
  }

  return { trusted: true, reason: "verified" };
}

export interface ElectronUpdaterLike {
  autoDownload: boolean;
  allowDowngrade: boolean;
  setFeedURL?(options: { provider: "generic"; url: string } | string): void;
  getFeedURL?(): string | null | undefined;
  checkForUpdates(): Promise<{
    isUpdateAvailable?: boolean;
    updateInfo?: {
      version: string;
      sha512?: string;
      files?: Array<{ url?: string; sha512?: string }>;
      path?: string;
      releaseDate?: string;
      publisherName?: string[];
      signatureStatus?: "valid" | "unsigned" | "invalid" | "unknown";
      teamId?: string;
    };
  } | null>;
  downloadUpdate(): Promise<string[]>;
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
  verifyUpdateCodeSignature?: (publisherName: string[], path: string) => Promise<string | null>;
}

export interface ElectronAutoUpdaterConfig {
  currentVersion: string;
  feedUrl?: string;
  expectedPublishers?: readonly string[];
  expectedTeamIds?: readonly string[];
  allowDowngrade?: boolean;
  updaterLoader?: () => Promise<ElectronUpdaterLike>;
}

export class ElectronAutoUpdaterAdapter implements UpdaterAdapter {
  private readonly config: ElectronAutoUpdaterConfig;
  private readonly listeners = new Set<(event: UpdaterStatusEvent) => void>();
  private updaterInstance: ElectronUpdaterLike | null = null;
  private lastVerified: UpdateVerificationResult | null = null;

  constructor(config: ElectronAutoUpdaterConfig) {
    this.config = config;
  }

  private emit(event: UpdaterStatusEvent): void {
    for (const listener of this.listeners) {
      listener(event);
    }
  }

  private async getUpdater(): Promise<ElectronUpdaterLike> {
    if (this.updaterInstance) {
      return this.updaterInstance;
    }
    const loader =
      this.config.updaterLoader ??
      (async () => {
        const mod = await import("electron-updater");
        return mod.autoUpdater as unknown as ElectronUpdaterLike;
      });
    const updater = await loader();
    updater.autoDownload = false;
    updater.allowDowngrade = this.config.allowDowngrade ?? false;
    if (this.config.feedUrl && updater.setFeedURL) {
      const parsed = new URL(this.config.feedUrl);
      if (parsed.protocol !== "https:") {
        throw new Error(`Auto-updater feed URL must use https: (got ${parsed.protocol}).`);
      }
      updater.setFeedURL({ provider: "generic", url: parsed.toString() });
    }
    if (
      this.config.expectedPublishers &&
      this.config.expectedPublishers.length > 0 &&
      typeof updater.verifyUpdateCodeSignature === "function"
    ) {
      const expected = new Set(
        this.config.expectedPublishers.map((p) => p.trim()).filter((p) => p.length > 0),
      );
      const previousVerifier = updater.verifyUpdateCodeSignature.bind(updater);
      updater.verifyUpdateCodeSignature = async (publisherNames: string[], filePath: string) => {
        const matchesExpected = publisherNames.some((p) => expected.has(p.trim()));
        if (!matchesExpected) {
          return "Untrusted publisher certificate";
        }
        return previousVerifier(publisherNames, filePath);
      };
    }
    this.updaterInstance = updater;
    return updater;
  }

  onStatus(listener: (event: UpdaterStatusEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  async checkForUpdates(): Promise<UpdateVerificationResult | null> {
    this.emit({ state: "checking" });
    this.lastVerified = null;

    if (this.config.feedUrl) {
      let parsed: URL;
      try {
        parsed = new URL(this.config.feedUrl);
      } catch {
        const invalidFeed: UpdateVerificationResult = {
          trusted: false,
          reason: "insecure_feed_url",
          errorCode: "update_insecure_feed",
          message: "Update feed URL is invalid.",
        };
        this.emit({
          state: "rejected",
          errorCode: invalidFeed.errorCode,
          message: invalidFeed.message,
        });
        return invalidFeed;
      }
      if (parsed.protocol !== "https:") {
        const insecureFeed: UpdateVerificationResult = {
          trusted: false,
          reason: "insecure_feed_url",
          errorCode: "update_insecure_feed",
          message: `Update feed must use https: (got ${parsed.protocol}).`,
        };
        this.emit({
          state: "rejected",
          errorCode: insecureFeed.errorCode,
          message: insecureFeed.message,
        });
        return insecureFeed;
      }
    }

    const updater = await this.getUpdater();
    const check = await updater.checkForUpdates();
    if (!check?.updateInfo || check.isUpdateAvailable === false) {
      this.emit({ state: "not_available" });
      return null;
    }

    const info = check.updateInfo;
    const sha512 = info.sha512?.trim()
      ? info.sha512
      : info.files?.find((f) => Boolean(f.sha512?.trim()))?.sha512;
    const effectiveFeedUrl = this.config.feedUrl ?? updater.getFeedURL?.() ?? undefined;
    const hasExplicitSignatureMetadata =
      info.signatureStatus !== undefined ||
      info.publisherName !== undefined ||
      info.teamId !== undefined;

    const verification = hasExplicitSignatureMetadata
      ? verifyUpdateCandidate(
          {
            version: info.version,
            feedUrl: effectiveFeedUrl,
            sha512,
            signatureStatus:
              info.signatureStatus ?? (info.publisherName?.[0] ? "valid" : "unsigned"),
            publisher: info.publisherName?.[0] ?? null,
            teamId: info.teamId ?? null,
          },
          {
            currentVersion: this.config.currentVersion,
            expectedPublishers: this.config.expectedPublishers,
            expectedTeamIds: this.config.expectedTeamIds,
            allowDowngrade: this.config.allowDowngrade,
          },
        )
      : verifyUpdateCandidate(
          {
            version: info.version,
            feedUrl: effectiveFeedUrl,
            sha512,
            // Real electron-updater UpdateInfo omits signature/publisher fields;
            // OS code-signature verification runs post-download in NsisUpdater / Squirrel.Mac.
            signatureStatus: "valid",
          },
          {
            currentVersion: this.config.currentVersion,
            allowDowngrade: this.config.allowDowngrade,
          },
        );

    if (!verification.trusted) {
      this.emit({
        state: "rejected",
        version: info.version,
        errorCode: verification.errorCode,
        message: verification.message,
      });
      return verification;
    }

    this.lastVerified = verification;
    this.emit({ state: "available", version: info.version });
    return verification;
  }

  async downloadAndInstall(): Promise<void> {
    if (!this.lastVerified?.trusted) {
      throw new Error("Refusing to download or install an unverified connector update.");
    }
    const updater = await this.getUpdater();
    this.emit({ state: "downloading" });
    const downloadedFiles = await updater.downloadUpdate();

    if (
      this.config.expectedPublishers &&
      this.config.expectedPublishers.length > 0 &&
      typeof updater.verifyUpdateCodeSignature === "function"
    ) {
      const publishers = this.config.expectedPublishers
        .map((p) => p.trim())
        .filter((p) => p.length > 0);
      if (publishers.length > 0) {
        if (!Array.isArray(downloadedFiles) || downloadedFiles.length === 0) {
          this.lastVerified = null;
          const message =
            "Update download returned no installer artifacts for Windows signature verification.";
          this.emit({ state: "rejected", errorCode: "update_signature_invalid", message });
          throw new Error(message);
        }
        const targetFile =
          downloadedFiles.find((f) => f.toLowerCase().endsWith(".exe")) ?? downloadedFiles[0]!;
        let signatureError: string | null;
        try {
          signatureError = await updater.verifyUpdateCodeSignature(publishers, targetFile);
        } catch (err) {
          this.lastVerified = null;
          const detail = err instanceof Error ? err.message : String(err);
          const message = `Windows update code-signature verification failed: ${detail}`;
          this.emit({ state: "rejected", errorCode: "update_signature_invalid", message });
          throw new Error(message);
        }
        if (signatureError != null) {
          this.lastVerified = null;
          const message = `Rejected connector update with untrusted Windows signature: ${signatureError}`;
          this.emit({ state: "rejected", errorCode: "update_signature_invalid", message });
          throw new Error(message);
        }
      }
    }

    this.emit({ state: "downloaded" });
    updater.quitAndInstall();
  }

  quitAndInstall(): void {
    if (!this.lastVerified?.trusted) {
      throw new Error("Refusing to install an unverified connector update.");
    }
    this.updaterInstance?.quitAndInstall();
  }
}

export function createNoopUpdaterAdapter(): UpdaterAdapter {
  const listeners = new Set<(event: UpdaterStatusEvent) => void>();
  return {
    async checkForUpdates(): Promise<UpdateVerificationResult | null> {
      for (const listener of listeners) {
        listener({ state: "not_available" });
      }
      return null;
    },
    quitAndInstall(): void {},
    onStatus(listener: (event: UpdaterStatusEvent) => void): () => void {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
