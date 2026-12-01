import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { requireElectronModule } from "./electron-runtime.js";
import { getPlatformKind } from "./os-info.js";
import type { SecretStore } from "./types.js";

const SECRET_KEY_REGEX = /^[a-z0-9_.:-]{1,128}$/i;

export class SecretStoreUnavailableError extends Error {
  readonly code = "secret_store_unavailable";

  constructor(message: string) {
    super(message);
    this.name = "SecretStoreUnavailableError";
  }
}

export class SecretDecryptionError extends Error {
  readonly code = "secret_decryption_failed";

  constructor(message: string) {
    super(message);
    this.name = "SecretDecryptionError";
  }
}

export interface SafeStorageLike {
  isAsyncEncryptionAvailable(): Promise<boolean>;
  encryptStringAsync(plainText: string): Promise<Buffer>;
  decryptStringAsync(encrypted: Buffer): Promise<{ shouldReEncrypt: boolean; result: string }>;
  getSelectedStorageBackend?: () => string;
}

function validateSecretKey(key: string): void {
  if (!SECRET_KEY_REGEX.test(key)) {
    throw new Error(`Invalid secret key format: "${key}"`);
  }
}

function keyToFileName(key: string): string {
  const digest = crypto.createHash("sha256").update(key).digest("hex").slice(0, 24);
  const safePrefix = key.replace(/[^a-z0-9_.-]/gi, "_").slice(0, 48);
  return `${safePrefix}.${digest}.bin`;
}

function writeAtomicSecretFile(filePath: string, payload: Buffer): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = `${filePath}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tempPath, payload, { mode: 0o600 });
  fs.renameSync(tempPath, filePath);
}

function shredAndUnlink(filePath: string): void {
  try {
    const stat = fs.statSync(filePath);
    if (stat.isFile() && stat.size > 0) {
      fs.writeFileSync(filePath, Buffer.alloc(stat.size, 0), { mode: 0o600 });
    }
  } catch {
    // Ignore shred failure if file vanished concurrently; still unlink below.
  }
  fs.rmSync(filePath, { force: true });
}

export class ElectronSafeStorageSecretStore implements SecretStore {
  private readonly secretsDir: string;
  private readonly safeStorageProvider: () => SafeStorageLike;

  constructor(options: {
    secretsDir: string;
    safeStorage?: SafeStorageLike;
  }) {
    this.secretsDir = path.resolve(options.secretsDir);
    this.safeStorageProvider = () => options.safeStorage ?? requireElectronModule().safeStorage;
  }

  private async requireAvailableSafeStorage(): Promise<SafeStorageLike> {
    const safeStorage = this.safeStorageProvider();
    const available = await safeStorage.isAsyncEncryptionAvailable();
    if (!available) {
      throw new SecretStoreUnavailableError(
        "OS keychain/DPAPI encryption is unavailable; refusing plaintext secret storage.",
      );
    }
    if (getPlatformKind() === "linux" && typeof safeStorage.getSelectedStorageBackend === "function") {
      const backend = safeStorage.getSelectedStorageBackend();
      if (backend === "basic_text" || backend === "unknown") {
        throw new SecretStoreUnavailableError(
          `Linux secret backend "${backend}" does not provide strong encryption; refusing plaintext fallback.`,
        );
      }
    }
    return safeStorage;
  }

  private filePathFor(key: string): string {
    validateSecretKey(key);
    return path.join(this.secretsDir, keyToFileName(key));
  }

  async hasSecret(key: string): Promise<boolean> {
    const target = this.filePathFor(key);
    return fs.existsSync(target);
  }

  async setSecret(key: string, value: string): Promise<void> {
    const target = this.filePathFor(key);
    const safeStorage = await this.requireAvailableSafeStorage();
    const encrypted = await safeStorage.encryptStringAsync(value);
    if (!Buffer.isBuffer(encrypted) || encrypted.byteLength === 0) {
      throw new SecretStoreUnavailableError("OS safeStorage returned an empty encrypted buffer.");
    }
    writeAtomicSecretFile(target, encrypted);
  }

  async getSecret(key: string): Promise<string | null> {
    const target = this.filePathFor(key);
    if (!fs.existsSync(target)) {
      return null;
    }
    const safeStorage = await this.requireAvailableSafeStorage();
    const encrypted = fs.readFileSync(target);
    if (encrypted.byteLength === 0) {
      throw new SecretDecryptionError(`Encrypted secret "${key}" is empty or corrupted.`);
    }
    let decrypted: { shouldReEncrypt: boolean; result: string };
    try {
      decrypted = await safeStorage.decryptStringAsync(encrypted);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      throw new SecretDecryptionError(`Failed to decrypt secret "${key}": ${reason}`);
    }
    if (typeof decrypted.result !== "string") {
      throw new SecretDecryptionError(`Invalid decrypted payload for secret "${key}".`);
    }
    if (decrypted.shouldReEncrypt) {
      const rotated = await safeStorage.encryptStringAsync(decrypted.result);
      if (!Buffer.isBuffer(rotated) || rotated.byteLength === 0) {
        throw new SecretStoreUnavailableError(
          `OS safeStorage returned an empty encrypted buffer while re-encrypting secret "${key}".`,
        );
      }
      writeAtomicSecretFile(target, rotated);
    }
    return decrypted.result;
  }

  async deleteSecret(key: string): Promise<void> {
    const target = this.filePathFor(key);
    if (fs.existsSync(target)) {
      shredAndUnlink(target);
    }
  }

  async clearAll(): Promise<void> {
    if (!fs.existsSync(this.secretsDir)) {
      return;
    }
    for (const entry of fs.readdirSync(this.secretsDir, { withFileTypes: true })) {
      if (entry.isFile() && (entry.name.endsWith(".bin") || entry.name.endsWith(".tmp"))) {
        shredAndUnlink(path.join(this.secretsDir, entry.name));
      }
    }
  }
}

export function createInMemorySecretStore(initial?: Record<string, string>): SecretStore {
  const entries = new Map<string, string>();
  if (initial) {
    for (const [k, v] of Object.entries(initial)) {
      validateSecretKey(k);
      entries.set(k, v);
    }
  }
  return {
    async getSecret(key: string): Promise<string | null> {
      validateSecretKey(key);
      return entries.get(key) ?? null;
    },
    async setSecret(key: string, value: string): Promise<void> {
      validateSecretKey(key);
      entries.set(key, value);
    },
    async deleteSecret(key: string): Promise<void> {
      validateSecretKey(key);
      entries.delete(key);
    },
    async hasSecret(key: string): Promise<boolean> {
      validateSecretKey(key);
      return entries.has(key);
    },
    async clearAll(): Promise<void> {
      entries.clear();
    },
  };
}
