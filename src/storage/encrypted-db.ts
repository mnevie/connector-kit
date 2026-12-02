import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3-multiple-ciphers";
import {
  DESKTOP_OFFLINE_SPOOL_MAX_DAYS,
  InstallationPolicyResponseSchema,
  type InstallationPolicyResponse,
} from "@mnevie/ingestion-protocol";
import type { SecretStore } from "../platform/types.js";
import { EncryptedDatabaseError } from "./errors.js";

export const SQLITE_DEK_SECRET_KEY = "sqlite_dek_v1";
export const DEFAULT_MAX_SPOOL_AGE_MS = DESKTOP_OFFLINE_SPOOL_MAX_DAYS * 86_400 * 1000;
export const DEFAULT_MAX_SPOOL_BYTES = 100 * 1024 * 1024;
const HEX_256_REGEX = /^[0-9a-f]{64}$/i;

export type AuthState =
  | "signed_out"
  | "authenticated"
  | "requires_reconnect"
  | "revoked"
  | "takeover_displaced";

export interface SpoolEventRow {
  seq: number;
  sourceEventId: string;
  kind: string;
  payloadJson: string;
  byteSize: number;
  enqueuedAtMs: number;
  attempts: number;
  nextAttemptAtMs: number;
  lastErrorCode: string | null;
}

export interface EnqueueSpoolEventInput {
  sourceEventId: string;
  kind: string;
  payloadJson: string;
  byteSize?: number;
  enqueuedAtMs?: number;
  nextAttemptAtMs?: number;
}

export interface SpoolStats {
  count: number;
  totalBytes: number;
  oldestEnqueuedAtMs: number | null;
}

export interface SpoolBoundsOptions {
  maxAgeMs?: number;
  maxBytes?: number;
  nowMs?: number;
}

export interface SpoolEvictionResult {
  expiredEvicted: number;
  overflowEvicted: number;
  evictedBytes: number;
}

export interface BoundedEnqueueResult {
  seq: number | null;
  deduplicated: boolean;
  quarantinedOversized: boolean;
  evicted: SpoolEvictionResult;
}

export interface QuarantineMoveItem {
  seq: number;
  sourceEventId: string;
  reasonCode: string;
  payloadJson: string;
}

export interface MoveToQuarantineOptions {
  nowMs?: number;
  markUnrecoverableGap?: boolean;
}

export interface SpoolMetrics {
  count: number;
  totalBytes: number;
  oldestEnqueuedAtMs: number | null;
  queueAgeSec: number;
  queueOverflow: boolean;
  unrecoverableGap: boolean;
  quarantinedCount: number;
  evictedExpiredCount: number;
  evictedOverflowCount: number;
  uploadedEventsCount: number;
  failedBatchesCount: number;
}

export interface SyncCursorRecord {
  scopeKey: string;
  cursorJson: string;
  updatedAtMs: number;
}

export interface PolicyCacheRecord {
  etag: string | null;
  policy: InstallationPolicyResponse;
  updatedAtMs: number;
}

export interface InstallationMetadataRecord {
  installationId: string | null;
  generation: number;
  deviceKey: string;
  clientId: string;
  authState: AuthState;
  updatedAtMs: number;
}

export interface QuarantinedEventRecord {
  id: number;
  sourceEventId: string;
  reasonCode: string;
  payloadJson: string;
  quarantinedAtMs: number;
}

export interface SchemaMigrationRecord {
  version: number;
  name: string;
  appliedAt: string;
}

export interface OpenEncryptedDatabaseOptions {
  dbPath: string;
  secretStore: SecretStore;
  dekSecretKey?: string;
  onWipe?: () => Promise<void> | void;
  now?: () => number;
}

interface MigrationDefinition {
  version: number;
  name: string;
  sql: string;
}

const MIGRATIONS: readonly MigrationDefinition[] = [
  {
    version: 1,
    name: "001_initial_connector_kit_schema",
    sql: `
      CREATE TABLE IF NOT EXISTS outbound_spool (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        source_event_id TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        byte_size INTEGER NOT NULL,
        enqueued_at_ms INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
        last_error_code TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_outbound_spool_ready
        ON outbound_spool(next_attempt_at_ms, seq);
      CREATE INDEX IF NOT EXISTS idx_outbound_spool_enqueued
        ON outbound_spool(enqueued_at_ms);

      CREATE TABLE IF NOT EXISTS sync_cursors (
        scope_key TEXT PRIMARY KEY,
        cursor_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS policy_cache (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        etag TEXT,
        policy_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS installation_metadata (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        installation_id TEXT,
        generation INTEGER NOT NULL DEFAULT 1,
        device_key TEXT NOT NULL,
        client_id TEXT NOT NULL,
        auth_state TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS quarantined_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_event_id TEXT NOT NULL,
        reason_code TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        quarantined_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_quarantined_events_source
        ON quarantined_events(source_event_id);

      CREATE TABLE IF NOT EXISTS provider_state_kv (
        namespace TEXT NOT NULL,
        key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (namespace, key)
      );
    `,
  },
  {
    version: 2,
    name: "002_spool_telemetry",
    sql: `
      CREATE TABLE IF NOT EXISTS spool_telemetry (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        queue_overflow INTEGER NOT NULL DEFAULT 0,
        unrecoverable_gap INTEGER NOT NULL DEFAULT 0,
        evicted_expired_count INTEGER NOT NULL DEFAULT 0,
        evicted_overflow_count INTEGER NOT NULL DEFAULT 0,
        uploaded_events_count INTEGER NOT NULL DEFAULT 0,
        failed_batches_count INTEGER NOT NULL DEFAULT 0,
        last_eviction_at_ms INTEGER,
        reported_eviction_at_ms INTEGER,
        updated_at_ms INTEGER NOT NULL
      );
      INSERT OR IGNORE INTO spool_telemetry (
        id,
        queue_overflow,
        unrecoverable_gap,
        evicted_expired_count,
        evicted_overflow_count,
        uploaded_events_count,
        failed_batches_count,
        last_eviction_at_ms,
        reported_eviction_at_ms,
        updated_at_ms
      ) VALUES (1, 0, 0, 0, 0, 0, 0, NULL, NULL, 0);
    `,
  },
];

function sleepSync(ms: number): void {
  const shared = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(shared, 0, 0, ms);
}

function removeFileWithWindowsRetry(filePath: string): void {
  if (!fs.existsSync(filePath)) {
    return;
  }
  const maxAttempts = 5;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      fs.rmSync(filePath, { force: true });
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if ((code === "EBUSY" || code === "EPERM") && attempt < maxAttempts) {
        sleepSync(25 * attempt);
        continue;
      }
      throw err;
    }
  }
}

function extractSqliteCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err && typeof err.code === "string") {
    return err.code;
  }
  return undefined;
}

export class EncryptedConnectorStore {
  readonly dbPath: string;
  private readonly secretStore: SecretStore;
  private readonly onWipe?: () => Promise<void> | void;
  private readonly now: () => number;
  private db: Database.Database | null;

  private constructor(options: {
    dbPath: string;
    secretStore: SecretStore;
    db: Database.Database;
    onWipe?: () => Promise<void> | void;
    now: () => number;
  }) {
    this.dbPath = options.dbPath;
    this.secretStore = options.secretStore;
    this.db = options.db;
    this.onWipe = options.onWipe;
    this.now = options.now;
  }

  static async open(options: OpenEncryptedDatabaseOptions): Promise<EncryptedConnectorStore> {
    const dbPath = path.resolve(options.dbPath);
    const dekSecretKey = options.dekSecretKey ?? SQLITE_DEK_SECRET_KEY;
    const now = options.now ?? (() => Date.now());
    const dbExists = fs.existsSync(dbPath);

    let dekHex = await options.secretStore.getSecret(dekSecretKey);
    if (!dekHex) {
      if (dbExists) {
        throw new EncryptedDatabaseError(
          "missing_dek",
          "Encrypted local database exists on disk but its encryption key is missing from OS SecretStore.",
        );
      }
      dekHex = crypto.randomBytes(32).toString("hex");
      await options.secretStore.setSecret(dekSecretKey, dekHex);
    }

    const normalizedDek = dekHex.trim().toLowerCase();
    if (!HEX_256_REGEX.test(normalizedDek)) {
      throw new EncryptedDatabaseError(
        "invalid_dek",
        "Database encryption key in SecretStore must be a 256-bit (64-hex) key.",
      );
    }

    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });

    let db: Database.Database;
    try {
      db = new Database(dbPath);
    } catch (err) {
      throw new EncryptedDatabaseError(
        "wrong_key_or_corrupt",
        `Failed to open encrypted database: ${err instanceof Error ? err.message : String(err)}`,
        { sqliteCode: extractSqliteCode(err), cause: err },
      );
    }

    try {
      db.pragma("cipher = 'chacha20'");
      db.pragma(`key = "x'${normalizedDek}'"`);
      // Verify decryption + page MAC before running any schema or app logic.
      db.prepare("SELECT count(*) AS cnt FROM sqlite_master").get();
      const quickCheckRows = db.pragma("quick_check(1)", { simple: true }) as string;
      if (quickCheckRows !== "ok") {
        throw new EncryptedDatabaseError(
          "wrong_key_or_corrupt",
          `Database integrity check failed: ${String(quickCheckRows)}`,
        );
      }
      db.pragma("temp_store = MEMORY");
      db.pragma("journal_mode = WAL");
      db.pragma("synchronous = FULL");
      db.pragma("foreign_keys = ON");
      db.pragma("busy_timeout = 5000");
    } catch (err) {
      try {
        db.close();
      } catch {
        // Ignore close error during fail-closed teardown.
      }
      if (err instanceof EncryptedDatabaseError) {
        throw err;
      }
      const sqliteCode = extractSqliteCode(err);
      throw new EncryptedDatabaseError(
        "wrong_key_or_corrupt",
        `Encrypted database verification failed (wrong key, plaintext file, or corrupted page): ${
          err instanceof Error ? err.message : String(err)
        }`,
        { sqliteCode, cause: err },
      );
    }

    const store = new EncryptedConnectorStore({
      dbPath,
      secretStore: options.secretStore,
      db,
      onWipe: options.onWipe,
      now,
    });
    store.runMigrations();
    return store;
  }

  isClosed(): boolean {
    return !this.db || !this.db.open;
  }

  private requireDb(): Database.Database {
    if (!this.db || !this.db.open) {
      throw new EncryptedDatabaseError("database_closed", "EncryptedConnectorStore is closed.");
    }
    return this.db;
  }

  private runMigrations(): void {
    const db = this.requireDb();
    try {
      db.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);
      const appliedRows = db
        .prepare<[], { version: number }>("SELECT version FROM schema_migrations ORDER BY version ASC")
        .all();
      const applied = new Set(appliedRows.map((row) => row.version));

      const insertMigration = db.prepare<[number, string, string]>(
        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
      );

      for (const migration of MIGRATIONS) {
        if (applied.has(migration.version)) {
          continue;
        }
        const applyTx = db.transaction(() => {
          db.exec(migration.sql);
          insertMigration.run(
            migration.version,
            migration.name,
            new Date(this.now()).toISOString(),
          );
        });
        applyTx();
      }
    } catch (err) {
      throw new EncryptedDatabaseError(
        "migration_failed",
        `Failed to apply SQLite migrations: ${err instanceof Error ? err.message : String(err)}`,
        { sqliteCode: extractSqliteCode(err), cause: err },
      );
    }
  }

  listSchemaMigrations(): SchemaMigrationRecord[] {
    const db = this.requireDb();
    return db
      .prepare<[], { version: number; name: string; applied_at: string }>(
        "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC",
      )
      .all()
      .map((r) => ({
        version: r.version,
        name: r.name,
        appliedAt: r.applied_at,
      }));
  }

  listTables(): string[] {
    const db = this.requireDb();
    return db
      .prepare<[], { name: string }>(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
      )
      .all()
      .map((r) => r.name);
  }

  enqueueSpoolEvent(input: EnqueueSpoolEventInput): number {
    const db = this.requireDb();
    const enqueuedAtMs = input.enqueuedAtMs ?? this.now();
    const byteSize = input.byteSize ?? Buffer.byteLength(input.payloadJson, "utf8");
    const nextAttemptAtMs = input.nextAttemptAtMs ?? 0;

    const existing = db
      .prepare<[string], { seq: number }>(
        "SELECT seq FROM outbound_spool WHERE source_event_id = ?",
      )
      .get(input.sourceEventId);
    if (existing) {
      return existing.seq;
    }

    const res = db
      .prepare<[string, string, string, number, number, number]>(
        `INSERT INTO outbound_spool (
          source_event_id, kind, payload_json, byte_size, enqueued_at_ms, attempts, next_attempt_at_ms
        ) VALUES (?, ?, ?, ?, ?, 0, ?)`,
      )
      .run(
        input.sourceEventId,
        input.kind,
        input.payloadJson,
        byteSize,
        enqueuedAtMs,
        nextAttemptAtMs,
      );
    return Number(res.lastInsertRowid);
  }

  peekReadySpoolEvents(limit = 100, nowMs = this.now()): SpoolEventRow[] {
    const db = this.requireDb();
    return db
      .prepare<
        [number, number],
        {
          seq: number;
          source_event_id: string;
          kind: string;
          payload_json: string;
          byte_size: number;
          enqueued_at_ms: number;
          attempts: number;
          next_attempt_at_ms: number;
          last_error_code: string | null;
        }
      >(
        `SELECT seq, source_event_id, kind, payload_json, byte_size, enqueued_at_ms, attempts, next_attempt_at_ms, last_error_code
         FROM outbound_spool
         WHERE next_attempt_at_ms <= ?
         ORDER BY seq ASC
         LIMIT ?`,
      )
      .all(nowMs, limit)
      .map((r) => ({
        seq: r.seq,
        sourceEventId: r.source_event_id,
        kind: r.kind,
        payloadJson: r.payload_json,
        byteSize: r.byte_size,
        enqueuedAtMs: r.enqueued_at_ms,
        attempts: r.attempts,
        nextAttemptAtMs: r.next_attempt_at_ms,
        lastErrorCode: r.last_error_code,
      }));
  }

  markSpoolAttemptFailed(seq: number, nextAttemptAtMs: number, errorCode: string | null): void {
    const db = this.requireDb();
    db.prepare<[number, string | null, number]>(
      `UPDATE outbound_spool
       SET attempts = attempts + 1, next_attempt_at_ms = ?, last_error_code = ?
       WHERE seq = ?`,
    ).run(nextAttemptAtMs, errorCode, seq);
  }

  deleteSpoolEvents(seqs: readonly number[]): number {
    const db = this.requireDb();
    if (seqs.length === 0) {
      return 0;
    }
    const placeholders = seqs.map(() => "?").join(", ");
    const res = db
      .prepare(`DELETE FROM outbound_spool WHERE seq IN (${placeholders})`)
      .run(...seqs);
    return res.changes;
  }

  getSpoolStats(): SpoolStats {
    const db = this.requireDb();
    const row = db
      .prepare<
        [],
        { cnt: number; total_bytes: number | null; oldest_enqueued: number | null }
      >(
        "SELECT count(*) AS cnt, sum(byte_size) AS total_bytes, min(enqueued_at_ms) AS oldest_enqueued FROM outbound_spool",
      )
      .get();
    return {
      count: row?.cnt ?? 0,
      totalBytes: row?.total_bytes ?? 0,
      oldestEnqueuedAtMs: row?.oldest_enqueued ?? null,
    };
  }

  private ensureSpoolTelemetryRow(db: Database.Database, nowMs: number): void {
    db.prepare<[number]>(
      `INSERT OR IGNORE INTO spool_telemetry (
        id,
        queue_overflow,
        unrecoverable_gap,
        evicted_expired_count,
        evicted_overflow_count,
        uploaded_events_count,
        failed_batches_count,
        last_eviction_at_ms,
        reported_eviction_at_ms,
        updated_at_ms
      ) VALUES (1, 0, 0, 0, 0, 0, 0, NULL, NULL, ?)`,
    ).run(nowMs);
  }

  private evictOverflowInTx(
    db: Database.Database,
    maxBytes: number,
    nowMs: number,
  ): { overflowEvicted: number; evictedBytes: number } {
    const totalRow = db
      .prepare<[], { total_bytes: number }>(
        "SELECT coalesce(sum(byte_size), 0) AS total_bytes FROM outbound_spool",
      )
      .get();
    let totalBytes = totalRow?.total_bytes ?? 0;
    if (totalBytes <= maxBytes) {
      return { overflowEvicted: 0, evictedBytes: 0 };
    }

    const selectOldest = db.prepare<[], { seq: number; byte_size: number }>(
      "SELECT seq, byte_size FROM outbound_spool ORDER BY seq ASC LIMIT 1",
    );
    const deleteBySeq = db.prepare<[number]>("DELETE FROM outbound_spool WHERE seq = ?");

    let overflowEvicted = 0;
    let evictedBytes = 0;
    while (totalBytes > maxBytes) {
      const oldest = selectOldest.get();
      if (!oldest) {
        break;
      }
      deleteBySeq.run(oldest.seq);
      totalBytes -= oldest.byte_size;
      overflowEvicted += 1;
      evictedBytes += oldest.byte_size;
    }

    if (overflowEvicted > 0) {
      this.ensureSpoolTelemetryRow(db, nowMs);
      db.prepare<[number, number, number]>(
        `UPDATE spool_telemetry
         SET queue_overflow = 1,
             unrecoverable_gap = 1,
             evicted_overflow_count = evicted_overflow_count + ?,
             last_eviction_at_ms = ?,
             updated_at_ms = ?
         WHERE id = 1`,
      ).run(overflowEvicted, nowMs, nowMs);
    }

    return { overflowEvicted, evictedBytes };
  }

  private evictSpoolInTx(
    db: Database.Database,
    options?: SpoolBoundsOptions,
  ): SpoolEvictionResult {
    const nowMs = options?.nowMs ?? this.now();
    const maxAgeMs = Math.max(1, options?.maxAgeMs ?? DEFAULT_MAX_SPOOL_AGE_MS);
    const maxBytes = Math.max(1, options?.maxBytes ?? DEFAULT_MAX_SPOOL_BYTES);
    this.ensureSpoolTelemetryRow(db, nowMs);

    const cutoffMs = nowMs - maxAgeMs;
    const expiredStats = db
      .prepare<[number], { cnt: number; total_bytes: number }>(
        "SELECT count(*) AS cnt, coalesce(sum(byte_size), 0) AS total_bytes FROM outbound_spool WHERE enqueued_at_ms < ?",
      )
      .get(cutoffMs);
    const expiredEvicted = expiredStats?.cnt ?? 0;
    let evictedBytes = expiredStats?.total_bytes ?? 0;

    if (expiredEvicted > 0) {
      db.prepare<[number]>("DELETE FROM outbound_spool WHERE enqueued_at_ms < ?").run(cutoffMs);
      db.prepare<[number, number, number]>(
        `UPDATE spool_telemetry
         SET unrecoverable_gap = 1,
             evicted_expired_count = evicted_expired_count + ?,
             last_eviction_at_ms = ?,
             updated_at_ms = ?
         WHERE id = 1`,
      ).run(expiredEvicted, nowMs, nowMs);
    }

    const overflow = this.evictOverflowInTx(db, maxBytes, nowMs);
    evictedBytes += overflow.evictedBytes;
    return {
      expiredEvicted,
      overflowEvicted: overflow.overflowEvicted,
      evictedBytes,
    };
  }

  evictSpool(options?: SpoolBoundsOptions): SpoolEvictionResult {
    const db = this.requireDb();
    return db.transaction(() => this.evictSpoolInTx(db, options))();
  }

  enqueueSpoolEventBounded(
    input: EnqueueSpoolEventInput,
    options?: SpoolBoundsOptions,
  ): BoundedEnqueueResult {
    const db = this.requireDb();
    const evictNowMs = options?.nowMs ?? this.now();
    const maxAgeMs = Math.max(1, options?.maxAgeMs ?? DEFAULT_MAX_SPOOL_AGE_MS);
    const maxBytes = Math.max(1, options?.maxBytes ?? DEFAULT_MAX_SPOOL_BYTES);
    const enqueuedAtMs = input.enqueuedAtMs ?? evictNowMs;
    const byteSize = input.byteSize ?? Buffer.byteLength(input.payloadJson, "utf8");
    const nextAttemptAtMs = input.nextAttemptAtMs ?? 0;

    return db.transaction(() => {
      const evicted = this.evictSpoolInTx(db, {
        maxAgeMs,
        maxBytes,
        nowMs: evictNowMs,
      });

      const existing = db
        .prepare<[string], { seq: number }>(
          "SELECT seq FROM outbound_spool WHERE source_event_id = ?",
        )
        .get(input.sourceEventId);
      if (existing) {
        return {
          seq: existing.seq,
          deduplicated: true,
          quarantinedOversized: false,
          evicted,
        };
      }

      if (byteSize > maxBytes) {
        const alreadyQuarantined = db
          .prepare<[string], { id: number }>(
            "SELECT id FROM quarantined_events WHERE source_event_id = ? LIMIT 1",
          )
          .get(input.sourceEventId);
        if (!alreadyQuarantined) {
          db.prepare<[string, string, string, number]>(
            `INSERT INTO quarantined_events (source_event_id, reason_code, payload_json, quarantined_at_ms)
             VALUES (?, ?, ?, ?)`,
          ).run(input.sourceEventId, "payload_too_large", input.payloadJson, evictNowMs);
        }
        this.ensureSpoolTelemetryRow(db, evictNowMs);
        db.prepare<[number, number]>(
          `UPDATE spool_telemetry
           SET queue_overflow = 1,
               unrecoverable_gap = 1,
               last_eviction_at_ms = ?,
               updated_at_ms = ?
           WHERE id = 1`,
        ).run(evictNowMs, evictNowMs);
        return {
          seq: null,
          deduplicated: false,
          quarantinedOversized: true,
          evicted,
        };
      }

      const res = db
        .prepare<[string, string, string, number, number, number]>(
          `INSERT INTO outbound_spool (
            source_event_id, kind, payload_json, byte_size, enqueued_at_ms, attempts, next_attempt_at_ms
          ) VALUES (?, ?, ?, ?, ?, 0, ?)`,
        )
        .run(
          input.sourceEventId,
          input.kind,
          input.payloadJson,
          byteSize,
          enqueuedAtMs,
          nextAttemptAtMs,
        );
      const seq = Number(res.lastInsertRowid);
      const postOverflow = this.evictOverflowInTx(db, maxBytes, evictNowMs);
      return {
        seq,
        deduplicated: false,
        quarantinedOversized: false,
        evicted: {
          expiredEvicted: evicted.expiredEvicted,
          overflowEvicted: evicted.overflowEvicted + postOverflow.overflowEvicted,
          evictedBytes: evicted.evictedBytes + postOverflow.evictedBytes,
        },
      };
    })();
  }

  peekHeadSpoolEvents(limit = 100): SpoolEventRow[] {
    const db = this.requireDb();
    return db
      .prepare<
        [number],
        {
          seq: number;
          source_event_id: string;
          kind: string;
          payload_json: string;
          byte_size: number;
          enqueued_at_ms: number;
          attempts: number;
          next_attempt_at_ms: number;
          last_error_code: string | null;
        }
      >(
        `SELECT seq, source_event_id, kind, payload_json, byte_size, enqueued_at_ms, attempts, next_attempt_at_ms, last_error_code
         FROM outbound_spool
         ORDER BY seq ASC
         LIMIT ?`,
      )
      .all(limit)
      .map((r) => ({
        seq: r.seq,
        sourceEventId: r.source_event_id,
        kind: r.kind,
        payloadJson: r.payload_json,
        byteSize: r.byte_size,
        enqueuedAtMs: r.enqueued_at_ms,
        attempts: r.attempts,
        nextAttemptAtMs: r.next_attempt_at_ms,
        lastErrorCode: r.last_error_code,
      }));
  }

  markSpoolBatchFailed(
    seqs: readonly number[],
    nextAttemptAtMs: number,
    errorCode: string | null,
  ): void {
    const db = this.requireDb();
    if (seqs.length === 0) {
      return;
    }
    const nowMs = this.now();
    const placeholders = seqs.map(() => "?").join(", ");
    db.transaction(() => {
      db.prepare(
        `UPDATE outbound_spool
         SET attempts = attempts + 1, next_attempt_at_ms = ?, last_error_code = ?
         WHERE seq IN (${placeholders})`,
      ).run(nextAttemptAtMs, errorCode, ...seqs);
      this.ensureSpoolTelemetryRow(db, nowMs);
      db.prepare<[number]>(
        `UPDATE spool_telemetry
         SET failed_batches_count = failed_batches_count + 1,
             updated_at_ms = ?
         WHERE id = 1`,
      ).run(nowMs);
    })();
  }

  markSpoolBatchDelivered(seqs: readonly number[]): number {
    const db = this.requireDb();
    if (seqs.length === 0) {
      return 0;
    }
    const nowMs = this.now();
    const placeholders = seqs.map(() => "?").join(", ");
    return db.transaction(() => {
      const res = db
        .prepare(`DELETE FROM outbound_spool WHERE seq IN (${placeholders})`)
        .run(...seqs);
      if (res.changes > 0) {
        this.ensureSpoolTelemetryRow(db, nowMs);
        db.prepare<[number, number]>(
          `UPDATE spool_telemetry
           SET uploaded_events_count = uploaded_events_count + ?,
               updated_at_ms = ?
           WHERE id = 1`,
        ).run(res.changes, nowMs);
      }
      return res.changes;
    })();
  }

  moveSpoolEventsToQuarantine(
    items: readonly QuarantineMoveItem[],
    optionsOrNowMs?: number | MoveToQuarantineOptions,
  ): number {
    const db = this.requireDb();
    if (items.length === 0) {
      return 0;
    }
    const nowMs =
      typeof optionsOrNowMs === "number"
        ? optionsOrNowMs
        : (optionsOrNowMs?.nowMs ?? this.now());
    const markUnrecoverableGap =
      typeof optionsOrNowMs === "object" && optionsOrNowMs !== null
        ? (optionsOrNowMs.markUnrecoverableGap ?? false)
        : false;

    return db.transaction(() => {
      const checkExisting = db.prepare<[string], { id: number }>(
        "SELECT id FROM quarantined_events WHERE source_event_id = ? LIMIT 1",
      );
      const insertQuarantine = db.prepare<[string, string, string, number]>(
        `INSERT INTO quarantined_events (source_event_id, reason_code, payload_json, quarantined_at_ms)
         VALUES (?, ?, ?, ?)`,
      );
      let inserted = 0;
      for (const item of items) {
        const existing = checkExisting.get(item.sourceEventId);
        if (!existing) {
          insertQuarantine.run(item.sourceEventId, item.reasonCode, item.payloadJson, nowMs);
          inserted += 1;
        }
      }

      const seqs = items.map((item) => item.seq);
      const placeholders = seqs.map(() => "?").join(", ");
      db.prepare(`DELETE FROM outbound_spool WHERE seq IN (${placeholders})`).run(...seqs);

      if (markUnrecoverableGap) {
        this.ensureSpoolTelemetryRow(db, nowMs);
        db.prepare<[number, number]>(
          `UPDATE spool_telemetry
           SET unrecoverable_gap = 1,
               last_eviction_at_ms = ?,
               updated_at_ms = ?
           WHERE id = 1`,
        ).run(nowMs, nowMs);
      }

      return inserted;
    })();
  }

  getSpoolMetrics(nowMs = this.now()): SpoolMetrics {
    const db = this.requireDb();
    const stats = this.getSpoolStats();
    const quarantinedRow = db
      .prepare<[], { cnt: number }>("SELECT count(*) AS cnt FROM quarantined_events")
      .get();
    const telemetryRow = db
      .prepare<
        [],
        {
          queue_overflow: number;
          unrecoverable_gap: number;
          evicted_expired_count: number;
          evicted_overflow_count: number;
          uploaded_events_count: number;
          failed_batches_count: number;
        }
      >(
        `SELECT queue_overflow, unrecoverable_gap, evicted_expired_count, evicted_overflow_count,
                uploaded_events_count, failed_batches_count
         FROM spool_telemetry WHERE id = 1`,
      )
      .get();

    const queueAgeSec =
      stats.count === 0 || stats.oldestEnqueuedAtMs === null
        ? 0
        : Math.max(0, Math.floor((nowMs - stats.oldestEnqueuedAtMs) / 1000));

    return {
      count: stats.count,
      totalBytes: stats.totalBytes,
      oldestEnqueuedAtMs: stats.oldestEnqueuedAtMs,
      queueAgeSec,
      queueOverflow: Boolean(telemetryRow?.queue_overflow ?? 0),
      unrecoverableGap: Boolean(telemetryRow?.unrecoverable_gap ?? 0),
      quarantinedCount: quarantinedRow?.cnt ?? 0,
      evictedExpiredCount: telemetryRow?.evicted_expired_count ?? 0,
      evictedOverflowCount: telemetryRow?.evicted_overflow_count ?? 0,
      uploadedEventsCount: telemetryRow?.uploaded_events_count ?? 0,
      failedBatchesCount: telemetryRow?.failed_batches_count ?? 0,
    };
  }

  markSpoolTelemetryReported(reportedAtMs = this.now()): void {
    const db = this.requireDb();
    db.transaction(() => {
      this.ensureSpoolTelemetryRow(db, reportedAtMs);
      const telemetryRow = db
        .prepare<[], { last_eviction_at_ms: number | null }>(
          "SELECT last_eviction_at_ms FROM spool_telemetry WHERE id = 1",
        )
        .get();
      const lastEvictionAtMs = telemetryRow?.last_eviction_at_ms ?? null;
      const spoolRow = db
        .prepare<[], { cnt: number }>("SELECT count(*) AS cnt FROM outbound_spool")
        .get();
      const spoolEmpty = (spoolRow?.cnt ?? 0) === 0;

      if (lastEvictionAtMs !== null && lastEvictionAtMs <= reportedAtMs) {
        if (spoolEmpty) {
          db.prepare<[number, number]>(
            `UPDATE spool_telemetry
             SET reported_eviction_at_ms = ?,
                 queue_overflow = 0,
                 unrecoverable_gap = 0,
                 updated_at_ms = ?
             WHERE id = 1`,
          ).run(lastEvictionAtMs, reportedAtMs);
        } else {
          db.prepare<[number, number]>(
            `UPDATE spool_telemetry
             SET reported_eviction_at_ms = ?,
                 updated_at_ms = ?
             WHERE id = 1`,
          ).run(lastEvictionAtMs, reportedAtMs);
        }
      }
    })();
  }

  setSyncCursor(scopeKey: string, cursorJson: string, updatedAtMs = this.now()): void {
    const db = this.requireDb();
    db.prepare<[string, string, number]>(
      `INSERT INTO sync_cursors (scope_key, cursor_json, updated_at_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(scope_key) DO UPDATE SET
         cursor_json = excluded.cursor_json,
         updated_at_ms = excluded.updated_at_ms`,
    ).run(scopeKey, cursorJson, updatedAtMs);
  }

  getSyncCursor(scopeKey: string): SyncCursorRecord | null {
    const db = this.requireDb();
    const row = db
      .prepare<[string], { scope_key: string; cursor_json: string; updated_at_ms: number }>(
        "SELECT scope_key, cursor_json, updated_at_ms FROM sync_cursors WHERE scope_key = ?",
      )
      .get(scopeKey);
    if (!row) {
      return null;
    }
    return {
      scopeKey: row.scope_key,
      cursorJson: row.cursor_json,
      updatedAtMs: row.updated_at_ms,
    };
  }

  setPolicyCache(
    etag: string | null,
    policy: InstallationPolicyResponse,
    updatedAtMs = this.now(),
  ): void {
    const db = this.requireDb();
    const validated = InstallationPolicyResponseSchema.parse(policy);
    db.prepare<[string | null, string, number]>(
      `INSERT INTO policy_cache (id, etag, policy_json, updated_at_ms)
       VALUES (1, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         etag = excluded.etag,
         policy_json = excluded.policy_json,
         updated_at_ms = excluded.updated_at_ms`,
    ).run(etag, JSON.stringify(validated), updatedAtMs);
  }

  getPolicyCache(): PolicyCacheRecord | null {
    const db = this.requireDb();
    const row = db
      .prepare<[], { etag: string | null; policy_json: string; updated_at_ms: number }>(
        "SELECT etag, policy_json, updated_at_ms FROM policy_cache WHERE id = 1",
      )
      .get();
    if (!row) {
      return null;
    }
    const policy = InstallationPolicyResponseSchema.parse(JSON.parse(row.policy_json));
    return {
      etag: row.etag,
      policy,
      updatedAtMs: row.updated_at_ms,
    };
  }

  upsertInstallationMetadata(
    record: Omit<InstallationMetadataRecord, "updatedAtMs"> & { updatedAtMs?: number },
  ): void {
    const db = this.requireDb();
    const updatedAtMs = record.updatedAtMs ?? this.now();
    db.prepare<[string | null, number, string, string, AuthState, number]>(
      `INSERT INTO installation_metadata (
        id, installation_id, generation, device_key, client_id, auth_state, updated_at_ms
      ) VALUES (1, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        installation_id = excluded.installation_id,
        generation = excluded.generation,
        device_key = excluded.device_key,
        client_id = excluded.client_id,
        auth_state = excluded.auth_state,
        updated_at_ms = excluded.updated_at_ms`,
    ).run(
      record.installationId,
      record.generation,
      record.deviceKey,
      record.clientId,
      record.authState,
      updatedAtMs,
    );
  }

  getInstallationMetadata(): InstallationMetadataRecord | null {
    const db = this.requireDb();
    const row = db
      .prepare<
        [],
        {
          installation_id: string | null;
          generation: number;
          device_key: string;
          client_id: string;
          auth_state: AuthState;
          updated_at_ms: number;
        }
      >(
        `SELECT installation_id, generation, device_key, client_id, auth_state, updated_at_ms
         FROM installation_metadata WHERE id = 1`,
      )
      .get();
    if (!row) {
      return null;
    }
    return {
      installationId: row.installation_id,
      generation: row.generation,
      deviceKey: row.device_key,
      clientId: row.client_id,
      authState: row.auth_state,
      updatedAtMs: row.updated_at_ms,
    };
  }

  quarantineEvent(input: {
    sourceEventId: string;
    reasonCode: string;
    payloadJson: string;
    quarantinedAtMs?: number;
  }): number {
    const db = this.requireDb();
    const quarantinedAtMs = input.quarantinedAtMs ?? this.now();
    const res = db
      .prepare<[string, string, string, number]>(
        `INSERT INTO quarantined_events (source_event_id, reason_code, payload_json, quarantined_at_ms)
         VALUES (?, ?, ?, ?)`,
      )
      .run(input.sourceEventId, input.reasonCode, input.payloadJson, quarantinedAtMs);
    return Number(res.lastInsertRowid);
  }

  listQuarantinedEvents(limit = 100): QuarantinedEventRecord[] {
    const db = this.requireDb();
    return db
      .prepare<
        [number],
        {
          id: number;
          source_event_id: string;
          reason_code: string;
          payload_json: string;
          quarantined_at_ms: number;
        }
      >(
        `SELECT id, source_event_id, reason_code, payload_json, quarantined_at_ms
         FROM quarantined_events ORDER BY id ASC LIMIT ?`,
      )
      .all(limit)
      .map((r) => ({
        id: r.id,
        sourceEventId: r.source_event_id,
        reasonCode: r.reason_code,
        payloadJson: r.payload_json,
        quarantinedAtMs: r.quarantined_at_ms,
      }));
  }

  setProviderState(
    namespace: string,
    key: string,
    valueJson: string,
    updatedAtMs = this.now(),
  ): void {
    const db = this.requireDb();
    db.prepare<[string, string, string, number]>(
      `INSERT INTO provider_state_kv (namespace, key, value_json, updated_at_ms)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(namespace, key) DO UPDATE SET
         value_json = excluded.value_json,
         updated_at_ms = excluded.updated_at_ms`,
    ).run(namespace, key, valueJson, updatedAtMs);
  }

  getProviderState(namespace: string, key: string): string | null {
    const db = this.requireDb();
    const row = db
      .prepare<[string, string], { value_json: string }>(
        "SELECT value_json FROM provider_state_kv WHERE namespace = ? AND key = ?",
      )
      .get(namespace, key);
    return row?.value_json ?? null;
  }

  deleteProviderState(namespace: string, key: string): boolean {
    const db = this.requireDb();
    const res = db
      .prepare<[string, string]>(
        "DELETE FROM provider_state_kv WHERE namespace = ? AND key = ?",
      )
      .run(namespace, key);
    return res.changes > 0;
  }

  close(): void {
    if (this.db && this.db.open) {
      this.db.close();
    }
    this.db = null;
  }

  async wipeLocalState(): Promise<void> {
    this.close();
    await this.secretStore.clearAll();
    for (const suffix of ["", "-wal", "-shm", "-journal"]) {
      removeFileWithWindowsRetry(`${this.dbPath}${suffix}`);
    }
    if (this.onWipe) {
      await this.onWipe();
    }
  }
}

export async function openEncryptedDatabase(
  options: OpenEncryptedDatabaseOptions,
): Promise<EncryptedConnectorStore> {
  return EncryptedConnectorStore.open(options);
}
