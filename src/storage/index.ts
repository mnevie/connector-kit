export { EncryptedDatabaseError, type EncryptedDatabaseErrorCode } from "./errors.js";
export {
  EncryptedConnectorStore,
  SQLITE_DEK_SECRET_KEY,
  openEncryptedDatabase,
  type AuthState,
  type EnqueueSpoolEventInput,
  type InstallationMetadataRecord,
  type OpenEncryptedDatabaseOptions,
  type PolicyCacheRecord,
  type QuarantinedEventRecord,
  type SchemaMigrationRecord,
  type SpoolEventRow,
  type SpoolStats,
  type SyncCursorRecord,
} from "./encrypted-db.js";
