export type EncryptedDatabaseErrorCode =
  | "missing_dek"
  | "invalid_dek"
  | "wrong_key_or_corrupt"
  | "migration_failed"
  | "database_closed";

export class EncryptedDatabaseError extends Error {
  readonly code: EncryptedDatabaseErrorCode;
  readonly sqliteCode?: string;

  constructor(
    code: EncryptedDatabaseErrorCode,
    message: string,
    options?: { sqliteCode?: string; cause?: unknown },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "EncryptedDatabaseError";
    this.code = code;
    this.sqliteCode = options?.sqliteCode;
  }
}
