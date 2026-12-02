import { EncryptedDatabaseError } from "../storage/errors.js";

export function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const name = "name" in err && typeof err.name === "string" ? err.name : "";
  const code = "code" in err && typeof err.code === "string" ? err.code : "";
  return name === "AbortError" || code === "ABORT_ERR";
}

export function isDatabaseClosedError(err: unknown): boolean {
  return err instanceof EncryptedDatabaseError && err.code === "database_closed";
}

export function createAbortError(message = "The operation was aborted."): Error {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}
