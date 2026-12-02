import { AsyncLocalStorage } from "node:async_hooks";
import { EncryptedDatabaseError } from "../storage/errors.js";

const activeLoopsStorage = new AsyncLocalStorage<Set<object>>();

export function runInLoopScope<T>(loopInstance: object, fn: () => Promise<T>): Promise<T> {
  const current = activeLoopsStorage.getStore();
  const next = new Set(current);
  next.add(loopInstance);
  return activeLoopsStorage.run(next, fn);
}

export function isInsideLoopScope(loopInstance: object): boolean {
  return activeLoopsStorage.getStore()?.has(loopInstance) ?? false;
}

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
