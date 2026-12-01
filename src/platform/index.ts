import os from "node:os";

export type PlatformKind = "macos" | "windows" | "linux";

export interface PlatformInfo {
  kind: PlatformKind;
  arch: string;
  osRelease: string;
}

/**
 * Single OS platform module for Mnevie desktop connectors (ADR-005 D06).
 * Direct `process.platform` and `os.platform()` calls are banned outside `src/platform/`.
 */
export function getPlatformKind(): PlatformKind {
  switch (process.platform) {
    case "darwin":
      return "macos";
    case "win32":
      return "windows";
    default:
      return "linux";
  }
}

export function getPlatformInfo(): PlatformInfo {
  return {
    kind: getPlatformKind(),
    arch: process.arch,
    osRelease: os.release(),
  };
}
