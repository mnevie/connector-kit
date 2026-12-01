import os from "node:os";
import type { PlatformInfo, PlatformKind } from "./types.js";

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

export function getDefaultDeviceName(): string {
  const host = os.hostname().trim();
  if (!host) {
    return "Mnevie Desktop";
  }
  return host.slice(0, 128);
}

export function getPlatformInfo(): PlatformInfo {
  const kind = getPlatformKind();
  const osRelease = os.release();
  return {
    platform: kind,
    kind,
    arch: process.arch,
    osVersion: osRelease.slice(0, 64),
    osRelease,
    deviceName: getDefaultDeviceName(),
  };
}
