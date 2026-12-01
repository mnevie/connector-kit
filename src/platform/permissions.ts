import { requireElectronModule } from "./electron-runtime.js";
import { getPlatformKind } from "./os-info.js";
import type { PermissionAdapter, PermissionKind, PlatformKind } from "./types.js";

const ALLOWED_PERMISSION_SCHEMES = new Set([
  "x-apple.systempreferences:",
  "ms-settings:",
]);

const ALLOWED_EXTERNAL_SCHEMES = new Set([
  "https:",
  "http:",
  "x-apple.systempreferences:",
  "ms-settings:",
]);

export interface ShellLike {
  openExternal(url: string): Promise<void>;
}

export function getPermissionSettingsUrl(
  kind: PermissionKind,
  platform: PlatformKind = getPlatformKind(),
): string | null {
  if (platform === "macos") {
    switch (kind) {
      case "full_disk_access":
        return "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
      case "contacts":
        return "x-apple.systempreferences:com.apple.preference.security?Privacy_Contacts";
      case "notifications":
        return "x-apple.systempreferences:com.apple.preference.notifications";
      case "startup_apps":
        return "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";
    }
  }
  if (platform === "windows") {
    switch (kind) {
      case "notifications":
        return "ms-settings:notifications";
      case "startup_apps":
        return "ms-settings:startupapps";
      case "contacts":
        return "ms-settings:privacy-contacts";
      case "full_disk_access":
        return null;
    }
  }
  return null;
}

export function assertAllowedExternalUrl(
  rawUrl: string,
  allowedSchemes: ReadonlySet<string> = ALLOWED_EXTERNAL_SCHEMES,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid external URL: "${rawUrl}"`);
  }
  if (!allowedSchemes.has(parsed.protocol)) {
    throw new Error(`Disallowed external URL scheme "${parsed.protocol}"`);
  }
  return parsed;
}

export async function openExternalUrl(
  rawUrl: string,
  shellLike?: ShellLike,
): Promise<void> {
  const parsed = assertAllowedExternalUrl(rawUrl, ALLOWED_EXTERNAL_SCHEMES);
  const shell = shellLike ?? requireElectronModule().shell;
  await shell.openExternal(parsed.toString());
}

export function createElectronPermissionAdapter(
  shellLike?: ShellLike,
  platform?: PlatformKind,
): PermissionAdapter {
  const targetPlatform = platform ?? getPlatformKind();
  return {
    getSettingsUrl(kind: PermissionKind): string | null {
      return getPermissionSettingsUrl(kind, targetPlatform);
    },
    async openSettings(kind: PermissionKind): Promise<boolean> {
      const url = getPermissionSettingsUrl(kind, targetPlatform);
      if (!url) {
        return false;
      }
      const parsed = assertAllowedExternalUrl(url, ALLOWED_PERMISSION_SCHEMES);
      const shell = shellLike ?? requireElectronModule().shell;
      await shell.openExternal(parsed.toString());
      return true;
    },
  };
}
