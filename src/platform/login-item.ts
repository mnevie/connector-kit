import { requireElectronModule } from "./electron-runtime.js";
import { getPlatformKind } from "./os-info.js";
import type { LoginItemAdapter } from "./types.js";

export interface ElectronLoginItemAppLike {
  getLoginItemSettings(options?: { path?: string; args?: string[] }): {
    openAtLogin: boolean;
  };
  setLoginItemSettings(settings: {
    openAtLogin: boolean;
    openAsHidden?: boolean;
    args?: string[];
  }): void;
}

export function createElectronLoginItemAdapter(
  appLike?: ElectronLoginItemAppLike,
): LoginItemAdapter {
  const resolveApp = () => appLike ?? requireElectronModule().app;
  const kind = getPlatformKind();

  return {
    async isLoginItemEnabled(): Promise<boolean> {
      const app = resolveApp();
      const settings =
        kind === "windows"
          ? app.getLoginItemSettings({ args: ["--hidden"] })
          : app.getLoginItemSettings();
      return Boolean(settings.openAtLogin);
    },
    async setLoginItemEnabled(enabled: boolean): Promise<void> {
      const app = resolveApp();
      if (kind === "macos") {
        app.setLoginItemSettings({
          openAtLogin: enabled,
          openAsHidden: enabled,
        });
      } else if (kind === "windows") {
        app.setLoginItemSettings({
          openAtLogin: enabled,
          args: enabled ? ["--hidden"] : [],
        });
      } else {
        app.setLoginItemSettings({
          openAtLogin: enabled,
        });
      }
    },
  };
}

export function createInMemoryLoginItemAdapter(initial = false): LoginItemAdapter {
  let enabled = initial;
  return {
    async isLoginItemEnabled(): Promise<boolean> {
      return enabled;
    },
    async setLoginItemEnabled(next: boolean): Promise<void> {
      enabled = next;
    },
  };
}
