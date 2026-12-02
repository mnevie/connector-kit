import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

export type ElectronModule = typeof import("electron");

/**
 * Resolves the live Electron main-process module without crashing when
 * `@mnevie/connector-kit/platform` is imported in plain Node.js (Vitest / CLI).
 */
export function getElectronModuleOrNull(): ElectronModule | null {
  try {
    const loaded = require("electron") as unknown;
    if (typeof loaded === "object" && loaded !== null && "app" in loaded) {
      return loaded as ElectronModule;
    }
    return null;
  } catch {
    return null;
  }
}

export function requireElectronModule(): ElectronModule {
  const mod = getElectronModuleOrNull();
  if (!mod) {
    throw new Error("Electron main-process APIs are unavailable outside an Electron runtime.");
  }
  return mod;
}

export function isElectronRuntime(): boolean {
  return getElectronModuleOrNull() !== null;
}

export async function whenElectronReady(): Promise<void> {
  const mod = requireElectronModule();
  await mod.app.whenReady();
}

export function exitElectronApp(code = 0): void {
  const mod = getElectronModuleOrNull();
  if (mod) {
    mod.app.exit(code);
    return;
  }
  process.exit(code);
}

export function quitElectronApp(): void {
  const mod = getElectronModuleOrNull();
  if (mod) {
    mod.app.quit();
  }
}
