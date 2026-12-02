import fs from "node:fs";
import path from "node:path";
import { requireElectronModule } from "./electron-runtime.js";
import type { AppPaths } from "./types.js";

export interface ElectronAppPathProvider {
  getPath(name: "userData" | "logs"): string;
  setPath?(name: "userData" | "logs", value: string): void;
}

export function configureElectronUserDataPath(
  userDataDir: string,
  appLike?: ElectronAppPathProvider,
): string {
  const resolved = path.resolve(userDataDir);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const app = appLike ?? requireElectronModule().app;
  app.setPath?.("userData", resolved);
  return resolved;
}

export function createDirectoryAppPaths(baseDir: string, logsDirOverride?: string): AppPaths {
  const resolvedBase = path.resolve(baseDir);
  return {
    baseDir: resolvedBase,
    dbPath: path.join(resolvedBase, "connector.db"),
    secretsDir: path.join(resolvedBase, "secrets"),
    diagnosticsDir: path.join(resolvedBase, "diagnostics"),
    crashDir: path.join(resolvedBase, "crashes"),
    logsDir: logsDirOverride ? path.resolve(logsDirOverride) : path.join(resolvedBase, "logs"),
  };
}

export function ensureAppDirectories(paths: AppPaths): AppPaths {
  for (const dir of [
    paths.baseDir,
    path.dirname(paths.dbPath),
    paths.secretsDir,
    paths.diagnosticsDir,
    paths.crashDir,
    paths.logsDir,
  ]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return paths;
}

export function createElectronAppPaths(
  appLike?: ElectronAppPathProvider,
  appSubdir?: string,
): AppPaths {
  const app = appLike ?? requireElectronModule().app;
  const userData = app.getPath("userData");
  const baseDir = appSubdir ? path.join(userData, appSubdir) : userData;
  let logsDir: string | undefined;
  try {
    logsDir = app.getPath("logs");
  } catch {
    logsDir = undefined;
  }
  return createDirectoryAppPaths(baseDir, logsDir);
}
