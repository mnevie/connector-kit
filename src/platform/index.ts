export type {
  AppPaths,
  LoginItemAdapter,
  NotificationAdapter,
  NotificationOptions,
  PermissionAdapter,
  PermissionKind,
  PlatformAdapters,
  PlatformInfo,
  PlatformKind,
  SecretStore,
  SingleInstanceLockHandle,
  TrayAdapter,
  TrayBounds,
  TrayMenuItem,
  UpdateCandidate,
  UpdateSignatureStatus,
  UpdateVerificationPolicy,
  UpdateVerificationResult,
  UpdaterAdapter,
  UpdaterStatusEvent,
} from "./types.js";
export { getDefaultDeviceName, getPlatformInfo, getPlatformKind } from "./os-info.js";
export {
  configureElectronUserDataPath,
  createDirectoryAppPaths,
  createElectronAppPaths,
  ensureAppDirectories,
  type ElectronAppPathProvider,
} from "./paths.js";
export {
  exitElectronApp,
  isElectronRuntime,
  quitElectronApp,
  whenElectronReady,
} from "./electron-runtime.js";
export {
  ElectronSafeStorageSecretStore,
  SecretDecryptionError,
  SecretStoreUnavailableError,
  createInMemorySecretStore,
  type SafeStorageLike,
} from "./secret-store.js";
export {
  createElectronTrayAdapter,
  createNoopTrayAdapter,
  type ElectronTrayOptions,
} from "./tray.js";
export {
  createElectronLoginItemAdapter,
  createInMemoryLoginItemAdapter,
  type ElectronLoginItemAppLike,
} from "./login-item.js";
export {
  createElectronNotificationAdapter,
  createNoopNotificationAdapter,
} from "./notifications.js";
export {
  assertAllowedExternalUrl,
  createElectronPermissionAdapter,
  getPermissionSettingsUrl,
  openExternalUrl,
  type ShellLike,
} from "./permissions.js";
export {
  ElectronAutoUpdaterAdapter,
  compareSemver,
  createNoopUpdaterAdapter,
  verifyUpdateCandidate,
  type ElectronAutoUpdaterConfig,
  type ElectronUpdaterLike,
} from "./updater.js";
export {
  acquireSingleInstanceLock,
  type ElectronSingleInstanceAppLike,
  type SecondInstanceDetails,
} from "./single-instance.js";
export {
  createElectronWindowFactory,
  type StatusPopoverWindow,
  type StatusPopoverWindowFactory,
} from "./window-host.js";

import { getElectronModuleOrNull } from "./electron-runtime.js";
import { createElectronLoginItemAdapter } from "./login-item.js";
import { createElectronNotificationAdapter } from "./notifications.js";
import { getPlatformInfo } from "./os-info.js";
import {
  configureElectronUserDataPath,
  createElectronAppPaths,
  ensureAppDirectories,
} from "./paths.js";
import { createElectronPermissionAdapter, openExternalUrl } from "./permissions.js";
import { ElectronSafeStorageSecretStore } from "./secret-store.js";
import { acquireSingleInstanceLock, type SecondInstanceDetails } from "./single-instance.js";
import { createElectronTrayAdapter, createNoopTrayAdapter } from "./tray.js";
import type { PlatformAdapters } from "./types.js";
import { ElectronAutoUpdaterAdapter, createNoopUpdaterAdapter } from "./updater.js";

export interface CreateElectronPlatformAdaptersOptions {
  appSubdir?: string;
  userDataDir?: string;
  clientVersion: string;
  trayIconPath?: string;
  trayTooltip?: string;
  trayTitle?: string;
  updateFeedUrl?: string;
  expectedUpdatePublishers?: readonly string[];
  expectedUpdateTeamIds?: readonly string[];
}

export function createElectronPlatformAdapters(
  options: CreateElectronPlatformAdaptersOptions,
): PlatformAdapters {
  const electronMod = getElectronModuleOrNull();
  if (!electronMod) {
    throw new Error("createElectronPlatformAdapters() requires an Electron main-process runtime.");
  }
  if (options.userDataDir) {
    configureElectronUserDataPath(options.userDataDir, electronMod.app);
  }
  const info = getPlatformInfo();
  const paths = ensureAppDirectories(createElectronAppPaths(electronMod.app, options.appSubdir));
  const secretStore = new ElectronSafeStorageSecretStore({
    secretsDir: paths.secretsDir,
    safeStorage: electronMod.safeStorage,
  });
  const tray = options.trayIconPath
    ? createElectronTrayAdapter({
        iconPath: options.trayIconPath,
        tooltip: options.trayTooltip ?? "Mnevie Connector",
        title: options.trayTitle,
      })
    : createNoopTrayAdapter();
  const loginItem = createElectronLoginItemAdapter(electronMod.app);
  const notifications = createElectronNotificationAdapter();
  const permissions = createElectronPermissionAdapter(electronMod.shell, info.platform);
  const updater = options.updateFeedUrl
    ? new ElectronAutoUpdaterAdapter({
        currentVersion: options.clientVersion,
        feedUrl: options.updateFeedUrl,
        expectedPublishers: options.expectedUpdatePublishers,
        expectedTeamIds: options.expectedUpdateTeamIds,
      })
    : createNoopUpdaterAdapter();

  return {
    info,
    paths,
    secretStore,
    tray,
    loginItem,
    notifications,
    permissions,
    updater,
    openExternalUrl: (url: string) => openExternalUrl(url, electronMod.shell),
    acquireSingleInstanceLock: (onSecondInstance: (details?: SecondInstanceDetails) => void) =>
      acquireSingleInstanceLock(onSecondInstance, electronMod.app),
  };
}
