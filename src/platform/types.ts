export type PlatformKind = "macos" | "windows" | "linux";

export interface PlatformInfo {
  platform: PlatformKind;
  kind: PlatformKind;
  arch: string;
  osVersion: string;
  osRelease: string;
  deviceName: string;
}

export interface AppPaths {
  baseDir: string;
  dbPath: string;
  secretsDir: string;
  diagnosticsDir: string;
  crashDir: string;
  logsDir: string;
}

export interface SecretStore {
  getSecret(key: string): Promise<string | null>;
  setSecret(key: string, value: string): Promise<void>;
  deleteSecret(key: string): Promise<void>;
  hasSecret(key: string): Promise<boolean>;
  clearAll(): Promise<void>;
}

export interface TrayMenuItem {
  id?: string;
  label?: string;
  type?: "normal" | "separator" | "checkbox";
  enabled?: boolean;
  checked?: boolean;
  click?: () => void | Promise<void>;
}

export interface TrayBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface TrayAdapter {
  setTooltip(tooltip: string): void;
  setTitle(title: string): void;
  setContextMenu(items: readonly TrayMenuItem[]): void;
  onActivate(listener: () => void): void;
  getBounds(): TrayBounds | null;
  destroy(): void;
}

export interface LoginItemAdapter {
  isLoginItemEnabled(): Promise<boolean>;
  setLoginItemEnabled(enabled: boolean): Promise<void>;
}

export interface NotificationOptions {
  title: string;
  body: string;
  silent?: boolean;
  onClick?: () => void;
}

export interface NotificationAdapter {
  isSupported(): boolean;
  show(options: NotificationOptions): void;
}

export type PermissionKind = "full_disk_access" | "contacts" | "notifications" | "startup_apps";

export interface PermissionAdapter {
  getSettingsUrl(kind: PermissionKind): string | null;
  openSettings(kind: PermissionKind): Promise<boolean>;
}

export type UpdateSignatureStatus = "valid" | "unsigned" | "invalid" | "unknown";

export interface UpdateCandidate {
  version: string;
  feedUrl?: string;
  sha512?: string;
  signatureStatus: UpdateSignatureStatus;
  publisher?: string | null;
  teamId?: string | null;
}

export interface UpdateVerificationPolicy {
  currentVersion: string;
  expectedPublishers?: readonly string[];
  expectedTeamIds?: readonly string[];
  requireHttpsFeed?: boolean;
  requireSha512?: boolean;
  allowDowngrade?: boolean;
}

export type UpdateVerificationResult =
  | {
      trusted: true;
      reason: "verified";
    }
  | {
      trusted: false;
      reason:
        | "insecure_feed_url"
        | "missing_sha512"
        | "downgrade_rejected"
        | "invalid_version"
        | "unsigned_update"
        | "invalid_signature"
        | "publisher_mismatch"
        | "team_id_mismatch";
      errorCode: string;
      message: string;
    };

export interface UpdaterStatusEvent {
  state:
    | "idle"
    | "checking"
    | "available"
    | "not_available"
    | "downloading"
    | "downloaded"
    | "rejected"
    | "error";
  version?: string;
  errorCode?: string;
  message?: string;
}

export interface UpdaterAdapter {
  checkForUpdates(): Promise<UpdateVerificationResult | null>;
  downloadAndInstall?(): Promise<void>;
  quitAndInstall(): void;
  onStatus(listener: (event: UpdaterStatusEvent) => void): () => void;
}

export interface SingleInstanceLockHandle {
  acquired: boolean;
  release(): void;
}

export interface PlatformAdapters {
  info: PlatformInfo;
  paths: AppPaths;
  secretStore: SecretStore;
  tray: TrayAdapter;
  loginItem: LoginItemAdapter;
  notifications: NotificationAdapter;
  permissions: PermissionAdapter;
  updater: UpdaterAdapter;
  openExternalUrl(url: string): Promise<void>;
  acquireSingleInstanceLock(onSecondInstance: () => void): SingleInstanceLockHandle;
}
