import type {
  SanitizedDiagnosticsSnapshot,
} from "../diagnostics/sanitizer.js";
import {
  createElectronWindowFactory,
  type LoginItemAdapter,
  type PermissionAdapter,
  type PlatformInfo,
  type SingleInstanceLockHandle,
  type TrayAdapter,
  type TrayMenuItem,
  type UpdaterAdapter,
  type StatusPopoverWindow,
  type StatusPopoverWindowFactory,
} from "../platform/index.js";

export type ConnectorShellStatus =
  | "connected"
  | "reconnecting"
  | "requires_reconnect"
  | "paused"
  | "disconnected"
  | "update_required"
  | "takeover_displaced";

export interface ConnectorShellState {
  status: ConnectorShellStatus;
  statusDetail?: string;
  accountLabel?: string;
  queuedEvents: number;
  queueAgeSec: number;
  requiredMinClientVersion?: string | null;
}

export interface ConnectorShellHooks {
  getCustomMenuItems?: () => readonly TrayMenuItem[];
  onOpenSetup?: () => Promise<void> | void;
  onUnlink?: () => Promise<void> | void;
  onExportDiagnostics?: (snapshot: SanitizedDiagnosticsSnapshot) => Promise<void> | void;
  getDiagnosticsSnapshot?: () => Promise<SanitizedDiagnosticsSnapshot> | SanitizedDiagnosticsSnapshot;
}

export interface ConnectorShellOptions {
  appName: string;
  clientVersion: string;
  platformInfo: PlatformInfo;
  tray: TrayAdapter;
  loginItem: LoginItemAdapter;
  permissions: PermissionAdapter;
  updater: UpdaterAdapter;
  acquireSingleInstanceLock: (onSecondInstance: () => void) => SingleInstanceLockHandle;
  windowFactory?: StatusPopoverWindowFactory;
  hooks?: ConnectorShellHooks;
  initialState?: Partial<ConnectorShellState>;
  quitOnDuplicateInstance?: boolean;
}

const STATUS_LABELS: Record<ConnectorShellStatus, string> = {
  connected: "Connected",
  reconnecting: "Reconnecting",
  requires_reconnect: "Requires Reconnect",
  paused: "Paused",
  disconnected: "Disconnected",
  update_required: "Update Required",
  takeover_displaced: "Active on another computer",
};

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function renderStatusPopoverHtml(
  appName: string,
  clientVersion: string,
  platformInfo: PlatformInfo,
  state: ConnectorShellState,
): string {
  const label = STATUS_LABELS[state.status];
  const detail = state.statusDetail ? `<p class="detail">${escapeHtml(state.statusDetail)}</p>` : "";
  const account = state.accountLabel
    ? `<div class="row"><span>Account</span><strong>${escapeHtml(state.accountLabel)}</strong></div>`
    : "";
  const minVerBanner =
    state.status === "update_required"
      ? `<div class="banner warn">Update Required${
          state.requiredMinClientVersion
            ? ` (minimum v${escapeHtml(state.requiredMinClientVersion)})`
            : ""
        } — Download &amp; Restart to resume syncing.</div>`
      : state.status === "takeover_displaced"
        ? `<div class="banner warn">Active on another computer. Local sync has paused safely.</div>`
        : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>${escapeHtml(appName)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 16px; color: #111827; background: #ffffff; }
    h1 { font-size: 16px; margin: 0 0 8px; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #e5e7eb; }
    .badge[data-status="connected"] { background: #dcfce7; color: #166534; }
    .badge[data-status="update_required"], .badge[data-status="takeover_displaced"], .badge[data-status="requires_reconnect"] { background: #fee2e2; color: #991b1b; }
    .detail { font-size: 12px; color: #4b5563; margin: 8px 0; }
    .banner { margin: 12px 0; padding: 8px 10px; border-radius: 6px; font-size: 12px; background: #fef3c7; color: #92400e; }
    .row { display: flex; justify-content: space-between; font-size: 12px; padding: 6px 0; border-bottom: 1px solid #f3f4f6; }
    .meta { font-size: 11px; color: #6b7280; margin-top: 12px; }
  </style>
</head>
<body>
  <h1>${escapeHtml(appName)}</h1>
  <span class="badge" data-status="${escapeHtml(state.status)}">${escapeHtml(label)}</span>
  ${detail}
  ${minVerBanner}
  ${account}
  <div class="row"><span>Queued events</span><strong>${state.queuedEvents}</strong></div>
  <div class="row"><span>Oldest queue age</span><strong>${state.queueAgeSec}s</strong></div>
  <div class="meta">v${escapeHtml(clientVersion)} · ${escapeHtml(platformInfo.platform)} (${escapeHtml(platformInfo.arch)})</div>
</body>
</html>`;
}

export interface ConnectorShell {
  start(): Promise<{ singleInstanceAcquired: boolean }>;
  setState(partial: Partial<ConnectorShellState>): Promise<void>;
  getState(): ConnectorShellState;
  showStatusPopover(): Promise<void>;
  hideStatusPopover(): void;
  refreshMenu(): Promise<readonly TrayMenuItem[]>;
  dispose(): void;
}

export function createConnectorShell(options: ConnectorShellOptions): ConnectorShell {
  const windowFactory = options.windowFactory ?? createElectronWindowFactory();
  let state: ConnectorShellState = {
    status: options.initialState?.status ?? "disconnected",
    statusDetail: options.initialState?.statusDetail,
    accountLabel: options.initialState?.accountLabel,
    queuedEvents: options.initialState?.queuedEvents ?? 0,
    queueAgeSec: options.initialState?.queueAgeSec ?? 0,
    requiredMinClientVersion: options.initialState?.requiredMinClientVersion ?? null,
  };

  let popover: StatusPopoverWindow | null = null;
  let singleInstanceHandle: SingleInstanceLockHandle | null = null;

  async function renderPopoverIfOpen(): Promise<void> {
    if (!popover || popover.isDestroyed()) {
      return;
    }
    const html = renderStatusPopoverHtml(
      options.appName,
      options.clientVersion,
      options.platformInfo,
      state,
    );
    await popover.loadHtml(html);
  }

  async function showStatusPopover(): Promise<void> {
    if (!popover || popover.isDestroyed()) {
      popover = windowFactory.createPopoverWindow({
        title: options.appName,
        width: 340,
        height: 290,
      });
    }
    await renderPopoverIfOpen();
    popover.show();
    popover.focus();
  }

  function hideStatusPopover(): void {
    if (popover && !popover.isDestroyed() && popover.isVisible()) {
      popover.hide();
    }
  }

  async function buildMenuItems(): Promise<TrayMenuItem[]> {
    const loginEnabled = await options.loginItem.isLoginItemEnabled();
    const customItems = options.hooks?.getCustomMenuItems?.() ?? [];
    const items: TrayMenuItem[] = [
      {
        id: "status-header",
        label: `${options.appName}: ${STATUS_LABELS[state.status]}`,
        enabled: false,
      },
      { type: "separator" },
      {
        id: "open-status",
        label: "Open Status",
        click: async () => {
          await showStatusPopover();
        },
      },
      ...(options.hooks?.onOpenSetup
        ? [
            {
              id: "open-setup",
              label: "Setup & Connection...",
              click: async () => {
                await options.hooks?.onOpenSetup?.();
              },
            } satisfies TrayMenuItem,
          ]
        : []),
      {
        id: "launch-at-login",
        label: "Launch at Login",
        type: "checkbox",
        checked: loginEnabled,
        click: async () => {
          const current = await options.loginItem.isLoginItemEnabled();
          await options.loginItem.setLoginItemEnabled(!current);
          await refreshMenu();
        },
      },
      ...(customItems.length > 0 ? [{ type: "separator" as const }, ...customItems] : []),
      { type: "separator" },
      {
        id: "diagnostics",
        label: "Diagnostics...",
        click: async () => {
          if (options.hooks?.getDiagnosticsSnapshot && options.hooks.onExportDiagnostics) {
            const snapshot = await options.hooks.getDiagnosticsSnapshot();
            await options.hooks.onExportDiagnostics(snapshot);
          } else {
            await showStatusPopover();
          }
        },
      },
      {
        id: "check-updates",
        label: "Check for Updates",
        click: async () => {
          await options.updater.checkForUpdates();
        },
      },
      {
        id: "unlink",
        label: "Disconnect & Unlink",
        click: async () => {
          await options.hooks?.onUnlink?.();
          await refreshMenu();
        },
      },
      { type: "separator" },
      {
        id: "quit",
        label: "Quit",
        click: () => {
          windowFactory.quitApp();
        },
      },
    ];
    return items;
  }

  async function refreshMenu(): Promise<readonly TrayMenuItem[]> {
    const items = await buildMenuItems();
    options.tray.setTooltip(`${options.appName} — ${STATUS_LABELS[state.status]}`);
    options.tray.setContextMenu(items);
    return items;
  }

  return {
    async start(): Promise<{ singleInstanceAcquired: boolean }> {
      singleInstanceHandle = options.acquireSingleInstanceLock(() => {
        void showStatusPopover();
      });
      if (!singleInstanceHandle.acquired) {
        if (options.quitOnDuplicateInstance) {
          windowFactory.quitApp();
        }
        return { singleInstanceAcquired: false };
      }
      options.tray.onActivate(() => {
        if (popover && !popover.isDestroyed() && popover.isVisible()) {
          hideStatusPopover();
        } else {
          void showStatusPopover();
        }
      });
      await refreshMenu();
      return { singleInstanceAcquired: true };
    },
    async setState(partial: Partial<ConnectorShellState>): Promise<void> {
      state = { ...state, ...partial };
      await refreshMenu();
      await renderPopoverIfOpen();
    },
    getState(): ConnectorShellState {
      return { ...state };
    },
    showStatusPopover,
    hideStatusPopover,
    refreshMenu,
    dispose(): void {
      if (popover && !popover.isDestroyed()) {
        popover.close();
      }
      popover = null;
      options.tray.destroy();
      singleInstanceHandle?.release();
      singleInstanceHandle = null;
    },
  };
}
