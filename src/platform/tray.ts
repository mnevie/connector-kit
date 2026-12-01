import { requireElectronModule } from "./electron-runtime.js";
import { getPlatformKind } from "./os-info.js";
import type { TrayAdapter, TrayBounds, TrayMenuItem } from "./types.js";

export interface ElectronTrayOptions {
  iconPath: string;
  tooltip: string;
  title?: string;
  onActivate?: () => void;
}

export function createElectronTrayAdapter(options: ElectronTrayOptions): TrayAdapter {
  const { Menu, Tray, nativeImage } = requireElectronModule();
  const kind = getPlatformKind();

  const image = nativeImage.createFromPath(options.iconPath);
  if (kind === "macos" && !image.isEmpty()) {
    image.setTemplateImage(true);
  }

  const tray = new Tray(image);
  tray.setToolTip(options.tooltip);
  if (kind === "macos" && options.title) {
    tray.setTitle(options.title);
  }

  const activateListeners: Array<() => void> = [];
  if (options.onActivate) {
    activateListeners.push(options.onActivate);
  }

  const fireActivate = () => {
    for (const listener of activateListeners) {
      listener();
    }
  };

  if (kind === "windows") {
    tray.on("click", fireActivate);
    tray.on("double-click", fireActivate);
  } else {
    tray.on("click", fireActivate);
  }

  return {
    setTooltip(tooltip: string): void {
      tray.setToolTip(tooltip);
    },
    setTitle(title: string): void {
      if (kind === "macos") {
        tray.setTitle(title);
      }
    },
    setContextMenu(items: readonly TrayMenuItem[]): void {
      const menu = Menu.buildFromTemplate(
        items.map((item) => ({
          id: item.id,
          label: item.label,
          type: item.type ?? "normal",
          enabled: item.enabled ?? true,
          checked: item.checked,
          click: item.click ? () => void item.click?.() : undefined,
        })),
      );
      tray.setContextMenu(menu);
    },
    onActivate(listener: () => void): void {
      activateListeners.push(listener);
    },
    getBounds(): TrayBounds | null {
      const b = tray.getBounds();
      return { x: b.x, y: b.y, width: b.width, height: b.height };
    },
    destroy(): void {
      tray.destroy();
    },
  };
}

export function createNoopTrayAdapter(): TrayAdapter {
  let lastItems: readonly TrayMenuItem[] = [];
  const listeners: Array<() => void> = [];
  return {
    setTooltip(): void {},
    setTitle(): void {},
    setContextMenu(items: readonly TrayMenuItem[]): void {
      lastItems = [...items];
    },
    onActivate(listener: () => void): void {
      listeners.push(listener);
    },
    getBounds(): TrayBounds | null {
      void lastItems;
      void listeners;
      return null;
    },
    destroy(): void {},
  };
}
