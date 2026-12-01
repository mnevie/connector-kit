import { requireElectronModule } from "./electron-runtime.js";
import type { NotificationAdapter, NotificationOptions } from "./types.js";

export function createElectronNotificationAdapter(): NotificationAdapter {
  return {
    isSupported(): boolean {
      const { Notification } = requireElectronModule();
      return Notification.isSupported();
    },
    show(options: NotificationOptions): void {
      const { Notification } = requireElectronModule();
      if (!Notification.isSupported()) {
        return;
      }
      const notification = new Notification({
        title: options.title,
        body: options.body,
        silent: options.silent ?? false,
      });
      if (options.onClick) {
        notification.on("click", options.onClick);
      }
      notification.show();
    },
  };
}

export function createNoopNotificationAdapter(
  sink?: (options: NotificationOptions) => void,
): NotificationAdapter {
  return {
    isSupported(): boolean {
      return true;
    },
    show(options: NotificationOptions): void {
      sink?.(options);
    },
  };
}
