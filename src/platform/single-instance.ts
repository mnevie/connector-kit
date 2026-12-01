import { requireElectronModule } from "./electron-runtime.js";
import type { SingleInstanceLockHandle } from "./types.js";

export interface ElectronSingleInstanceAppLike {
  requestSingleInstanceLock(): boolean;
  releaseSingleInstanceLock(): void;
  on(event: "second-instance", listener: () => void): unknown;
  removeListener?(event: "second-instance", listener: () => void): unknown;
}

export function acquireSingleInstanceLock(
  onSecondInstance: () => void,
  appLike?: ElectronSingleInstanceAppLike,
): SingleInstanceLockHandle {
  const app = appLike ?? requireElectronModule().app;
  const acquired = app.requestSingleInstanceLock();
  if (!acquired) {
    return {
      acquired: false,
      release(): void {},
    };
  }

  const handler = () => {
    onSecondInstance();
  };
  app.on("second-instance", handler);

  return {
    acquired: true,
    release(): void {
      app.removeListener?.("second-instance", handler);
      app.releaseSingleInstanceLock();
    },
  };
}
