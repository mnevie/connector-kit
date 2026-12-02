import { requireElectronModule } from "./electron-runtime.js";
import type { SingleInstanceLockHandle } from "./types.js";

export interface SecondInstanceDetails {
  argv: string[];
  workingDirectory: string;
}

export interface ElectronSingleInstanceAppLike {
  requestSingleInstanceLock(): boolean;
  releaseSingleInstanceLock(): void;
  on(
    event: "second-instance",
    listener: (_event?: unknown, argv?: string[], workingDirectory?: string) => void,
  ): unknown;
  removeListener?(
    event: "second-instance",
    listener: (_event?: unknown, argv?: string[], workingDirectory?: string) => void,
  ): unknown;
}

export function acquireSingleInstanceLock(
  onSecondInstance: (details?: SecondInstanceDetails) => void,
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

  const handler = (_event?: unknown, argv?: string[], workingDirectory?: string) => {
    if (Array.isArray(argv) || typeof workingDirectory === "string") {
      onSecondInstance({
        argv: Array.isArray(argv) ? [...argv] : [],
        workingDirectory: typeof workingDirectory === "string" ? workingDirectory : "",
      });
    } else {
      onSecondInstance();
    }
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
