import { app } from "electron";
import { INGESTION_SCHEMA_VERSION } from "@mnevie/ingestion-protocol";
import { getPlatformKind } from "./platform/index.js";

if (process.env.MNEVIE_ELECTRON_SMOKE === "1") {
  const timeout = setTimeout(() => {
    console.error("Electron smoke timed out waiting for app.whenReady()");
    app.exit(1);
  }, 15_000);

  void app.whenReady().then(() => {
    clearTimeout(timeout);
    console.log(
      JSON.stringify({
        ok: true,
        app: "@mnevie/connector-kit",
        platform: getPlatformKind(),
        electron: process.versions.electron,
        protocolVersion: INGESTION_SCHEMA_VERSION,
      }),
    );
    app.exit(0);
  });
}
