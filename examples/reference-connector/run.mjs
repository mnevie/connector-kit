import { parseReferenceConnectorArgs, startReferenceConnector } from "../../dist/examples/reference-connector.js";
import { exitElectronApp } from "../../dist/platform/index.js";

const cliArgs = parseReferenceConnectorArgs(process.argv.slice(2));
const handle = await startReferenceConnector({
  ...cliArgs,
  autoStart: Boolean(cliArgs.personalToken),
});

if (!handle.acquired) {
  exitElectronApp(0);
} else if (cliArgs.smokeMode) {
  const shutdown = async () => {
    await handle.stop();
    exitElectronApp(0);
  };
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    if (String(chunk).includes("quit")) {
      void shutdown();
    }
  });
  process.stdin.resume();
  setTimeout(() => {
    void shutdown();
  }, 15_000).unref?.();
}
