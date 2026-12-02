import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const electronPath = require("electron");
const entryPath = path.join(root, "dist", "smoke-main.js");
const productName = "MnevieConnectorKitSmoke";

function runSmokeBinary(executablePath, args) {
  const result = spawnSync(executablePath, args, {
    cwd: root,
    encoding: "utf8",
    shell: false,
    timeout: 30_000,
    env: {
      ...process.env,
      MNEVIE_ELECTRON_SMOKE: "1",
    },
  });
  if (result.error) {
    throw result.error;
  }
  assert.equal(
    result.status,
    0,
    `Expected exit 0 from ${executablePath} ${args.join(" ")}, got ${result.status}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
  );
  return result.stdout.trim();
}

function assertSmokePayload(line, context) {
  assert.ok(line, `Expected JSON smoke payload from ${context}`);
  const json = JSON.parse(line);
  assert.equal(json.ok, true);
  assert.equal(json.protocolVersion, "2.0");
  assert.equal(json.safeStorageChecked, true);
  assert.equal(json.sqliteEncryptedOk, true);
  assert.equal(json.sqliteWrongKeyRejected, true);
  return json;
}

function parseJsonLines(stdout) {
  return stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.startsWith("{"))
    .map((line) => JSON.parse(line));
}

async function runMultiInstanceElectronSmoke() {
  const userDataDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-electron-multi-"));
  const sharedEnv = {
    ...process.env,
    MNEVIE_ELECTRON_MULTI_INSTANCE: "1",
    MNEVIE_SMOKE_USER_DATA_DIR: userDataDir,
  };
  delete sharedEnv.MNEVIE_ELECTRON_SMOKE;
  const electronArgs = [entryPath, "--disable-gpu", `--user-data-dir=${userDataDir}`];

  let primaryChild = null;
  let secondaryChild = null;
  try {
    let primaryStdout = "";
    let primaryStderr = "";
    let secondaryStdout = "";
    let secondaryStderr = "";

    primaryChild = spawn(electronPath, electronArgs, {
      cwd: root,
      shell: false,
      env: sharedEnv,
    });

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out waiting for primary Electron instance ready.\nstdout:\n${primaryStdout}\nstderr:\n${primaryStderr}`,
          ),
        );
      }, 20_000);

      primaryChild.stdout.on("data", (chunk) => {
        primaryStdout += chunk.toString("utf8");
        const events = parseJsonLines(primaryStdout);
        if (events.some((evt) => evt.event === "primary_ready")) {
          clearTimeout(timer);
          resolve();
        }
      });
      primaryChild.stderr.on("data", (chunk) => {
        primaryStderr += chunk.toString("utf8");
      });
      primaryChild.once("exit", (code) => {
        clearTimeout(timer);
        reject(
          new Error(
            `Primary Electron instance exited early with code ${code}.\nstdout:\n${primaryStdout}\nstderr:\n${primaryStderr}`,
          ),
        );
      });
    });

    secondaryChild = spawn(electronPath, electronArgs, {
      cwd: root,
      shell: false,
      env: sharedEnv,
    });
    secondaryChild.stdout.on("data", (chunk) => {
      secondaryStdout += chunk.toString("utf8");
    });
    secondaryChild.stderr.on("data", (chunk) => {
      secondaryStderr += chunk.toString("utf8");
    });

    const secondaryExitCode = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out waiting for secondary Electron instance exit.\nsecondary stdout:\n${secondaryStdout}\nsecondary stderr:\n${secondaryStderr}\nprimary stdout:\n${primaryStdout}\nprimary stderr:\n${primaryStderr}`,
          ),
        );
      }, 20_000);
      secondaryChild.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
      secondaryChild.once("exit", (code) => {
        clearTimeout(timer);
        resolve(code);
      });
    });

    assert.equal(
      secondaryExitCode,
      0,
      `Expected secondary instance to exit 0, got ${secondaryExitCode}\nstdout:\n${secondaryStdout}\nstderr:\n${secondaryStderr}`,
    );
    const secondaryEvents = parseJsonLines(secondaryStdout);
    assert.ok(
      secondaryEvents.some((evt) => evt.event === "secondary_rejected" && evt.acquired === false),
      `Expected secondary_rejected event, got: ${secondaryStdout}`,
    );

    // Only signal primary to wipe and exit AFTER secondary has cleanly exited with acquired=false
    // so Windows ProcessSingleton never mistakes primary exit for a crash and promotes secondary.
    fs.writeFileSync(path.join(userDataDir, "quit.signal"), "quit\n", "utf8");

    const primaryExitCode = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out waiting for primary Electron instance exit.\nstdout:\n${primaryStdout}\nstderr:\n${primaryStderr}`,
          ),
        );
      }, 20_000);
      primaryChild.once("exit", (code) => {
        clearTimeout(timer);
        resolve(code);
      });
    });

    assert.equal(
      primaryExitCode,
      0,
      `Expected primary instance exit 0, got ${primaryExitCode}\nstdout:\n${primaryStdout}\nstderr:\n${primaryStderr}`,
    );
    const primaryEvents = parseJsonLines(primaryStdout);
    assert.ok(
      primaryEvents.some((evt) => evt.event === "second_instance_received"),
      `Expected second_instance_received event, got: ${primaryStdout}`,
    );
    const wipedEvt = primaryEvents.find((evt) => evt.event === "primary_wiped_and_exiting");
    assert.ok(wipedEvt, `Expected primary_wiped_and_exiting event, got: ${primaryStdout}`);
    assert.equal(wipedEvt.wipedOk, true);
    assert.equal(wipedEvt.sqliteWrongKeyRejected, true);
    console.log(`Electron multi-instance lock + safeStorage + wipe smoke passed: ${JSON.stringify(wipedEvt)}`);
  } finally {
    if (secondaryChild && secondaryChild.exitCode === null) {
      secondaryChild.kill("SIGTERM");
    }
    if (primaryChild && primaryChild.exitCode === null) {
      primaryChild.kill("SIGTERM");
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

// 1. Verify Electron binary version
const versionRes = spawnSync(electronPath, ["--version"], {
  cwd: root,
  encoding: "utf8",
  shell: false,
  timeout: 15_000,
});
assert.equal(versionRes.status, 0, `electron --version failed: ${versionRes.stderr}`);
assert.ok(versionRes.stdout.trim().length > 0, "Expected non-empty electron --version output");
console.log(`Electron binary version: ${versionRes.stdout.trim()}`);

// 2. Verify compiled ESM smoke entrypoint under Electron
assert.ok(fs.existsSync(entryPath), `Missing built smoke entrypoint: ${entryPath}`);
const devStdout = runSmokeBinary(electronPath, [entryPath, "--disable-gpu"]);
const devLine = devStdout
  .split(/\r?\n/)
  .map((l) => l.trim())
  .find((l) => l.startsWith("{"));
assertSmokePayload(devLine, entryPath);
console.log(`Electron dist smoke passed: ${devLine}`);

// 3. Verify real two-process Electron single-instance lock + safeStorage + SQLite wipe
await runMultiInstanceElectronSmoke();

// 4. Verify unpacked electron-builder binary in release-smoke/
const releaseSmokeDir = path.join(root, "release-smoke");
if (fs.existsSync(releaseSmokeDir)) {
  const candidates = [
    path.join(releaseSmokeDir, "mac-arm64", `${productName}.app`, "Contents", "MacOS", productName),
    path.join(releaseSmokeDir, "mac", `${productName}.app`, "Contents", "MacOS", productName),
    path.join(releaseSmokeDir, "mac-x64", `${productName}.app`, "Contents", "MacOS", productName),
    path.join(releaseSmokeDir, "mac-universal", `${productName}.app`, "Contents", "MacOS", productName),
    path.join(releaseSmokeDir, "win-unpacked", `${productName}.exe`),
  ];
  const packagedBinary = candidates.find((candidate) => fs.existsSync(candidate));
  assert.ok(
    packagedBinary,
    `release-smoke/ exists but no packaged binary found in: ${candidates.join(", ")}`,
  );
  const pkgStdout = runSmokeBinary(packagedBinary, ["--disable-gpu"]);
  const pkgLine = pkgStdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.startsWith("{"));
  assertSmokePayload(pkgLine, packagedBinary);
  console.log(`Packaged Electron smoke passed (${path.relative(root, packagedBinary)}): ${pkgLine}`);
}
