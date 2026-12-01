import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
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

// 3. Verify unpacked electron-builder binary in release-smoke/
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
