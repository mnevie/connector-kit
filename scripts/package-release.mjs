import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getPlatformKind } from "../dist/platform/index.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const platformKind = getPlatformKind();

const hasAppleSigning = Boolean(process.env.CSC_LINK && process.env.CSC_KEY_PASSWORD);
const hasAppleNotarization = Boolean(
  process.env.APPLE_API_KEY && process.env.APPLE_API_KEY_ID && process.env.APPLE_API_ISSUER,
);
const hasWindowsSigning = Boolean(process.env.WIN_CSC_LINK && process.env.WIN_CSC_KEY_PASSWORD);
const shouldPublish = process.env.MNEVIE_RELEASE_PUBLISH === "1";

const args = [
  "exec",
  "electron-builder",
  "--config",
  "electron-builder.release.yml",
  "--publish",
  shouldPublish ? "always" : "never",
];

if (platformKind === "macos") {
  args.push("--mac", "dmg", "zip");
  if (!hasAppleSigning) {
    args.push("-c.mac.identity=null");
  }
  if (!hasAppleNotarization) {
    args.push("-c.mac.notarize=false");
  }
} else if (platformKind === "windows") {
  args.push("--win", "dir");
  if (!hasWindowsSigning) {
    args.push("-c.win.signAndEditExecutable=false");
  }
} else {
  args.push("--linux", "dir");
}

const env = {
  ...process.env,
  ...(platformKind === "macos" && !hasAppleSigning ? { CSC_IDENTITY_AUTO_DISCOVERY: "false" } : {}),
  ...(platformKind === "windows" && !hasWindowsSigning
    ? { CSC_IDENTITY_AUTO_DISCOVERY: "false" }
    : {}),
};

const result = spawnSync("pnpm", args, {
  cwd: root,
  stdio: "inherit",
  shell: platformKind === "windows",
  env,
});

process.exit(result.status ?? 1);
