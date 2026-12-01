import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

describe("ESLint src/platform/ isolation ban", () => {
  it("rejects process.platform, bypasses, and direct Electron OS APIs outside src/platform/ and allows inside", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-eslint-ban-"));
    try {
      const eslint = new ESLint({
        overrideConfigFile: path.resolve("eslint.config.mjs"),
        cwd: tempDir,
      });

      const plat = "plat" + "form";
      const dotAccess = ["process", plat].join(".");
      const osDotAccess = ["os", plat].join(".");
      const bracketAccess = `process["${plat}"]`;
      const destructured = `const { ${plat} } = process;\nexport const p = ${plat};`;
      const osAccess = `import os from "node:os";\nexport const p = os.${plat}();`;
      const namedOsImport = `import { ${plat} } from "node:os";\nexport const p = ${plat}();`;
      const namedProcImport = `import { ${plat} } from "node:process";\nexport const p = ${plat};`;
      const nsOsImport = `import * as nodeOs from "node:os";\nexport const p = nodeOs;`;
      const nsProcImport = `import * as nodeProc from "node:process";\nexport const p = nodeProc;`;
      const globalBracket = `export const p = globalThis.process["${plat}"];`;
      const globalDoubleBracket = `export const p = globalThis["process"]["${plat}"];`;
      const globalDestruct = `const { ${plat} } = globalThis.process;\nexport const p = ${plat};`;
      const reflectGetProc = `export const p = Reflect.get(process, "${plat}");`;
      const reflectGetOs = `import os from "node:os";\nexport const p = Reflect.get(os, "${plat}");`;
      const electronSafeStorage = `import { safeStorage } from "electron";\nexport const s = safeStorage;`;
      const electronTray = `import { Tray } from "electron";\nexport const t = Tray;`;
      const electronNotif = `import { Notification } from "electron";\nexport const n = Notification;`;
      const electronNs = `import * as electron from "electron";\nexport const e = electron;`;
      const appGetPath = `import { app } from "electron";\nexport const p = app.getPath("userData");`;
      const appLoginItem = `import { app } from "electron";\napp.setLoginItemSettings({ openAtLogin: true });`;
      const appBracket = `import { app } from "electron";\nexport const p = app["getPath"]("userData");`;
      const appDestruct = `import { app } from "electron";\nconst { setLoginItemSettings } = app;\nexport const f = setLoginItemSettings;`;
      const defaultOsImportAlias = `import myOs from "node:os";\nexport const p = myOs.${plat}();`;
      const aliasedAppGetPath = `import { app as myApp } from "electron";\nexport const p = myApp.getPath("userData");`;
      const defaultElectronAlias = `import myElectron from "electron";\nexport const s = myElectron.safeStorage;`;
      const procVarAlias = `const p = process;\nexport const x = p.${plat};`;
      const computedConcat = `export const x = process["plat" + "form"];`;
      const globalReflectGet = `export const x = globalThis.Reflect.get(process, "${plat}");`;

      for (const badCode of [
        `export const p = ${dotAccess};\n`,
        `import os from "os";\nexport const p = ${osDotAccess}();\n`,
        `export const p = ${bracketAccess};\n`,
        `${destructured}\n`,
        `${osAccess}\n`,
        `${namedOsImport}\n`,
        `${namedProcImport}\n`,
        `${nsOsImport}\n`,
        `${nsProcImport}\n`,
        `${globalBracket}\n`,
        `${globalDoubleBracket}\n`,
        `${globalDestruct}\n`,
        `${reflectGetProc}\n`,
        `${reflectGetOs}\n`,
        `${electronSafeStorage}\n`,
        `${electronTray}\n`,
        `${electronNotif}\n`,
        `${electronNs}\n`,
        `${appGetPath}\n`,
        `${appLoginItem}\n`,
        `${appBracket}\n`,
        `${appDestruct}\n`,
        `${defaultOsImportAlias}\n`,
        `${aliasedAppGetPath}\n`,
        `${defaultElectronAlias}\n`,
        `${procVarAlias}\n`,
        `${computedConcat}\n`,
        `${globalReflectGet}\n`,
      ]) {
        const results = await eslint.lintText(badCode, {
          filePath: path.join(tempDir, "src", "bad.ts"),
        });
        const errorCount = results.reduce((sum, r) => sum + r.errorCount, 0);
        expect(errorCount, `Expected ESLint error for:\n${badCode}`).toBeGreaterThan(0);
      }

      const okCode = [
        `import os, { ${plat} } from "node:os";`,
        `import { app, safeStorage, Tray, Notification } from "electron";`,
        `export const p = ${dotAccess};`,
        `export const q = os.${plat}();`,
        `export const r = ${plat}();`,
        `export const s = [app.getPath("userData"), safeStorage, Tray, Notification];`,
        ``,
      ].join("\n");

      const okResults = await eslint.lintText(okCode, {
        filePath: path.join(tempDir, "src", "platform", "ok.ts"),
      });
      const okErrors = okResults.reduce((sum, r) => sum + r.errorCount, 0);
      expect(okErrors).toBe(0);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
