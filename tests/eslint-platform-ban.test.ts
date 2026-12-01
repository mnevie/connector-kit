import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

describe("ESLint src/platform/ isolation ban", () => {
  it("rejects process.platform and os.platform() outside src/platform/ and allows inside", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mnevie-eslint-ban-"));
    try {
      const eslint = new ESLint({
        overrideConfigFile: path.resolve("eslint.config.mjs"),
        cwd: tempDir,
      });

      const dotAccess = ["process", "platform"].join(".");
      const bracketAccess = 'process["plat' + 'form"]';
      const destructured = `const { ${"plat" + "form"} } = process;\nexport const p = ${"plat" + "form"};`;
      const osAccess = `import os from "node:os";\nexport const p = os.${"plat" + "form"}();`;

      for (const badCode of [
        `export const p = ${dotAccess};\n`,
        `export const p = ${bracketAccess};\n`,
        `${destructured}\n`,
        `${osAccess}\n`,
      ]) {
        const results = await eslint.lintText(badCode, {
          filePath: path.join(tempDir, "src", "bad.ts"),
        });
        const errorCount = results.reduce((sum, r) => sum + r.errorCount, 0);
        expect(errorCount).toBeGreaterThan(0);
      }

      const okResults = await eslint.lintText(
        `import os from "node:os";\nexport const p = ${dotAccess};\nexport const q = os.${"plat" + "form"}();\n`,
        {
          filePath: path.join(tempDir, "src", "platform", "ok.ts"),
        },
      );
      const okErrors = okResults.reduce((sum, r) => sum + r.errorCount, 0);
      expect(okErrors).toBe(0);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
