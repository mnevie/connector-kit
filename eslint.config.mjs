// @ts-check
import js from "@eslint/js";
import tseslint from "typescript-eslint";

const PLATFORM_BAN_MESSAGE =
  "Direct process.platform / os.platform() access is forbidden outside src/platform/. Add an abstraction in src/platform/ instead (ADR-005 D06).";

const OS_API_BAN_MESSAGE =
  "Direct OS-specific APIs (safeStorage, Tray, Notification, app.getPath, app.setLoginItemSettings) are forbidden outside src/platform/. Delegate via src/platform/ (ADR-005 D06).";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/release/**",
      "**/release-smoke/**",
      "**/node_modules/**",
      "**/coverage/**",
      "**/.data/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.js", "**/*.mjs", "**/*.cjs"],
    languageOptions: {
      globals: {
        Buffer: "readonly",
        Headers: "readonly",
        Request: "readonly",
        Response: "readonly",
        URL: "readonly",
        clearTimeout: "readonly",
        console: "readonly",
        fetch: "readonly",
        process: "readonly",
        setTimeout: "readonly",
      },
    },
  },
  {
    rules: {
      "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "warn",
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "os",
              importNames: ["platform"],
              message: PLATFORM_BAN_MESSAGE,
            },
            {
              name: "node:os",
              importNames: ["platform"],
              message: PLATFORM_BAN_MESSAGE,
            },
            {
              name: "process",
              importNames: ["platform"],
              message: PLATFORM_BAN_MESSAGE,
            },
            {
              name: "node:process",
              importNames: ["platform"],
              message: PLATFORM_BAN_MESSAGE,
            },
            {
              name: "electron",
              importNames: ["safeStorage", "Tray", "Notification"],
              message: OS_API_BAN_MESSAGE,
            },
          ],
        },
      ],
      "no-restricted-properties": [
        "error",
        {
          object: "process",
          property: "platform",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          object: "os",
          property: "platform",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          object: "app",
          property: "setLoginItemSettings",
          message: OS_API_BAN_MESSAGE,
        },
        {
          object: "app",
          property: "getPath",
          message: OS_API_BAN_MESSAGE,
        },
        {
          object: "electron",
          property: "safeStorage",
          message: OS_API_BAN_MESSAGE,
        },
        {
          object: "electron",
          property: "Tray",
          message: OS_API_BAN_MESSAGE,
        },
        {
          object: "electron",
          property: "Notification",
          message: OS_API_BAN_MESSAGE,
        },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "ImportDeclaration[source.value=/^(?:node:)?(?:os|process)$/] > ImportNamespaceSpecifier",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector: "ImportDeclaration[source.value='electron'] > ImportNamespaceSpecifier",
          message: OS_API_BAN_MESSAGE,
        },
        {
          selector: "MemberExpression[object.name='process'][property.value='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector: "MemberExpression[object.name='os'][property.value='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "MemberExpression[object.type='MemberExpression'][object.property.name='process'][property.name='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "MemberExpression[object.type='MemberExpression'][object.property.name='process'][property.value='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "MemberExpression[object.type='MemberExpression'][object.property.value='process'][property.name='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "MemberExpression[object.type='MemberExpression'][object.property.value='process'][property.value='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "VariableDeclarator[init.name='process'] ObjectPattern > Property[key.name='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "VariableDeclarator[init.name='os'] ObjectPattern > Property[key.name='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "VariableDeclarator[init.type='MemberExpression'][init.property.name='process'] ObjectPattern > Property[key.name='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "VariableDeclarator[init.type='MemberExpression'][init.property.value='process'] ObjectPattern > Property[key.name='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "CallExpression[callee.object.name='Reflect'][callee.property.name='get'][arguments.0.name=/^(?:process|os)$/][arguments.1.value='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "CallExpression[callee.object.name='Reflect'][callee.property.name='get'][arguments.0.type='MemberExpression'][arguments.0.property.name='process'][arguments.1.value='platform']",
          message: PLATFORM_BAN_MESSAGE,
        },
        {
          selector:
            "MemberExpression[object.name='app'][property.value=/^(?:setLoginItemSettings|getPath)$/]",
          message: OS_API_BAN_MESSAGE,
        },
        {
          selector:
            "VariableDeclarator[init.name='app'] ObjectPattern > Property[key.name=/^(?:setLoginItemSettings|getPath)$/]",
          message: OS_API_BAN_MESSAGE,
        },
        {
          selector:
            "MemberExpression[object.name='electron'][property.value=/^(?:safeStorage|Tray|Notification)$/]",
          message: OS_API_BAN_MESSAGE,
        },
        {
          selector:
            "VariableDeclarator[init.name='electron'] ObjectPattern > Property[key.name=/^(?:safeStorage|Tray|Notification)$/]",
          message: OS_API_BAN_MESSAGE,
        },
      ],
    },
  },
  {
    files: ["src/platform/**/*.ts", "src/platform/**/*.js", "src/platform/**/*.mjs"],
    rules: {
      "no-restricted-imports": "off",
      "no-restricted-properties": "off",
      "no-restricted-syntax": "off",
    },
  },
);
