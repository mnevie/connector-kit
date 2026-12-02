import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { INGESTION_API_BASE_URL } from "@mnevie/ingestion-protocol";
import {
  DEFAULT_AUTH_BASE_URL,
  OAuthPkceTokenProvider,
  PersonalTokenProvider,
  type TokenProvider,
} from "../auth/index.js";
import {
  configureElectronUserDataPath,
  createDirectoryAppPaths,
  createElectronPlatformAdapters,
  createInMemoryLoginItemAdapter,
  createInMemorySecretStore,
  createNoopTrayAdapter,
  createNoopUpdaterAdapter,
  ensureAppDirectories,
  exitElectronApp,
  getPlatformInfo,
  isElectronRuntime,
  whenElectronReady,
  type AppPaths,
  type PlatformAdapters,
  type SecretStore,
  type SingleInstanceLockHandle,
  type StatusPopoverWindowFactory,
} from "../platform/index.js";
import {
  ConnectorLifecycleRuntime,
  type ConnectorLifecycleRuntimeOptions,
} from "../runtime/index.js";
import {
  createConnectorShell,
  type ConnectorShell,
} from "../shell/index.js";
import { EncryptedConnectorStore } from "../storage/index.js";

export interface ReferenceConnectorOptions {
  appName?: string;
  appId?: string;
  clientId?: string;
  clientVersion?: string;
  baseUrl?: string;
  authBaseUrl?: string;
  deviceKey?: string;
  userDataDir?: string;
  personalToken?: string;
  smokeMode?: boolean;
  useInMemorySecrets?: boolean;
  autoStart?: boolean;
  fetchImpl?: typeof fetch;
  acquireSingleInstanceLock?: (onSecondInstance: () => void) => SingleInstanceLockHandle;
  secretStore?: SecretStore;
  windowFactory?: StatusPopoverWindowFactory;
  policyPollIntervalMs?: number;
  drainIntervalMs?: number;
  heartbeatIntervalMs?: number;
  commandPollIntervalMs?: number;
  onSmokeEvent?: (event: Record<string, unknown>) => void;
  onProviderUnlink?: ConnectorLifecycleRuntimeOptions["onProviderUnlink"];
}

export interface ReferenceConnectorHandle {
  acquired: boolean;
  paths: AppPaths | null;
  shell: ConnectorShell | null;
  store: EncryptedConnectorStore | null;
  runtime: ConnectorLifecycleRuntime | null;
  tokenProvider: TokenProvider | null;
  secondInstanceCount: () => number;
  stop: () => Promise<void>;
}

export function parseReferenceConnectorArgs(
  argv: readonly string[],
): Partial<ReferenceConnectorOptions> {
  const parsed: Partial<ReferenceConnectorOptions> = {};
  for (const arg of argv) {
    if (arg.startsWith("--user-data-dir=")) {
      parsed.userDataDir = arg.slice("--user-data-dir=".length);
    } else if (arg.startsWith("--base-url=")) {
      parsed.baseUrl = arg.slice("--base-url=".length);
    } else if (arg.startsWith("--auth-base-url=")) {
      parsed.authBaseUrl = arg.slice("--auth-base-url=".length);
    } else if (arg.startsWith("--client-id=")) {
      parsed.clientId = arg.slice("--client-id=".length);
    } else if (arg.startsWith("--client-version=")) {
      parsed.clientVersion = arg.slice("--client-version=".length);
    } else if (arg.startsWith("--personal-token=")) {
      parsed.personalToken = arg.slice("--personal-token=".length);
    } else if (arg === "--smoke-mode") {
      parsed.smokeMode = true;
    } else if (arg === "--in-memory-secrets") {
      parsed.useInMemorySecrets = true;
    }
  }
  return parsed;
}

function createHeadlessAdapters(options: ReferenceConnectorOptions): PlatformAdapters {
  const baseDir = path.resolve(
    options.userDataDir ?? path.join(process.cwd(), ".data", "reference-connector"),
  );
  const paths = ensureAppDirectories(createDirectoryAppPaths(baseDir));
  const secretStore = options.secretStore ?? createInMemorySecretStore();
  return {
    info: getPlatformInfo(),
    paths,
    secretStore,
    tray: createNoopTrayAdapter(),
    loginItem: createInMemoryLoginItemAdapter(false),
    notifications: {
      isSupported: () => false,
      show: () => {},
    },
    permissions: {
      getSettingsUrl: () => null,
      openSettings: async () => false,
    },
    updater: createNoopUpdaterAdapter(),
    openExternalUrl: async () => {},
    acquireSingleInstanceLock:
      options.acquireSingleInstanceLock ??
      (() => ({
        acquired: true,
        release: () => {},
      })),
  };
}

function createNoopWindowFactory(): StatusPopoverWindowFactory {
  return {
    createPopoverWindow: () => ({
      isDestroyed: () => false,
      isVisible: () => false,
      show: () => {},
      focus: () => {},
      hide: () => {},
      close: () => {},
      loadHtml: async () => {},
    }),
    quitApp: () => {},
  };
}

export async function startReferenceConnector(
  options: ReferenceConnectorOptions = {},
): Promise<ReferenceConnectorHandle> {
  const appName = options.appName ?? "Mnevie Reference Connector";
  const appId = options.appId ?? "com.mnevie.reference-connector";
  const clientId = options.clientId ?? "mnevie-reference-connector";
  const clientVersion = options.clientVersion ?? "0.1.0";
  const baseUrl = options.baseUrl ?? INGESTION_API_BASE_URL;
  const authBaseUrl = options.authBaseUrl ?? DEFAULT_AUTH_BASE_URL;
  const deviceKey = options.deviceKey ?? "ref-device-1";

  const emitSmoke = (event: Record<string, unknown>): void => {
    if (options.onSmokeEvent) {
      options.onSmokeEvent(event);
    } else if (options.smokeMode) {
      console.log(JSON.stringify(event));
    }
  };

  const electronActive = isElectronRuntime();
  if (electronActive) {
    if (options.userDataDir) {
      configureElectronUserDataPath(options.userDataDir);
    }
    await whenElectronReady();
  }

  const adapters = electronActive
    ? createElectronPlatformAdapters({
        appSubdir: "reference-connector",
        userDataDir: options.userDataDir,
        clientVersion,
      })
    : createHeadlessAdapters(options);

  const secretStore =
    options.secretStore ??
    (options.useInMemorySecrets ? createInMemorySecretStore() : adapters.secretStore);

  let secondInstances = 0;
  let store: EncryptedConnectorStore | null = null;
  let runtime: ConnectorLifecycleRuntime | null = null;

  const lockAcquisition = options.acquireSingleInstanceLock ?? adapters.acquireSingleInstanceLock;

  const shell = createConnectorShell({
    appName,
    clientVersion,
    platformInfo: adapters.info,
    tray: adapters.tray,
    loginItem: adapters.loginItem,
    permissions: adapters.permissions,
    updater: adapters.updater,
    quitOnDuplicateInstance: electronActive,
    windowFactory: options.windowFactory ?? (electronActive ? undefined : createNoopWindowFactory()),
    acquireSingleInstanceLock: (onSecondInstance) =>
      lockAcquisition(() => {
        secondInstances += 1;
        emitSmoke({ event: "second_instance_focused", count: secondInstances });
        onSecondInstance();
      }),
    hooks: {
      getDiagnosticsSnapshot: () => {
        if (!runtime) {
          throw new Error("Runtime not initialized.");
        }
        return runtime.getDiagnosticsSnapshot(deviceKey);
      },
      onUnlink: async () => {
        if (runtime) {
          await runtime.executeWipe({ reason: "user_unlink", takeover: false });
        }
      },
    },
  });

  const lockResult = await shell.start();
  if (!lockResult.singleInstanceAcquired) {
    emitSmoke({ event: "duplicate_instance_rejected", acquired: false });
    shell.dispose();
    return {
      acquired: false,
      paths: adapters.paths,
      shell: null,
      store: null,
      runtime: null,
      tokenProvider: null,
      secondInstanceCount: () => secondInstances,
      stop: async () => {},
    };
  }

  fs.mkdirSync(path.dirname(adapters.paths.dbPath), { recursive: true, mode: 0o700 });
  store = await EncryptedConnectorStore.open({
    dbPath: adapters.paths.dbPath,
    secretStore,
  });

  const tokenProvider: TokenProvider = options.personalToken
    ? new PersonalTokenProvider({
        token: options.personalToken,
        secretStore,
        requireMneviePrefix: false,
      })
    : new OAuthPkceTokenProvider({
        clientId,
        clientVersion,
        deviceKey,
        deviceName: adapters.info.deviceName,
        authBaseUrl,
        resourceUrl: baseUrl,
        secretStore,
        fetchImpl: options.fetchImpl,
        openBrowser: async (authorizeUrl) => {
          await adapters.openExternalUrl(authorizeUrl);
        },
      });

  store.upsertInstallationMetadata({
    installationId: null,
    generation: 1,
    deviceKey,
    clientId,
    authState: options.personalToken ? "authenticated" : "signed_out",
  });

  runtime = new ConnectorLifecycleRuntime({
    appId,
    clientVersion,
    baseUrl,
    store,
    tokenProvider,
    updater: adapters.updater,
    shell,
    fetchImpl: options.fetchImpl,
    policyPollIntervalMs: options.policyPollIntervalMs,
    drainIntervalMs: options.drainIntervalMs,
    heartbeatIntervalMs: options.heartbeatIntervalMs,
    commandPollIntervalMs: options.commandPollIntervalMs,
    onProviderUnlink: options.onProviderUnlink,
  });

  if (options.autoStart !== false && (options.personalToken || (await tokenProvider.getStatus()) === "authenticated")) {
    await runtime.start();
  }

  emitSmoke({
    event: "connector_started",
    acquired: true,
    platform: adapters.info.platform,
    dbPath: adapters.paths.dbPath,
  });

  return {
    acquired: true,
    paths: adapters.paths,
    shell,
    store,
    runtime,
    tokenProvider,
    secondInstanceCount: () => secondInstances,
    stop: async () => {
      runtime?.stop();
      store?.close();
      shell.dispose();
    },
  };
}

async function runCliMain(): Promise<void> {
  const cliArgs = parseReferenceConnectorArgs(process.argv.slice(2));
  const handle = await startReferenceConnector({
    ...cliArgs,
    autoStart: Boolean(cliArgs.personalToken),
  });

  if (!handle.acquired) {
    exitElectronApp(0);
    return;
  }

  if (cliArgs.smokeMode) {
    const shutdown = async () => {
      await handle.stop();
      exitElectronApp(0);
    };

    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk: string) => {
      if (chunk.includes("quit")) {
        void shutdown();
      }
    });
    process.stdin.resume();

    setTimeout(() => {
      void shutdown();
    }, 15_000).unref?.();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void runCliMain().catch((err) => {
    console.error("Reference connector failed:", err);
    exitElectronApp(1);
  });
}
