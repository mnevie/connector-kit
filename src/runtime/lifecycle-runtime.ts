import { IngestionClient } from "@mnevie/ingestion-client";
import type {
  IngestEvent,
  InstallationPolicyResponse,
  InstallationStatusAckResponse,
} from "@mnevie/ingestion-protocol";
import type { TokenProvider } from "../auth/types.js";
import {
  buildSanitizedDiagnosticsSnapshot,
  sanitizeErrorCode,
  type SanitizedDiagnosticsSnapshot,
  type SanitizedErrorEntry,
  type SanitizedReceiptSummary,
} from "../diagnostics/sanitizer.js";
import type { UpdaterAdapter } from "../platform/types.js";
import type { ConnectorShell, ConnectorShellStatus } from "../shell/connector-shell.js";
import {
  DEFAULT_MAX_SPOOL_AGE_MS,
  DEFAULT_MAX_SPOOL_BYTES,
  type BoundedEnqueueResult,
  type EncryptedConnectorStore,
  type SpoolBoundsOptions,
} from "../storage/encrypted-db.js";
import {
  CommandInboxPoller,
  DEFAULT_COMMAND_POLL_INTERVAL_MS,
  type ExecutedCommandRecord,
} from "./command-poller.js";
import { ErrorReactionHandler } from "./error-handler.js";
import {
  filterEventForPolicy,
  type EventFilterDropReason,
} from "./event-filter.js";
import {
  DEFAULT_HEARTBEAT_INTERVAL_MS,
  StatusHeartbeatLoop,
} from "./heartbeat-loop.js";
import {
  createAbortError,
  isAbortError,
  isDatabaseClosedError,
} from "./runtime-errors.js";
import {
  DEFAULT_POLICY_POLL_INTERVAL_MS,
  PolicySyncManager,
  type PolicySyncResult,
} from "./policy-sync.js";
import {
  DEFAULT_BASE_BACKOFF_MS,
  DEFAULT_DRAIN_INTERVAL_MS,
  DEFAULT_JITTER_RATIO,
  DEFAULT_MAX_BACKOFF_MS,
  SpoolDrainer,
  type DrainResult,
} from "./spool-drainer.js";
import { MandatoryUpdateGate } from "./update-gate.js";

export interface ConnectorLifecycleRuntimeOptions {
  appId: string;
  clientVersion: string;
  baseUrl?: string;
  store: EncryptedConnectorStore;
  tokenProvider: TokenProvider;
  updater: UpdaterAdapter;
  shell?: ConnectorShell;
  fetchImpl?: typeof fetch;
  now?: () => number;
  random?: () => number;
  policyPollIntervalMs?: number;
  drainIntervalMs?: number;
  heartbeatIntervalMs?: number;
  commandPollIntervalMs?: number;
  maxSpoolAgeMs?: number;
  maxSpoolBytes?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterRatio?: number;
  onProviderUnlink?: (reason: string) => Promise<void> | void;
  onPauseCapture?: (reason: string) => Promise<void> | void;
  onResumeCapture?: () => Promise<void> | void;
  onConfigChanged?: (policy: InstallationPolicyResponse | null) => Promise<void> | void;
  onRequiresReconnect?: (params: { errorCode: string; reason: string }) => Promise<void> | void;
  onWiped?: (params: { reason: string; takeover: boolean }) => Promise<void> | void;
  onError?: (err: unknown) => void;
}

export type EnqueueLifecycleEventResult =
  | {
      accepted: true;
      attachmentsStripped: boolean;
      enqueueResult: BoundedEnqueueResult;
    }
  | {
      accepted: false;
      reason: EventFilterDropReason;
    };

function combineAbortSignals(a: AbortSignal, b: AbortSignal): AbortSignal {
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([a, b]);
  }
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  if (a.aborted || b.aborted) {
    controller.abort();
    return controller.signal;
  }
  a.addEventListener("abort", onAbort, { once: true });
  b.addEventListener("abort", onAbort, { once: true });
  return controller.signal;
}

async function raceWithAbortSignal<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    throw createAbortError();
  }
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        onAbort = () => reject(createAbortError());
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    if (onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

export class ConnectorLifecycleRuntime {
  readonly store: EncryptedConnectorStore;
  readonly tokenProvider: TokenProvider;
  readonly client: IngestionClient;
  readonly updateGate: MandatoryUpdateGate;
  readonly errorHandler: ErrorReactionHandler;
  readonly policySync: PolicySyncManager;
  readonly drainer: SpoolDrainer;
  readonly heartbeatLoop: StatusHeartbeatLoop;
  readonly commandPoller: CommandInboxPoller;

  private readonly options: ConnectorLifecycleRuntimeOptions;
  private readonly now: () => number;
  private readonly maxSpoolAgeMs: number;
  private readonly maxSpoolBytes: number;
  private readonly recentReceipts: SanitizedReceiptSummary[] = [];
  private readonly recentErrors: Array<{
    timestamp: string;
    error: unknown;
    httpStatus?: number;
  }> = [];

  private status: ConnectorShellStatus = "disconnected";
  private lastError: unknown = null;
  private stopped = false;
  private authPaused = false;
  private authPauseReason: string | null = null;
  private capturePaused = false;
  private capturePauseReason: "stop" | "capture_disabled" | null = null;
  private wiping = false;
  private wiped = false;
  private wipePromise: Promise<{ wiped: boolean; capturedToken: string | null }> | null = null;
  private abortController = new AbortController();

  constructor(options: ConnectorLifecycleRuntimeOptions) {
    this.options = options;
    this.store = options.store;
    this.tokenProvider = options.tokenProvider;
    this.now = options.now ?? (() => Date.now());
    this.maxSpoolAgeMs = options.maxSpoolAgeMs ?? DEFAULT_MAX_SPOOL_AGE_MS;
    this.maxSpoolBytes = options.maxSpoolBytes ?? DEFAULT_MAX_SPOOL_BYTES;

    this.client = new IngestionClient({
      baseUrl: options.baseUrl,
      clientVersion: options.clientVersion,
      getAccessToken: () => {
        if (this.isHalted()) {
          throw createAbortError("Connector runtime is halted.");
        }
        return options.tokenProvider.getAccessToken();
      },
      fetchImpl: this.createAbortableFetch(options.fetchImpl ?? fetch),
    });

    this.updateGate = new MandatoryUpdateGate({
      currentClientVersion: options.clientVersion,
      updater: options.updater,
      onStateChange: async (gateState) => {
        if (gateState.updateRequired && !this.isHalted()) {
          await this.updateStatusState("update_required", "connector_too_old", {
            requiredMinClientVersion: gateState.requiredMinClientVersion,
          });
        }
      },
    });

    this.errorHandler = new ErrorReactionHandler({
      tokenProvider: options.tokenProvider,
      updateGate: this.updateGate,
      now: this.now,
      isStopped: () => this.isHalted(),
      executeWipe: (params) => this.executeWipe(params),
      onRequiresReconnect: async ({ errorCode, reason }) => {
        if (this.isHalted()) {
          return;
        }
        this.authPaused = true;
        this.authPauseReason = reason;
        if (!this.wiped && !this.store.isClosed()) {
          try {
            const meta = this.store.getInstallationMetadata();
            if (meta) {
              this.store.upsertInstallationMetadata({
                ...meta,
                authState: "requires_reconnect",
              });
            }
          } catch {
            // Best-effort metadata update; spool remains preserved.
          }
        }
        await this.updateStatusState("requires_reconnect", errorCode);
        await options.onRequiresReconnect?.({ errorCode, reason });
      },
      onErrorRecorded: (entry) => {
        if (
          this.isHalted() &&
          (isAbortError(entry.error) || isDatabaseClosedError(entry.error))
        ) {
          return;
        }
        this.recordError(entry);
      },
    });

    this.policySync = new PolicySyncManager({
      store: this.store,
      client: this.client,
      updateGate: this.updateGate,
      errorHandler: this.errorHandler,
      pollIntervalMs: options.policyPollIntervalMs ?? DEFAULT_POLICY_POLL_INTERVAL_MS,
      isStopped: () => this.isHalted(),
      isPaused: () => this.authPaused || this.updateGate.isIngestionPaused(),
      onPolicyApplied: async (policy) => {
        if (this.isHalted()) {
          return;
        }
        if (!policy.captureEnabled) {
          this.capturePaused = true;
          this.capturePauseReason = "capture_disabled";
          await this.updateStatusState("paused", "capture_disabled");
          await options.onPauseCapture?.("capture_disabled");
        } else if (
          this.capturePaused &&
          this.capturePauseReason === "capture_disabled" &&
          !this.authPaused &&
          !this.updateGate.isIngestionPaused()
        ) {
          this.capturePaused = false;
          this.capturePauseReason = null;
          await this.updateStatusState("connected", null);
          await options.onResumeCapture?.();
        }
      },
      onError: (err) => {
        if (this.isHalted() && (isAbortError(err) || isDatabaseClosedError(err))) {
          return;
        }
        this.recordError({
          timestamp: new Date(this.now()).toISOString(),
          error: err,
        });
        options.onError?.(err);
      },
    });

    this.drainer = new SpoolDrainer({
      store: this.store,
      client: this.client,
      updateGate: this.updateGate,
      errorHandler: this.errorHandler,
      baseBackoffMs: options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS,
      maxBackoffMs: options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS,
      jitterRatio: options.jitterRatio ?? DEFAULT_JITTER_RATIO,
      drainIntervalMs: options.drainIntervalMs ?? DEFAULT_DRAIN_INTERVAL_MS,
      maxSpoolAgeMs: this.maxSpoolAgeMs,
      maxSpoolBytes: this.maxSpoolBytes,
      random: options.random,
      now: this.now,
      isStopped: () => this.isHalted(),
      isPaused: () => this.authPaused,
      onStatusHint: async (status, errorCode) => {
        if (!this.isHalted() && !this.authPaused && !this.updateGate.isIngestionPaused()) {
          if (this.capturePaused && status === "connected") {
            return;
          }
          await this.updateStatusState(status, errorCode ?? null);
        }
      },
      onReceipts: async (receipts) => {
        if (this.isHalted()) {
          return;
        }
        this.recentReceipts.push(...receipts);
        if (this.recentReceipts.length > 50) {
          this.recentReceipts.splice(0, this.recentReceipts.length - 50);
        }
        await this.syncShellQueueCounters();
      },
      onError: (err) => {
        if (this.isHalted() && (isAbortError(err) || isDatabaseClosedError(err))) {
          return;
        }
        this.recordError({
          timestamp: new Date(this.now()).toISOString(),
          error: err,
        });
        options.onError?.(err);
      },
    });

    this.heartbeatLoop = new StatusHeartbeatLoop({
      store: this.store,
      client: this.client,
      clientVersion: options.clientVersion,
      errorHandler: this.errorHandler,
      shell: options.shell,
      heartbeatIntervalMs: options.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS,
      maxSpoolAgeMs: this.maxSpoolAgeMs,
      maxSpoolBytes: this.maxSpoolBytes,
      now: this.now,
      getStatus: () => this.status,
      getLastError: () => this.lastError,
      isStopped: () => this.isHalted(),
      onAck: async () => {
        if (
          this.authPaused &&
          !this.isHalted() &&
          this.authPauseReason !== "scope_missing"
        ) {
          await this.resumeAfterReconnect();
        }
      },
      onError: (err) => {
        if (this.isHalted() && (isAbortError(err) || isDatabaseClosedError(err))) {
          return;
        }
        this.recordError({
          timestamp: new Date(this.now()).toISOString(),
          error: err,
        });
        options.onError?.(err);
      },
    });

    this.commandPoller = new CommandInboxPoller({
      baseUrl: options.baseUrl,
      clientVersion: options.clientVersion,
      fetchImpl: options.fetchImpl,
      client: this.client,
      getActiveToken: async () => {
        try {
          if (typeof options.tokenProvider.peekStoredAccessToken === "function") {
            return await options.tokenProvider.peekStoredAccessToken();
          }
          return await options.tokenProvider.getAccessToken();
        } catch {
          return null;
        }
      },
      policySync: this.policySync,
      executeWipe: (params) => this.executeWipe(params),
      onPauseCapture: async (reason) => {
        if (this.isHalted()) {
          return;
        }
        this.capturePaused = true;
        this.capturePauseReason = reason === "capture_disabled" ? "capture_disabled" : "stop";
        await this.updateStatusState("paused", reason);
        await options.onPauseCapture?.(reason);
      },
      onConfigChanged: async (policy) => {
        if (this.isHalted()) {
          return;
        }
        await options.onConfigChanged?.(policy);
      },
      errorHandler: this.errorHandler,
      pollIntervalMs: options.commandPollIntervalMs ?? DEFAULT_COMMAND_POLL_INTERVAL_MS,
      isStopped: () => this.isHalted(),
      onError: (err) => {
        if (this.isHalted() && (isAbortError(err) || isDatabaseClosedError(err))) {
          return;
        }
        this.recordError({
          timestamp: new Date(this.now()).toISOString(),
          error: err,
        });
        options.onError?.(err);
      },
    });
  }

  private createAbortableFetch(baseFetch: typeof fetch): typeof fetch {
    return async (input, init) => {
      const runtimeSignal = this.abortController.signal;
      if (runtimeSignal.aborted) {
        throw createAbortError();
      }
      const combinedSignal = init?.signal
        ? combineAbortSignals(init.signal, runtimeSignal)
        : runtimeSignal;
      const fetchPromise = baseFetch(input, { ...init, signal: combinedSignal });
      fetchPromise.catch(() => {});
      return await raceWithAbortSignal(fetchPromise, runtimeSignal);
    };
  }

  private isHalted(): boolean {
    return this.stopped || this.wiping || this.wiped || this.abortController.signal.aborted;
  }

  private recordError(entry: {
    timestamp: string;
    error: unknown;
    httpStatus?: number;
  }): void {
    this.lastError = entry.error;
    this.recentErrors.push(entry);
    if (this.recentErrors.length > 50) {
      this.recentErrors.splice(0, this.recentErrors.length - 50);
    }
  }

  private async updateStatusState(
    status: ConnectorShellStatus,
    error: unknown,
    extraShell?: { requiredMinClientVersion?: string | null },
  ): Promise<void> {
    this.status = status;
    this.lastError = error;
    if (this.options.shell) {
      let queuedEvents = 0;
      let queueAgeSec = 0;
      if (!this.wiping && !this.wiped && !this.store.isClosed()) {
        try {
          const metrics = this.store.getSpoolMetrics(this.now());
          queuedEvents = metrics.count;
          queueAgeSec = metrics.queueAgeSec;
        } catch {
          queuedEvents = 0;
          queueAgeSec = 0;
        }
      }
      await this.options.shell.setState({
        status,
        statusDetail:
          status === "takeover_displaced"
            ? "Active on another computer"
            : error !== null && error !== undefined
              ? sanitizeErrorCode(error)
              : undefined,
        queuedEvents,
        queueAgeSec,
        ...(extraShell ?? {}),
      });
    }
  }

  private async syncShellQueueCounters(): Promise<void> {
    if (!this.options.shell || this.wiping || this.wiped || this.store.isClosed()) {
      return;
    }
    try {
      const metrics = this.store.getSpoolMetrics(this.now());
      await this.options.shell.setState({
        queuedEvents: metrics.count,
        queueAgeSec: metrics.queueAgeSec,
      });
    } catch {
      // Ignore if store closed/wiped concurrently.
    }
  }

  getStatus(): ConnectorShellStatus {
    return this.status;
  }

  isWiped(): boolean {
    return this.wiped;
  }

  isAuthPaused(): boolean {
    return this.authPaused;
  }

  isCapturePaused(): boolean {
    return this.capturePaused;
  }

  async start(): Promise<void> {
    if (this.wiping || this.wiped) {
      throw new Error("Cannot start a wiped installation.");
    }
    this.stopped = false;
    this.authPaused = false;
    this.authPauseReason = null;
    this.abortController = new AbortController();

    await this.updateStatusState("connected", null);

    try {
      await this.syncPolicyNow();
    } catch (err) {
      this.recordError({ timestamp: new Date(this.now()).toISOString(), error: err });
      this.options.onError?.(err);
    }

    if (!this.isHalted()) {
      this.policySync.start();
      this.drainer.start();
      this.heartbeatLoop.start();
      this.commandPoller.start();
    }
  }

  stop(): void {
    this.stopped = true;
    this.abortController.abort();
    this.policySync.stop();
    this.drainer.stop();
    this.heartbeatLoop.stop();
    this.commandPoller.stop();
  }

  async resumeAfterReconnect(): Promise<void> {
    if (this.wiping || this.wiped) {
      throw new Error("Cannot resume a wiped installation.");
    }
    this.authPaused = false;
    this.authPauseReason = null;
    const restoredStatus: ConnectorShellStatus = this.updateGate.isIngestionPaused()
      ? "update_required"
      : this.capturePaused
        ? "paused"
        : "connected";
    const restoredError =
      restoredStatus === "update_required"
        ? "connector_too_old"
        : restoredStatus === "paused"
          ? this.capturePauseReason
          : null;
    await this.updateStatusState(restoredStatus, restoredError);
    if (this.isHalted() || this.store.isClosed()) {
      return;
    }
    try {
      const meta = this.store.getInstallationMetadata();
      if (meta) {
        this.store.upsertInstallationMetadata({
          ...meta,
          authState: "authenticated",
        });
      }
    } catch {
      // Ignore metadata error if uninitialized.
    }
    if (!this.isHalted() && !this.updateGate.isIngestionPaused()) {
      await this.drainNow();
    }
  }

  enqueueEvent(
    event: IngestEvent,
    bounds?: SpoolBoundsOptions,
  ): EnqueueLifecycleEventResult {
    const policy = this.policySync.getCachedPolicy();
    let effectiveEvent = event;
    let attachmentsStripped = false;

    if (policy) {
      const decision = filterEventForPolicy(event, policy);
      if (decision.action === "drop") {
        return { accepted: false, reason: decision.reason };
      }
      effectiveEvent = decision.event;
      attachmentsStripped = decision.attachmentsStripped;
    }

    const enqueueResult = this.store.enqueueSpoolEventBounded(
      {
        sourceEventId: effectiveEvent.sourceEventId,
        kind: effectiveEvent.kind,
        payloadJson: JSON.stringify(effectiveEvent),
        enqueuedAtMs: bounds?.nowMs ?? this.now(),
      },
      {
        maxAgeMs: bounds?.maxAgeMs ?? this.maxSpoolAgeMs,
        maxBytes: bounds?.maxBytes ?? this.maxSpoolBytes,
        nowMs: bounds?.nowMs ?? this.now(),
      },
    );

    return {
      accepted: true,
      attachmentsStripped,
      enqueueResult,
    };
  }

  async syncPolicyNow(): Promise<PolicySyncResult> {
    return await this.policySync.syncNow();
  }

  async drainNow(): Promise<DrainResult> {
    return await this.drainer.drainOnce();
  }

  async sendHeartbeatNow(): Promise<InstallationStatusAckResponse | null> {
    return await this.heartbeatLoop.sendHeartbeatNow();
  }

  async pollCommandsNow(): Promise<ExecutedCommandRecord[]> {
    return await this.commandPoller.pollOnce();
  }

  async executeWipe(params: {
    reason: string;
    takeover: boolean;
    captureToken?: boolean;
  }): Promise<{ wiped: boolean; capturedToken: string | null }> {
    if (this.wipePromise) {
      return await this.wipePromise;
    }

    this.wiping = true;
    this.stop();
    this.tokenProvider.abortPendingRefresh?.();

    const task = (async () => {
      await Promise.resolve();

      let capturedToken: string | null = null;
      const shouldCaptureToken =
        params.captureToken ??
        (params.reason === "purge" ||
          params.reason === "disconnect" ||
          params.reason === "takeover");
      if (shouldCaptureToken) {
        try {
          if (typeof this.tokenProvider.peekStoredAccessToken === "function") {
            capturedToken = await this.tokenProvider.peekStoredAccessToken();
          } else {
            capturedToken = await this.tokenProvider.getAccessToken();
          }
        } catch {
          capturedToken = null;
        }
      }

      await this.tokenProvider.clearCredentials().catch(() => {});

      try {
        await this.options.onProviderUnlink?.(params.reason);
      } catch (err) {
        this.recordError({ timestamp: new Date(this.now()).toISOString(), error: err });
        this.options.onError?.(err);
      }

      await this.store.wipeLocalState();

      this.wiped = true;
      this.wiping = false;
      await this.updateStatusState(
        params.takeover ? "takeover_displaced" : "disconnected",
        params.reason,
      );
      await this.options.onWiped?.(params);

      return { wiped: true, capturedToken };
    })();

    this.wipePromise = task;
    return await task;
  }

  getDiagnosticsSnapshot(deviceId?: string | null): SanitizedDiagnosticsSnapshot {
    let installationId: string | null = null;
    let generation = 1;
    let counters = {
      queuedEvents: 0,
      quarantinedEvents: 0,
      uploadedEvents: 0,
      failedBatches: 0,
      queueAgeSec: 0,
      queueOverflow: false,
      unrecoverableGap: false,
    };

    if (!this.wiping && !this.wiped && !this.store.isClosed()) {
      try {
        const meta = this.store.getInstallationMetadata();
        const policy = this.store.getPolicyCache()?.policy;
        installationId = meta?.installationId ?? policy?.installationId ?? null;
        generation = meta?.generation ?? policy?.generation ?? 1;
        const metrics = this.store.getSpoolMetrics(this.now());
        counters = {
          queuedEvents: metrics.count,
          quarantinedEvents: metrics.quarantinedCount,
          uploadedEvents: metrics.uploadedEventsCount,
          failedBatches: metrics.failedBatchesCount,
          queueAgeSec: metrics.queueAgeSec,
          queueOverflow: metrics.queueOverflow,
          unrecoverableGap: metrics.unrecoverableGap,
        };
      } catch {
        // Store closed/wiped; fall back to zero counters.
      }
    }

    const sanitizedErrors: Array<{
      timestamp: string;
      error: unknown;
      httpStatus?: number;
    }> = this.recentErrors.map((e) => ({ ...e }));

    return buildSanitizedDiagnosticsSnapshot({
      appId: this.options.appId,
      clientVersion: this.options.clientVersion,
      installationId,
      deviceId: deviceId ?? null,
      generation,
      status: this.status,
      error: this.lastError,
      counters,
      recentReceipts: this.recentReceipts,
      recentErrors: sanitizedErrors,
      generatedAt: new Date(this.now()).toISOString(),
    });
  }
}

export type { SanitizedErrorEntry };
