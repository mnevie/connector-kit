export {
  MandatoryUpdateGate,
  isConnectorTooOldError,
  type MandatoryUpdateGateOptions,
  type MandatoryUpdateGateState,
} from "./update-gate.js";
export {
  filterEventForPolicy,
  filterEventsForPolicy,
  type BatchEventFilterResult,
  type EventFilterDecision,
  type EventFilterDropReason,
} from "./event-filter.js";
export {
  DEFAULT_POLICY_POLL_INTERVAL_MS,
  PolicySyncManager,
  type PolicySyncManagerOptions,
  type PolicySyncResult,
} from "./policy-sync.js";
export {
  DEFAULT_BASE_BACKOFF_MS,
  DEFAULT_DRAIN_INTERVAL_MS,
  DEFAULT_JITTER_RATIO,
  DEFAULT_MAX_BACKOFF_MS,
  SpoolDrainer,
  type DrainBlockedReason,
  type DrainResult,
  type SpoolDrainerOptions,
} from "./spool-drainer.js";
export {
  DEFAULT_HEARTBEAT_INTERVAL_MS,
  StatusHeartbeatLoop,
  mapShellStatusToInstallationStatus,
  type StatusHeartbeatLoopOptions,
} from "./heartbeat-loop.js";
export {
  CommandInboxPoller,
  DEFAULT_COMMAND_POLL_INTERVAL_MS,
  type CommandInboxPollerOptions,
  type ExecutedCommandRecord,
} from "./command-poller.js";
export {
  ErrorReactionHandler,
  type ErrorReactionHandlerOptions,
  type ErrorReactionResult,
} from "./error-handler.js";
export {
  ConnectorLifecycleRuntime,
  type ConnectorLifecycleRuntimeOptions,
  type EnqueueLifecycleEventResult,
} from "./lifecycle-runtime.js";
