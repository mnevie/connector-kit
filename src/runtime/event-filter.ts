import {
  IngestEventUnionSchema,
  type ConversationUpsertedEvent,
  type IngestEvent,
  type InstallationPolicyResponse,
  type MessageAttachment,
} from "@mnevie/ingestion-protocol";
import { isConversationAttachmentsEnabled } from "../media/media-upload-helper.js";

export type EventFilterDropReason =
  | "capture_disabled"
  | "before_sync_from"
  | "conversation_excluded";

export type EventFilterDecision =
  | {
      action: "allow";
      event: IngestEvent;
      attachmentsStripped: boolean;
    }
  | {
      action: "drop";
      reason: EventFilterDropReason;
    };

export interface BatchEventFilterResult {
  accepted: IngestEvent[];
  dropped: Array<{ sourceEventId: string; reason: EventFilterDropReason }>;
  attachmentsStrippedCount: number;
}

function stripAttachmentToPlaceholder(att: MessageAttachment): MessageAttachment {
  return {
    kind: att.kind,
    uploaded: false,
    ...(att.mimeType ? { mimeType: att.mimeType } : {}),
    ...(att.fileName ? { fileName: att.fileName } : {}),
    ...(att.sizeBytes !== undefined ? { sizeBytes: att.sizeBytes } : {}),
    ...(att.sha256 ? { sha256: att.sha256 } : {}),
  };
}

function isBeforeSyncFrom(occurredAt: string, syncFrom: string | null): boolean {
  if (!syncFrom) {
    return false;
  }
  const occurredMs = Date.parse(occurredAt);
  const syncFromMs = Date.parse(syncFrom);
  if (!Number.isFinite(occurredMs) || !Number.isFinite(syncFromMs)) {
    return false;
  }
  return occurredMs < syncFromMs;
}

/**
 * Local policy pre-filter enforcing ADR-005 D13, T09, and D15 before spooling/uploading:
 * - Drops all capture events when captureEnabled is false.
 * - Drops excluded-chat message/reaction bodies locally; converts excluded conversation.upserted
 *   into metadata-only `{ externalId, type, title?, excluded: true }` (no members or roster).
 * - Drops message/reaction events older than policy.syncFrom.
 * - Strips attachment upload fields when per-chat attachments are disabled (D15).
 */
export function filterEventForPolicy(
  event: IngestEvent,
  policy: InstallationPolicyResponse,
): EventFilterDecision {
  if (!policy.captureEnabled) {
    return { action: "drop", reason: "capture_disabled" };
  }

  const conversationExternalId =
    "conversation" in event ? event.conversation.externalId : null;
  const isPolicyExcluded =
    conversationExternalId !== null &&
    policy.excludedConversationIds.includes(conversationExternalId);
  const isEventMarkedExcluded =
    event.kind === "conversation.upserted" && event.excluded === true;

  if (isPolicyExcluded || isEventMarkedExcluded) {
    if (event.kind === "conversation.upserted") {
      const metadataOnly: ConversationUpsertedEvent = {
        sourceEventId: event.sourceEventId,
        kind: "conversation.upserted",
        occurredAt: event.occurredAt,
        mode: event.mode,
        conversation: {
          externalId: event.conversation.externalId,
          type: event.conversation.type,
          ...(event.conversation.title ? { title: event.conversation.title } : {}),
        },
        excluded: true,
      };
      return {
        action: "allow",
        event: IngestEventUnionSchema.parse(metadataOnly),
        attachmentsStripped: false,
      };
    }
    return { action: "drop", reason: "conversation_excluded" };
  }

  if (
    (event.kind === "message.created" ||
      event.kind === "message.edited" ||
      event.kind === "message.deleted" ||
      event.kind === "reaction.set") &&
    isBeforeSyncFrom(event.occurredAt, policy.syncFrom)
  ) {
    return { action: "drop", reason: "before_sync_from" };
  }

  if (
    (event.kind === "message.created" || event.kind === "message.edited") &&
    event.message.attachments &&
    event.message.attachments.length > 0 &&
    !isConversationAttachmentsEnabled(policy, event.conversation.externalId)
  ) {
    const hasUploadedAttachment = event.message.attachments.some(
      (att) => att.uploaded || att.mediaRef !== undefined,
    );
    const sanitizedAttachments = event.message.attachments.map(stripAttachmentToPlaceholder);
    const sanitizedEvent: IngestEvent =
      event.kind === "message.created"
        ? {
            ...event,
            message: {
              ...event.message,
              attachments: sanitizedAttachments,
            },
          }
        : {
            ...event,
            message: {
              ...event.message,
              attachments: sanitizedAttachments,
            },
          };
    return {
      action: "allow",
      event: IngestEventUnionSchema.parse(sanitizedEvent),
      attachmentsStripped: hasUploadedAttachment,
    };
  }

  return {
    action: "allow",
    event,
    attachmentsStripped: false,
  };
}

export function filterEventsForPolicy(
  events: readonly IngestEvent[],
  policy: InstallationPolicyResponse,
): BatchEventFilterResult {
  const accepted: IngestEvent[] = [];
  const dropped: Array<{ sourceEventId: string; reason: EventFilterDropReason }> = [];
  let attachmentsStrippedCount = 0;

  for (const event of events) {
    const decision = filterEventForPolicy(event, policy);
    if (decision.action === "allow") {
      accepted.push(decision.event);
      if (decision.attachmentsStripped) {
        attachmentsStrippedCount += 1;
      }
    } else {
      dropped.push({
        sourceEventId: event.sourceEventId,
        reason: decision.reason,
      });
    }
  }

  return { accepted, dropped, attachmentsStrippedCount };
}
