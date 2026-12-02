import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type {
  ConversationUpsertedEvent,
  InstallationPolicyResponse,
  MessageCreatedEvent,
  ReactionSetEvent,
} from "@mnevie/ingestion-protocol";
import {
  MandatoryUpdateGate,
  PolicySyncManager,
  createInMemorySecretStore,
  createNoopUpdaterAdapter,
  filterEventForPolicy,
  filterEventsForPolicy,
  openEncryptedDatabase,
} from "../src/index.js";

function makePolicy(overrides: Partial<InstallationPolicyResponse> = {}): InstallationPolicyResponse {
  return {
    installationId: "inst_policy_1",
    provider: "whatsapp",
    captureEnabled: true,
    generation: 1,
    minClientVersion: "0.1.0",
    syncFrom: "2026-01-01T00:00:00.000Z",
    lateArrivalThresholdSec: 21600,
    filterMode: "opt_out",
    excludedConversationIds: ["chat_excluded"],
    attachmentsEnabledConversationIds: ["chat_media_yes"],
    limits: {
      maxEventsPerBatch: 100,
      maxBatchBytes: 1_048_576,
      maxRequestsPerMinute: 60,
      maxAttachmentBytes: 26_214_400,
    },
    ...overrides,
  };
}

describe("PolicySyncManager (ETag / 304) & local excluded-chat pre-filter (D13 / T09 / D15)", () => {
  it("strips excluded message bodies/reactions locally while allowing metadata-only conversation.upserted", () => {
    const policy = makePolicy();

    const excludedMessage: MessageCreatedEvent = {
      sourceEventId: "evt_msg_excl",
      kind: "message.created",
      occurredAt: "2026-02-01T10:00:00.000Z",
      mode: "live",
      conversation: { externalId: "chat_excluded", type: "group", title: "Family" },
      direction: "inbound",
      sender: {
        externalId: "s_1",
        identifiers: [{ type: "phone_e164", value: "+15550002001" }],
      },
      message: { transport: "whatsapp", contentType: "text", text: "never upload me" },
    };
    expect(filterEventForPolicy(excludedMessage, policy)).toEqual({
      action: "drop",
      reason: "conversation_excluded",
    });

    const excludedReaction: ReactionSetEvent = {
      sourceEventId: "evt_react_excl",
      kind: "reaction.set",
      occurredAt: "2026-02-01T10:01:00.000Z",
      mode: "live",
      conversation: { externalId: "chat_excluded", type: "group" },
      targetSourceEventId: "evt_msg_excl",
      transport: "whatsapp",
      actor: {
        externalId: "s_1",
        identifiers: [{ type: "phone_e164", value: "+15550002001" }],
      },
      emoji: "👍",
      action: "add",
    };
    expect(filterEventForPolicy(excludedReaction, policy)).toEqual({
      action: "drop",
      reason: "conversation_excluded",
    });

    const excludedConvUpsert: ConversationUpsertedEvent = {
      sourceEventId: "evt_conv_excl",
      kind: "conversation.upserted",
      occurredAt: "2026-02-01T10:02:00.000Z",
      mode: "live",
      conversation: { externalId: "chat_excluded", type: "group", title: "Family" },
      excluded: false,
      rosterComplete: true,
      members: [
        {
          externalId: "m_1",
          displayName: "Member",
          identifiers: [{ type: "phone_e164", value: "+15550002002" }],
        },
      ],
      membersAdded: [
        {
          externalId: "m_2",
          identifiers: [{ type: "phone_e164", value: "+15550002003" }],
        },
      ],
      membersRemoved: ["m_0"],
    };
    const convDecision = filterEventForPolicy(excludedConvUpsert, policy);
    expect(convDecision.action).toBe("allow");
    if (convDecision.action === "allow" && convDecision.event.kind === "conversation.upserted") {
      expect(convDecision.event.excluded).toBe(true);
      expect(convDecision.event.conversation.title).toBe("Family");
      expect(convDecision.event.members).toBeUndefined();
      expect(convDecision.event.membersAdded).toBeUndefined();
      expect(convDecision.event.membersRemoved).toBeUndefined();
      expect(convDecision.event.rosterComplete).toBeUndefined();
    }

    // Before syncFrom cutoff
    const oldMsg: MessageCreatedEvent = {
      ...excludedMessage,
      sourceEventId: "evt_old",
      occurredAt: "2025-12-31T23:59:59.000Z",
      conversation: { externalId: "chat_ok", type: "direct" },
    };
    expect(filterEventForPolicy(oldMsg, policy)).toEqual({
      action: "drop",
      reason: "before_sync_from",
    });

    // D15: Attachments stripped on chats without per-chat attachment opt-in; preserved when enabled.
    const msgWithAtt = (chatId: string): MessageCreatedEvent => ({
      ...excludedMessage,
      sourceEventId: `evt_${chatId}`,
      conversation: { externalId: chatId, type: "direct" },
      message: {
        transport: "whatsapp",
        contentType: "image",
        text: "photo",
        attachments: [
          {
            kind: "image",
            uploaded: true,
            mediaRef: "media_123",
            mimeType: "image/jpeg",
            fileName: "pic.jpg",
            sizeBytes: 1234,
            sha256: "a".repeat(64),
          },
        ],
      },
    });
    const stripped = filterEventForPolicy(msgWithAtt("chat_ok"), policy);
    expect(stripped.action).toBe("allow");
    if (stripped.action === "allow" && stripped.event.kind === "message.created") {
      expect(stripped.attachmentsStripped).toBe(true);
      expect(stripped.event.message.attachments?.[0]).toEqual({
        kind: "image",
        uploaded: false,
        mimeType: "image/jpeg",
        fileName: "pic.jpg",
        sizeBytes: 1234,
        sha256: "a".repeat(64),
      });
    }

    const kept = filterEventForPolicy(msgWithAtt("chat_media_yes"), policy);
    expect(kept.action).toBe("allow");
    if (kept.action === "allow" && kept.event.kind === "message.created") {
      expect(kept.attachmentsStripped).toBe(false);
      expect(kept.event.message.attachments?.[0]?.uploaded).toBe(true);
      expect(kept.event.message.attachments?.[0]?.mediaRef).toBe("media_123");
    }

    // Batch filter with captureEnabled: false drops everything.
    const disabledRes = filterEventsForPolicy([excludedConvUpsert, msgWithAtt("chat_media_yes")], {
      ...policy,
      captureEnabled: false,
    });
    expect(disabledRes.accepted).toHaveLength(0);
    expect(disabledRes.dropped.every((d) => d.reason === "capture_disabled")).toBe(true);

    // opt_in mode still allows conversation.upserted discovery (server filters authoritative inclusion).
    const optInUpsert = filterEventForPolicy(
      { ...excludedConvUpsert, conversation: { externalId: "chat_new", type: "group", title: "New" } },
      { ...policy, filterMode: "opt_in", excludedConversationIds: [] },
    );
    expect(optInUpsert.action).toBe("allow");

    // conversation.upserted carrying excluded: true MUST still strip members/roster even when
    // its externalId is not yet listed in policy.excludedConversationIds.
    const selfExcludedConvUpsert: ConversationUpsertedEvent = {
      ...excludedConvUpsert,
      sourceEventId: "evt_conv_self_excl",
      conversation: { externalId: "chat_local_excluded", type: "group", title: "Local Excluded" },
      excluded: true,
    };
    const selfExclDecision = filterEventForPolicy(selfExcludedConvUpsert, policy);
    expect(selfExclDecision.action).toBe("allow");
    if (
      selfExclDecision.action === "allow" &&
      selfExclDecision.event.kind === "conversation.upserted"
    ) {
      expect(selfExclDecision.event.excluded).toBe(true);
      expect(selfExclDecision.event.conversation.title).toBe("Local Excluded");
      expect(selfExclDecision.event.members).toBeUndefined();
      expect(selfExclDecision.event.membersAdded).toBeUndefined();
      expect(selfExclDecision.event.membersRemoved).toBeUndefined();
      expect(selfExclDecision.event.rosterComplete).toBeUndefined();
    }
  });

  it("polls GET /v1/connector/installation with If-None-Match, keeps cached policy on 304, and enforces minClientVersion", async () => {
    const tempDir = fs.mkdtempSync(path.join(tmpdir(), "mnevie-policy-sync-"));
    try {
      const store = await openEncryptedDatabase({
        dbPath: path.join(tempDir, "policy.db"),
        secretStore: createInMemorySecretStore(),
      });
      const updateGate = new MandatoryUpdateGate({
        currentClientVersion: "0.1.0",
        updater: createNoopUpdaterAdapter(),
      });

      const seenIfNoneMatch: Array<string | undefined> = [];
      let etag = '"pol-v1"';
      let minClientVersion = "0.1.0";

      const syncManager = new PolicySyncManager({
        store,
        updateGate,
        client: {
          async getInstallation(options) {
            seenIfNoneMatch.push(options?.ifNoneMatch);
            if (options?.ifNoneMatch === etag) {
              return { notModified: true, etag };
            }
            return {
              notModified: false,
              etag,
              policy: makePolicy({ minClientVersion }),
            };
          },
        },
      });

      const first = await syncManager.syncNow();
      expect(first.notModified).toBe(false);
      expect(first.etag).toBe('"pol-v1"');
      expect(store.getPolicyCache()?.etag).toBe('"pol-v1"');

      const second = await syncManager.syncNow();
      expect(second.notModified).toBe(true);
      expect(second.policy?.installationId).toBe("inst_policy_1");
      expect(seenIfNoneMatch).toEqual([undefined, '"pol-v1"']);

      // Bump minClientVersion and ETag -> triggers MandatoryUpdateGate.
      etag = '"pol-v2"';
      minClientVersion = "0.2.0";
      const third = await syncManager.syncNow();
      expect(third.notModified).toBe(false);
      expect(updateGate.isIngestionPaused()).toBe(true);
      expect(updateGate.getState().requiredMinClientVersion).toBe("0.2.0");

      store.close();
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
