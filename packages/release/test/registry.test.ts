import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fixedClock, sha256Hex } from "@cdas/core";
import { DurableReleaseJournal } from "../src/journal.js";
import {
  DecisionRegistry,
  ChallengeReplayError,
  ChallengeExpiredError,
} from "../src/registry.js";
import { DecisionChallenge, DecisionReceipt } from "../src/schemas.js";

describe("Stage 14 Trusted Decision Registry & Anti-Replay", () => {
  let tempDir: string;
  let journal: DurableReleaseJournal;
  let registry: DecisionRegistry;
  const testClock = fixedClock("2026-10-20T12:00:00.000Z");

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-reg-test-"));
    journal = new DurableReleaseJournal(tempDir, testClock);
    registry = new DecisionRegistry(journal, testClock);
  });

  afterEach(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  const sampleChallenge: DecisionChallenge = {
    schema: "cdas.decision_challenge.v1",
    challenge_id: "CHAL-001",
    candidate_id: "CAND-001",
    source_snapshot_digest: "a".repeat(64),
    stage13_receipt_id: "REC-13",
    stage13_receipt_digest: "b".repeat(64),
    artifact_digest: "9".repeat(64),
    config_digest: "8".repeat(64),
    policy_digest: "c".repeat(64),
    target_environment: "PRODUCTION",
    nonce: "d".repeat(64),
    created_at: "2026-10-20T12:00:00.000Z",
    expires_at: "2026-10-20T12:15:00.000Z",
    review_display_hash: "e".repeat(64),
  };

  it("registers and retrieves an active challenge", () => {
    const reg = registry.registerChallenge(sampleChallenge);
    expect(reg.challenge_id).toBe("CHAL-001");

    const retrieved = registry.getChallenge("CHAL-001");
    expect(retrieved.nonce).toBe("d".repeat(64));
  });

  it("claims challenge nonce atomically and prevents replay", () => {
    registry.registerChallenge(sampleChallenge);

    // First claim succeeds
    const claimed = registry.claimChallengeNonce("CHAL-001", sampleChallenge.nonce);
    expect(claimed.challenge_id).toBe("CHAL-001");
    expect(registry.isNonceConsumed(sampleChallenge.nonce)).toBe(true);

    // Second claim fails with ChallengeReplayError
    expect(() =>
      registry.claimChallengeNonce("CHAL-001", sampleChallenge.nonce)
    ).toThrow(ChallengeReplayError);
  });

  it("rejects expired challenge (ChallengeExpiredError)", () => {
    const expiredChallenge: DecisionChallenge = {
      ...sampleChallenge,
      challenge_id: "CHAL-EXPIRED",
      nonce: "1".repeat(64),
      expires_at: "2020-01-01T00:00:00.000Z", // in the past
    };
    registry.registerChallenge(expiredChallenge);

    expect(() => registry.getChallenge("CHAL-EXPIRED")).toThrow(
      ChallengeExpiredError
    );
    expect(() =>
      registry.claimChallengeNonce("CHAL-EXPIRED", expiredChallenge.nonce)
    ).toThrow(ChallengeExpiredError);
  });

  it("commits decision receipt and tracks journal sequence", () => {
    registry.registerChallenge(sampleChallenge);
    registry.claimChallengeNonce("CHAL-001", sampleChallenge.nonce);

    const receipt: DecisionReceipt = {
      schema: "cdas.decision_receipt.v1",
      receipt_id: "REC-001",
      created_at: "2026-10-20T12:05:00.000Z",
      expires_at: "2026-10-21T12:05:00.000Z",
      candidate: {
        candidate_id: "CAND-001",
        codebase_id: "codebase-1",
        source_mode: "GIT",
        source_snapshot_digest: "a".repeat(64),
        manifest_digest: sha256Hex("manifest-1"),
        git_commit: "0".repeat(40),
        config_digest: sha256Hex("config-1"),
        stage13_receipt_id: "REC-13",
        stage13_receipt_digest: "b".repeat(64),
        artifact_digest: sha256Hex("artifact-1"),
        target_environment: "PRODUCTION",
        release_scope: "REPO",
      },
      evaluation_summary: {
        stage13_receipt_digest: "b".repeat(64),
        hard_gate_pass: true,
        gates_evaluated: ["CONSTRAINTS", "CYCLES"],
        waivers_applied: [],
        waivers_digest: sha256Hex("waivers-1"),
        policy_id: "POL-1",
        policy_version: 1,
        policy_digest: "c".repeat(64),
      },
      decision: {
        value: "AUTHORIZED",
        justification: "All hard gates passed cleanly",
        reviewer_id: "rev-1",
        public_key_id: "KEY-1",
        challenge_id: "CHAL-001",
        nonce: sampleChallenge.nonce,
        signed_payload_digest: sha256Hex("payload-1"),
        signature_b64: "dummysig",
      },
      lifecycle: {
        status: "ACTIVE",
        registered_at: "2026-10-20T12:05:00.000Z",
        journal_seq: 1,
        journal_entry_hash: sha256Hex("journal-1"),
      },
    };

    const committed = registry.commitDecisionReceipt(receipt);
    expect(committed.lifecycle.journal_seq).toBeGreaterThan(0);
    expect(registry.getReceipt("REC-001")?.receipt_id).toBe("REC-001");
    expect(registry.getReceiptForCandidate("CAND-001")?.receipt_id).toBe("REC-001");
  });

  it("revokes an active decision receipt", () => {
    registry.registerChallenge(sampleChallenge);
    registry.claimChallengeNonce("CHAL-001", sampleChallenge.nonce);

    const receipt: DecisionReceipt = {
      schema: "cdas.decision_receipt.v1",
      receipt_id: "REC-REVOKE-ME",
      created_at: "2026-10-20T12:05:00.000Z",
      expires_at: "2026-10-21T12:05:00.000Z",
      candidate: {
        candidate_id: "CAND-002",
        codebase_id: "codebase-1",
        source_mode: "LOCAL_SNAPSHOT",
        source_snapshot_digest: "a".repeat(64),
        manifest_digest: sha256Hex("manifest-2"),
        git_commit: null,
        config_digest: sha256Hex("config-2"),
        stage13_receipt_id: "REC-13",
        stage13_receipt_digest: "b".repeat(64),
        artifact_digest: sha256Hex("artifact-2"),
        target_environment: "PRODUCTION",
        release_scope: "REPO",
      },
      evaluation_summary: {
        stage13_receipt_digest: "b".repeat(64),
        hard_gate_pass: true,
        gates_evaluated: ["CONSTRAINTS"],
        waivers_applied: [],
        waivers_digest: sha256Hex("waivers-2"),
        policy_id: "POL-1",
        policy_version: 1,
        policy_digest: "c".repeat(64),
      },
      decision: {
        value: "AUTHORIZED",
        justification: "Approved",
        reviewer_id: "rev-1",
        public_key_id: "KEY-1",
        challenge_id: "CHAL-001",
        nonce: sampleChallenge.nonce,
        signed_payload_digest: sha256Hex("payload-2"),
        signature_b64: "dummysig",
      },
      lifecycle: {
        status: "ACTIVE",
        registered_at: "2026-10-20T12:05:00.000Z",
        journal_seq: 1,
        journal_entry_hash: sha256Hex("journal-2"),
      },
    };

    registry.commitDecisionReceipt(receipt);
    const revoked = registry.revokeReceipt("REC-REVOKE-ME", "Post-review critical vulnerability discovered", "ADMIN-01");
    expect(revoked.lifecycle.status).toBe("REVOKED");
    expect(registry.getReceipt("REC-REVOKE-ME")?.lifecycle.status).toBe("REVOKED");
  });
});
