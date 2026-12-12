import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fixedClock } from "@cdas/core";
import {
  ReleaseCandidate,
  DecisionReceipt,
  SignedDecisionPayload,
  ReleasePolicy,
} from "../src/schemas.js";
import { PolicyManager } from "../src/allowlist.js";
import { DurableReleaseJournal } from "../src/journal.js";
import { DecisionRegistry } from "../src/registry.js";
import {
  generateEd25519KeyPair,
  signDecisionPayload,
} from "../src/crypto.js";
import { verifyReleaseAuthorization } from "../src/verifier.js";
import { ProtectedReleaseExecutor, ReleaseExecutionError } from "../src/executor.js";
import { resolveReleaseCandidate } from "../src/candidate.js";
import { designReceiptRegistry, DESIGN_REGISTRAR_TOKEN } from "@cdas/design";
import { createMockDesignReceipt } from "./fixtures.js";

describe("Stage 14 Release Boundary Verifier & Protected Execution", () => {
  let tempDir: string;
  let journal: DurableReleaseJournal;
  let registry: DecisionRegistry;
  let policyManager: PolicyManager;
  const testClock = fixedClock("2026-10-20T12:00:00.000Z");

  const keyPair = generateEd25519KeyPair();
  const adminKey1 = generateEd25519KeyPair();
  const adminKey2 = generateEd25519KeyPair();

  const mockPolicy: ReleasePolicy = {
    schema: "cdas.release_policy.v1",
    policy_id: "POL-MAIN",
    version: 1,
    prev_policy_digest: null,
    target_environments: ["PRODUCTION"],
    mandatory_hard_gates: ["ARCHITECTURE_CONSTRAINTS"],
    non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
    challenge_ttl_seconds: 900,
    receipt_ttl_seconds: 86400,
    clock_skew_tolerance_seconds: 30,
    enrolled_keys: [
      {
        key_id: "ADMIN-01",
        principal_id: "sec-admin-1",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey1.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "ADMIN-02",
        principal_id: "sec-admin-2",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey2.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "KEY-01",
        principal_id: "alice",
        role: "RELEASE_OFFICER",
        algorithm: "Ed25519",
        public_key_spki_der_b64: keyPair.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
    ],
    admin_quorum_required: 2,
  };

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-boundary-test-"));
    journal = new DurableReleaseJournal(tempDir, testClock);
    registry = new DecisionRegistry(journal, testClock);
    policyManager = new PolicyManager(mockPolicy, testClock);
  });

  afterEach(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  function createAuthorizedFixture() {
    const nonce = "f".repeat(64);
    const challengeId = "CHAL-001";
    const candidateId = "CAND-001";
    const stage13ReceiptId = "REC-13";
    const artifactDigest = "3".repeat(64);
    const configDigest = "4".repeat(64);

    if (!existsSync(join(tempDir, "index.ts"))) {
      writeFileSync(join(tempDir, "index.ts"), "export const prod = true;", "utf8");
    }

    const { candidate: initialCandidate } = resolveReleaseCandidate({
      root: tempDir,
      candidateId,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId,
      stage13ReceiptDigest: "2".repeat(64),
      artifactDigest,
      configDigest,
      clock: testClock,
    });

    designReceiptRegistry.clear();
    const registeredStage13Digest = designReceiptRegistry.registerReceipt(
      createMockDesignReceipt({
        receiptId: stage13ReceiptId,
        sourceDigest: initialCandidate.source_snapshot_digest,
        gates: [
          {
            gate_id: "ARCHITECTURE_CONSTRAINTS",
            status: "PASS",
            reason: "Constraints satisfied",
          },
        ],
      }),
      DESIGN_REGISTRAR_TOKEN
    );

    const { candidate } = resolveReleaseCandidate({
      root: tempDir,
      candidateId,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId,
      stage13ReceiptDigest: registeredStage13Digest,
      artifactDigest,
      configDigest,
      clock: testClock,
    });

    // 1. Register challenge and claim nonce
    registry.registerChallenge({
      schema: "cdas.decision_challenge.v1",
      challenge_id: challengeId,
      candidate_id: candidateId,
      source_snapshot_digest: candidate.source_snapshot_digest,
      stage13_receipt_id: stage13ReceiptId,
      stage13_receipt_digest: registeredStage13Digest,
      artifact_digest: artifactDigest,
      config_digest: configDigest,
      policy_digest: policyManager.getPolicyDigest(),
      target_environment: "PRODUCTION",
      nonce,
      created_at: "2026-10-20T12:00:00.000Z",
      expires_at: "2026-10-20T12:30:00.000Z",
      review_display_hash: candidate.manifest_digest,
    });
    registry.claimChallengeNonce(challengeId, nonce);

    const signedPayload: SignedDecisionPayload = {
      schema: "cdas.signed_decision_payload.v1",
      decision_request: {
        schema: "cdas.decision_request.v1",
        challenge_id: challengeId,
        candidate_id: candidateId,
        source_mode: candidate.source_mode,
        source_snapshot_digest: candidate.source_snapshot_digest,
        stage13_receipt_id: stage13ReceiptId,
        stage13_receipt_digest: registeredStage13Digest,
        artifact_digest: artifactDigest,
        config_digest: configDigest,
        target_environment: "PRODUCTION",
        release_scope: "REPO",
        decision: "AUTHORIZED",
        justification: "Verified all Stage 13 hard gates cleanly passed",
        waivers: [],
        waivers_digest: "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        policy_id: "POL-MAIN",
        policy_version: 1,
        policy_digest: policyManager.getPolicyDigest(),
        reviewer_id: "alice",
        public_key_id: "KEY-01",
        nonce,
        expires_at: "2026-10-21T12:00:00.000Z",
      },
      review_display_hash: candidate.manifest_digest,
      signed_at: "2026-10-20T12:00:00.000Z",
    };

    const { signatureB64, signedPayloadDigest } = signDecisionPayload(
      signedPayload,
      keyPair.privateKeyPkcs8DerB64
    );

    const receipt: DecisionReceipt = {
      schema: "cdas.decision_receipt.v1",
      receipt_id: "REC-001",
      created_at: "2026-10-20T12:00:00.000Z",
      expires_at: "2026-10-21T12:00:00.000Z",
      candidate: {
        candidate_id: candidate.candidate_id,
        codebase_id: candidate.codebase_id,
        source_mode: candidate.source_mode,
        source_snapshot_digest: candidate.source_snapshot_digest,
        manifest_digest: candidate.manifest_digest,
        git_commit: candidate.git_commit,
        config_digest: candidate.config_digest,
        stage13_receipt_id: candidate.stage13_receipt_id,
        stage13_receipt_digest: registeredStage13Digest,
        artifact_digest: candidate.artifact_digest,
        target_environment: candidate.target_environment,
        release_scope: candidate.release_scope,
      },
      evaluation_summary: {
        stage13_receipt_digest: registeredStage13Digest,
        hard_gate_pass: true,
        gates_evaluated: ["ARCHITECTURE_CONSTRAINTS"],
        waivers_applied: [],
        waivers_digest: "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        policy_id: "POL-MAIN",
        policy_version: 1,
        policy_digest: policyManager.getPolicyDigest(),
      },
      decision: {
        value: "AUTHORIZED",
        justification: "Verified all Stage 13 hard gates cleanly passed",
        reviewer_id: "alice",
        public_key_id: "KEY-01",
        challenge_id: challengeId,
        nonce,
        signed_payload_digest: signedPayloadDigest,
        signature_b64: signatureB64,
      },
      lifecycle: {
        status: "ACTIVE",
        registered_at: "2026-10-20T12:00:00.000Z",
        journal_seq: 1,
        journal_entry_hash: "1".repeat(64),
      },
    };

    const committedReceipt = registry.commitDecisionReceipt(receipt);
    return { candidate, receipt: committedReceipt };
  }

  it("authorizes release when all cryptographic and policy checks pass", () => {
    const { candidate, receipt } = createAuthorizedFixture();
    const result = verifyReleaseAuthorization(
      candidate,
      receipt,
      policyManager,
      registry,
      { clock: testClock }
    );

    expect(result.authorized).toBe(true);
    expect(result.code).toBe("AUTHORIZED");
    expect(result.receipt_id).toBe("REC-001");
  });

  it("rejects release if candidate source snapshot has mutated (SOURCE_MISMATCH)", () => {
    const { candidate, receipt } = createAuthorizedFixture();
    const mutatedCandidate: ReleaseCandidate = {
      ...candidate,
      source_snapshot_digest: "9".repeat(64),
    };

    const result = verifyReleaseAuthorization(
      mutatedCandidate,
      receipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("SOURCE_MISMATCH");
  });

  it("rejects release if candidate artifact has been substituted (ARTIFACT_MISMATCH)", () => {
    const { candidate, receipt } = createAuthorizedFixture();
    const mutatedCandidate: ReleaseCandidate = {
      ...candidate,
      artifact_digest: "9".repeat(64),
    };

    const result = verifyReleaseAuthorization(
      mutatedCandidate,
      receipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("ARTIFACT_MISMATCH");
  });

  it("rejects release if receipt is revoked", () => {
    const { candidate, receipt } = createAuthorizedFixture();
    registry.revokeReceipt(receipt.receipt_id, "Security emergency", "ADMIN-01");
    const revokedReceipt = registry.getReceipt(receipt.receipt_id)!;

    const result = verifyReleaseAuthorization(
      candidate,
      revokedReceipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("RECEIPT_REVOKED");
  });

  it("executes protected release through ProtectedReleaseExecutor", async () => {
    const { candidate, receipt } = createAuthorizedFixture();
    writeFileSync(join(tempDir, "index.ts"), "export const prod = true;", "utf8");

    const executor = new ProtectedReleaseExecutor();
    let actionExecuted = false;

    const execResult = await executor.execute({
      candidateOptions: {
        root: tempDir,
        targetEnvironment: "PRODUCTION",
        stage13ReceiptId: candidate.stage13_receipt_id,
        stage13ReceiptDigest: candidate.stage13_receipt_digest,
        artifactDigest: candidate.artifact_digest,
        configDigest: candidate.config_digest,
        candidateId: candidate.candidate_id,
        clock: testClock,
      },
      receiptId: receipt.receipt_id,
      policyManager,
      registry,
      journal,
      clock: testClock,
      action: async () => {
        actionExecuted = true;
        return { success: true, output: "Package published v1.0.0" };
      },
    });

    expect(actionExecuted).toBe(true);
    expect(execResult.executed).toBe(true);
    expect(execResult.output).toBe("Package published v1.0.0");

    // Second execution attempt blocked by single-use lease
    await expect(
      executor.execute({
        candidateOptions: {
          root: tempDir,
          targetEnvironment: "PRODUCTION",
          stage13ReceiptId: candidate.stage13_receipt_id,
          stage13ReceiptDigest: candidate.stage13_receipt_digest,
          artifactDigest: candidate.artifact_digest,
          configDigest: candidate.config_digest,
          candidateId: candidate.candidate_id,
          clock: testClock,
        },
        receiptId: receipt.receipt_id,
        policyManager,
        registry,
        journal,
        clock: testClock,
        action: async () => ({ success: true }),
      })
    ).rejects.toThrow(ReleaseExecutionError);
  });
});
