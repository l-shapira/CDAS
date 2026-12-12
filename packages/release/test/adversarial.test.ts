import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
import { DurableReleaseJournal, JournalIntegrityError } from "../src/journal.js";
import { DecisionRegistry, ChallengeReplayError } from "../src/registry.js";
import {
  generateEd25519KeyPair,
  signDecisionPayload,
} from "../src/crypto.js";
import { verifyReleaseAuthorization } from "../src/verifier.js";
import { validateWaiver, WaiverValidationError } from "../src/waivers.js";
import { designReceiptRegistry, DESIGN_REGISTRAR_TOKEN } from "@cdas/design";
import { createMockDesignReceipt } from "./fixtures.js";

describe("Stage 14 Adversarial Penetration & Threat Model Falsification", () => {
  let tempDir: string;
  let journal: DurableReleaseJournal;
  let registry: DecisionRegistry;
  let policyManager: PolicyManager;
  const testClock = fixedClock("2026-10-20T12:00:00.000Z");

  const legitimateKey = generateEd25519KeyPair();
  const attackerKey = generateEd25519KeyPair();
  const adminKey1 = generateEd25519KeyPair();
  const adminKey2 = generateEd25519KeyPair();

  const mockPolicy: ReleasePolicy = {
    schema: "cdas.release_policy.v1",
    policy_id: "POL-ADV",
    version: 1,
    prev_policy_digest: null,
    target_environments: ["PRODUCTION"],
    mandatory_hard_gates: ["ARCHITECTURE_CONSTRAINTS", "STRUCTURAL_CYCLES"],
    non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
    challenge_ttl_seconds: 900,
    receipt_ttl_seconds: 86400,
    clock_skew_tolerance_seconds: 30,
    enrolled_keys: [
      {
        key_id: "ADMIN-01",
        principal_id: "admin-one",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey1.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "ADMIN-02",
        principal_id: "admin-two",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey2.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "LEGIT-KEY-01",
        principal_id: "lead-officer",
        role: "RELEASE_OFFICER",
        algorithm: "Ed25519",
        public_key_spki_der_b64: legitimateKey.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
    ],
    admin_quorum_required: 2,
  };

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-adv-test-"));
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

  function setupValidCandidateAndReceipt() {
    const nonce = "e".repeat(64);
    const challengeId = "CHAL-ADV-001";
    const candidateId = "CAND-ADV-001";
    const stage13ReceiptId = "REC-13";
    const artifactDigest = "5".repeat(64);
    const configDigest = "4".repeat(64);
    const sourceDigest = "1".repeat(64);

    designReceiptRegistry.clear();
    const registeredStage13Digest = designReceiptRegistry.registerReceipt(
      createMockDesignReceipt({
        receiptId: stage13ReceiptId,
        sourceDigest: sourceDigest,
        gates: [
          {
            gate_id: "ARCHITECTURE_CONSTRAINTS",
            status: "PASS",
            reason: "Constraints passed",
          },
          {
            gate_id: "STRUCTURAL_CYCLES",
            status: "PASS",
            reason: "No cycles",
          },
        ],
      }),
      DESIGN_REGISTRAR_TOKEN
    );

    registry.registerChallenge({
      schema: "cdas.decision_challenge.v1",
      challenge_id: challengeId,
      candidate_id: candidateId,
      source_snapshot_digest: sourceDigest,
      stage13_receipt_id: stage13ReceiptId,
      stage13_receipt_digest: registeredStage13Digest,
      artifact_digest: artifactDigest,
      config_digest: configDigest,
      policy_digest: policyManager.getPolicyDigest(),
      target_environment: "PRODUCTION",
      nonce,
      created_at: "2026-10-20T12:00:00.000Z",
      expires_at: "2026-10-20T12:30:00.000Z",
      review_display_hash: "3".repeat(64),
    });
    registry.claimChallengeNonce(challengeId, nonce);

    const candidate: ReleaseCandidate = {
      schema: "cdas.release_candidate.v1",
      candidate_id: candidateId,
      codebase_id: "codebase-adv",
      source_mode: "LOCAL_SNAPSHOT",
      source_snapshot_digest: sourceDigest,
      manifest_digest: "3".repeat(64),
      git_commit: null,
      config_digest: configDigest,
      stage13_receipt_id: stage13ReceiptId,
      stage13_receipt_digest: registeredStage13Digest,
      artifact_digest: artifactDigest,
      target_environment: "PRODUCTION",
      release_scope: "REPO",
      created_at: "2026-10-20T12:00:00.000Z",
    };

    const signedPayload: SignedDecisionPayload = {
      schema: "cdas.signed_decision_payload.v1",
      decision_request: {
        schema: "cdas.decision_request.v1",
        challenge_id: challengeId,
        candidate_id: candidateId,
        source_mode: "LOCAL_SNAPSHOT",
        source_snapshot_digest: sourceDigest,
        stage13_receipt_id: stage13ReceiptId,
        stage13_receipt_digest: registeredStage13Digest,
        artifact_digest: artifactDigest,
        config_digest: configDigest,
        target_environment: "PRODUCTION",
        release_scope: "REPO",
        decision: "AUTHORIZED",
        justification: "Approved through proper ceremony",
        waivers: [],
        waivers_digest: "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        policy_id: "POL-ADV",
        policy_version: 1,
        policy_digest: policyManager.getPolicyDigest(),
        reviewer_id: "lead-officer",
        public_key_id: "LEGIT-KEY-01",
        nonce,
        expires_at: "2026-10-21T12:00:00.000Z",
      },
      review_display_hash: "3".repeat(64),
      signed_at: "2026-10-20T12:00:00.000Z",
    };

    const { signatureB64, signedPayloadDigest } = signDecisionPayload(
      signedPayload,
      legitimateKey.privateKeyPkcs8DerB64
    );

    const receipt: DecisionReceipt = {
      schema: "cdas.decision_receipt.v1",
      receipt_id: "REC-ADV-001",
      created_at: "2026-10-20T12:00:00.000Z",
      expires_at: "2026-10-21T12:00:00.000Z",
      candidate: { ...candidate },
      evaluation_summary: {
        stage13_receipt_digest: registeredStage13Digest,
        hard_gate_pass: true,
        gates_evaluated: ["ARCHITECTURE_CONSTRAINTS", "STRUCTURAL_CYCLES"],
        waivers_applied: [],
        waivers_digest: "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        policy_id: "POL-ADV",
        policy_version: 1,
        policy_digest: policyManager.getPolicyDigest(),
      },
      decision: {
        value: "AUTHORIZED",
        justification: "Approved through proper ceremony",
        reviewer_id: "lead-officer",
        public_key_id: "LEGIT-KEY-01",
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
    return { candidate, receipt: committedReceipt, challengeId, nonce, signedPayload };
  }

  it("T-14.1: rejects forged human identity (signature from unallowlisted key)", () => {
    const { candidate, receipt } = setupValidCandidateAndReceipt();

    // Attacker signs payload with unallowlisted attacker key and claims to be lead-officer
    const forgedReceipt: DecisionReceipt = {
      ...receipt,
      decision: {
        ...receipt.decision,
        public_key_id: "ATTACKER-KEY-01", // Not in allowlist
        signature_b64: "forgedSignature",
      },
    };

    const result = verifyReleaseAuthorization(
      candidate,
      forgedReceipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("UNENROLLED_KEY");
  });

  it("T-14.1b: rejects a genuine signature from an attacker key that claims an enrolled key id", () => {
    const { candidate, receipt, signedPayload } = setupValidCandidateAndReceipt();

    // The attacker signs the exact approved payload with their own valid Ed25519 key and names the release officer's enrolled key.
    const { signatureB64, signedPayloadDigest } = signDecisionPayload(signedPayload, attackerKey.privateKeyPkcs8DerB64);
    expect(signedPayloadDigest).toBe(receipt.decision.signed_payload_digest);
    const impersonation: DecisionReceipt = { ...receipt, decision: { ...receipt.decision, signature_b64: signatureB64 } };

    const result = verifyReleaseAuthorization(candidate, impersonation, policyManager, registry, { clock: testClock });
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("SIGNATURE_INVALID");
  });

  it("T-14.2: rejects caller-supplied public key bypassing allowlist", () => {
    const { candidate, receipt } = setupValidCandidateAndReceipt();

    const injectedKeyReceipt: DecisionReceipt = {
      ...receipt,
      decision: {
        ...receipt.decision,
        public_key_id: "ATTACKER-INJECTED-KEY",
      },
    };

    const result = verifyReleaseAuthorization(
      candidate,
      injectedKeyReceipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("UNENROLLED_KEY");
  });

  it("T-14.3: rejects challenge nonce replay / race", () => {
    const { challengeId, nonce } = setupValidCandidateAndReceipt();

    // Attempting to claim the same challenge nonce again throws ChallengeReplayError
    expect(() => registry.claimChallengeNonce(challengeId, nonce)).toThrow(
      ChallengeReplayError
    );
  });

  it("T-14.4: rejects modified signed payload (digest mismatch)", () => {
    const { candidate, receipt } = setupValidCandidateAndReceipt();

    // Attacker tampers with justification or receipt field
    const tamperedReceipt: DecisionReceipt = {
      ...receipt,
      decision: {
        ...receipt.decision,
        justification: "Malicious modification of justification",
      },
    };

    const result = verifyReleaseAuthorization(
      candidate,
      tamperedReceipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("SIGNATURE_INVALID");
  });

  it("T-14.5: rejects cross-repository receipt reuse", () => {
    const { receipt } = setupValidCandidateAndReceipt();

    // Attempt to use receipt on a different repository / codebase
    const repoBCandidate: ReleaseCandidate = {
      schema: "cdas.release_candidate.v1",
      candidate_id: "CAND-REPO-B",
      codebase_id: "codebase-repo-B",
      source_mode: "LOCAL_SNAPSHOT",
      source_snapshot_digest: "9".repeat(64),
      manifest_digest: "8".repeat(64),
      git_commit: null,
      config_digest: "4".repeat(64),
      stage13_receipt_id: "REC-13",
      stage13_receipt_digest: "2".repeat(64),
      artifact_digest: "5".repeat(64),
      target_environment: "PRODUCTION",
      release_scope: "REPO",
      created_at: "2026-10-20T12:00:00.000Z",
    };

    const result = verifyReleaseAuthorization(
      repoBCandidate,
      receipt,
      policyManager,
      registry,
      { clock: testClock }
    );
    expect(result.authorized).toBe(false);
    expect(result.code).toBe("SOURCE_MISMATCH");
  });

  it("T-14.6: rejects insider attempt to waive a non-waivable architecture constraint", () => {
    const { candidate } = setupValidCandidateAndReceipt();

    expect(() =>
      validateWaiver(
        {
          schema: "cdas.waiver.v1",
          waiver_id: "W-INSIDER",
          gate_id: "ARCHITECTURE_CONSTRAINTS", // NON-WAIVABLE!
          candidate_id: candidate.candidate_id,
          source_snapshot_digest: candidate.source_snapshot_digest,
          policy_version: 1,
          justification: "Insider attempting to bypass architecture constraint",
          compensating_controls: ["NONE"],
          requesting_identity: "insider",
          authorizing_role: "RELEASE_OFFICER",
          expires_at: "2027-10-20T12:00:00.000Z",
          created_at: "2026-10-20T12:00:00.000Z",
        },
        mockPolicy,
        candidate,
        testClock
      )
    ).toThrow(WaiverValidationError);
  });

  it("T-14.7: rejects rollback attack on journal store", () => {
    // Write 3 entries to journal
    journal.appendEntry("CHALLENGE_ISSUED", { id: "1" });
    journal.appendEntry("CHALLENGE_CLAIMED", { id: "1" });
    journal.appendEntry("DECISION_COMMITTED", { id: "1" });

    // Truncate the file to simulate rolling back
    const journalPath = join(tempDir, "release-journal.jsonl");
    writeFileSync(journalPath, "truncated corrupted content\n", "utf8");

    // Re-opening journal must fail closed
    expect(() => new DurableReleaseJournal(tempDir)).toThrow(JournalIntegrityError);
  });
});
