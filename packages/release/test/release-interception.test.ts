import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fixedClock, sha256Hex, type Clock } from "@cdas/core";
import { designReceiptRegistry, DESIGN_REGISTRAR_TOKEN } from "@cdas/design";
import { createMockDesignReceipt } from "./fixtures.js";
import {
  ProtectedReleaseExecutor,
  ProtectedDeploymentAdapter,
  ProtectedArtifactExporter,
  ProtectedGitTagger,
  ReleaseExecutionError,
} from "../src/executor.js";
import { DurableReleaseJournal } from "../src/journal.js";
import { DecisionRegistry } from "../src/registry.js";
import { PolicyManager } from "../src/allowlist.js";
import { resolveReleaseCandidate } from "../src/candidate.js";
import {
  ReleasePolicy,
  DecisionReceipt,
  ReleaseExecutionLease,
  SignedDecisionPayload,
} from "../src/schemas.js";
import {
  generateEd25519KeyPair,
  signDecisionPayload,
} from "../src/crypto.js";

describe("Stage 14 Release Boundary Interception & Unforgeable Lease Enforcement", () => {
  let tempDir: string;
  let journal: DurableReleaseJournal;
  let registry: DecisionRegistry;
  let policyManager: PolicyManager;
  let testClock: Clock;

  const { publicKeySpkiDerB64, privateKeyPkcs8DerB64 } = generateEd25519KeyPair();
  const adminKey1 = generateEd25519KeyPair();
  const adminKey2 = generateEd25519KeyPair();

  const mockPolicy: ReleasePolicy = {
    schema: "cdas.release_policy.v1",
    policy_id: "POL-INTERCEPT",
    version: 1,
    prev_policy_digest: null,
    target_environments: ["PRODUCTION"],
    mandatory_hard_gates: ["GATE-1"],
    non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
    challenge_ttl_seconds: 900,
    receipt_ttl_seconds: 3600,
    clock_skew_tolerance_seconds: 30,
    enrolled_keys: [
      {
        key_id: "ADMIN-01",
        principal_id: "admin-1",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey1.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "ADMIN-02",
        principal_id: "admin-2",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey2.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "KEY-REV-01",
        principal_id: "officer-bob",
        role: "RELEASE_OFFICER",
        algorithm: "Ed25519",
        public_key_spki_der_b64: publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
    ],
    admin_quorum_required: 2,
  };

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-intercept-"));
    testClock = fixedClock("2026-10-20T12:00:00.000Z");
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

  function setupValidReceipt(candidateId = "CAND-INT-1") {
    writeFileSync(join(tempDir, "main.ts"), "export const secure = true;", "utf8");

    const stage13ReceiptId = "REC-13-INT";
    const artifactDigest = "3".repeat(64);
    const configDigest = "4".repeat(64);

    const { candidate: initialCandidate } = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId,
      stage13ReceiptDigest: "2".repeat(64),
      artifactDigest,
      configDigest,
      candidateId,
      clock: testClock,
    });

    designReceiptRegistry.clear();
    const registeredStage13Digest = designReceiptRegistry.registerReceipt(
      createMockDesignReceipt({
        receiptId: stage13ReceiptId,
        sourceDigest: initialCandidate.source_snapshot_digest,
        gates: [
          {
            gate_id: "SECURITY_GATES",
            status: "PASS",
            reason: "Security gates passed",
          },
        ],
      }),
      DESIGN_REGISTRAR_TOKEN
    );

    const { candidate } = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId,
      stage13ReceiptDigest: registeredStage13Digest,
      artifactDigest,
      configDigest,
      candidateId,
      clock: testClock,
    });

    const challenge = registry.registerChallenge({
      schema: "cdas.decision_challenge.v1",
      challenge_id: "CHAL-INT-1",
      candidate_id: candidate.candidate_id,
      source_snapshot_digest: candidate.source_snapshot_digest,
      stage13_receipt_id: stage13ReceiptId,
      stage13_receipt_digest: candidate.stage13_receipt_digest,
      artifact_digest: artifactDigest,
      config_digest: configDigest,
      policy_digest: policyManager.getPolicyDigest(),
      target_environment: "PRODUCTION",
      nonce: "a".repeat(64),
      created_at: testClock.nowIso(),
      expires_at: "2026-10-20T13:00:00.000Z",
      review_display_hash: candidate.manifest_digest,
    });

    const signedPayload: SignedDecisionPayload = {
      schema: "cdas.signed_decision_payload.v1",
      decision_request: {
        schema: "cdas.decision_request.v1",
        challenge_id: challenge.challenge_id,
        candidate_id: candidate.candidate_id,
        source_mode: candidate.source_mode,
        source_snapshot_digest: candidate.source_snapshot_digest,
        stage13_receipt_id: stage13ReceiptId,
        stage13_receipt_digest: candidate.stage13_receipt_digest,
        artifact_digest: candidate.artifact_digest,
        config_digest: configDigest,
        target_environment: candidate.target_environment,
        release_scope: candidate.release_scope,
        decision: "AUTHORIZED",
        justification: "Authorized deployment with verified presence",
        waivers: [],
        waivers_digest: "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        policy_id: mockPolicy.policy_id,
        policy_version: mockPolicy.version,
        policy_digest: policyManager.getPolicyDigest(),
        reviewer_id: "officer-bob",
        public_key_id: "KEY-REV-01",
        nonce: challenge.nonce,
        expires_at: challenge.expires_at,
      },
      review_display_hash: candidate.manifest_digest,
      signed_at: testClock.nowIso(),
    };

    const { signatureB64, signedPayloadDigest } = signDecisionPayload(
      signedPayload,
      privateKeyPkcs8DerB64
    );

    registry.claimChallengeNonce(challenge.challenge_id, challenge.nonce);

    const receipt: DecisionReceipt = {
      schema: "cdas.decision_receipt.v1",
      receipt_id: "RCPT-INT-1",
      created_at: testClock.nowIso(),
      expires_at: "2026-10-20T13:00:00.000Z",
      candidate: {
        candidate_id: candidate.candidate_id,
        codebase_id: candidate.codebase_id,
        source_mode: candidate.source_mode,
        source_snapshot_digest: candidate.source_snapshot_digest,
        manifest_digest: candidate.manifest_digest,
        git_commit: candidate.git_commit,
        config_digest: candidate.config_digest,
        stage13_receipt_id: candidate.stage13_receipt_id,
        stage13_receipt_digest: candidate.stage13_receipt_digest,
        artifact_digest: candidate.artifact_digest,
        target_environment: candidate.target_environment,
        release_scope: candidate.release_scope,
      },
      evaluation_summary: {
        stage13_receipt_digest: "2".repeat(64),
        hard_gate_pass: true,
        gates_evaluated: ["GATE-1"],
        waivers_applied: [],
        waivers_digest: sha256Hex("waivers"),
        policy_id: mockPolicy.policy_id,
        policy_version: mockPolicy.version,
        policy_digest: policyManager.getPolicyDigest(),
      },
      decision: {
        value: "AUTHORIZED",
        justification: "Authorized deployment with verified presence",
        reviewer_id: "officer-bob",
        role: "RELEASE_OFFICER",
        public_key_id: "KEY-REV-01",
        challenge_id: challenge.challenge_id,
        nonce: challenge.nonce,
        signed_payload: signedPayload,
        signed_payload_digest: signedPayloadDigest,
        signature_b64: signatureB64,
      },
      lifecycle: {
        status: "ACTIVE",
        registered_at: testClock.nowIso(),
        journal_seq: 1,
        journal_entry_hash: sha256Hex("journal-entry"),
      },
    };

    const committed = registry.commitDecisionReceipt(receipt);
    return { candidate, receipt: committed, challenge };
  }

  it("blocks direct deployment without a valid execution lease", async () => {
    const executor = new ProtectedReleaseExecutor(testClock);
    const deployAdapter = new ProtectedDeploymentAdapter(executor);

    // Attempting direct invocation with null or missing lease
    await expect(
      deployAdapter.deploy(null as unknown as ReleaseExecutionLease, "CAND-1", "PRODUCTION")
    ).rejects.toThrow(ReleaseExecutionError);
  });

  it("detects and rejects forged execution leases (tampered HMAC or fake lease)", async () => {
    const executor = new ProtectedReleaseExecutor(testClock);
    const deployAdapter = new ProtectedDeploymentAdapter(executor);

    const fakeLease: ReleaseExecutionLease = {
      schema: "cdas.release_execution_lease.v1",
      lease_id: "LEASE-FORGED-01",
      candidate_id: "CAND-FORGED",
      receipt_id: "RCPT-FORGED",
      verified_at: testClock.nowIso(),
      issued_at: testClock.nowIso(),
      expires_at: "2026-10-20T13:00:00.000Z",
      artifact_digest: "a".repeat(64),
      hmac_signature: "bad_signature_bytes_1234567890",
    };

    await expect(
      deployAdapter.deploy(fakeLease, "CAND-FORGED", "PRODUCTION")
    ).rejects.toThrow(ReleaseExecutionError);
  });

  it("blocks direct artifact export without a valid execution lease", async () => {
    const executor = new ProtectedReleaseExecutor(testClock);
    const exporter = new ProtectedArtifactExporter(executor);

    await expect(
      exporter.exportArtifact(null as unknown as ReleaseExecutionLease, "CAND-1", "/dist/pkg.tgz")
    ).rejects.toThrow(ReleaseExecutionError);
  });

  it("guarantees single-use lease consumption and blocks replay across release adapters", async () => {
    const executor = new ProtectedReleaseExecutor(testClock);
    const deployAdapter = new ProtectedDeploymentAdapter(executor);
    const tagAdapter = new ProtectedGitTagger(executor);
    const { receipt } = setupValidReceipt("CAND-INT-1");

    let capturedLease: ReleaseExecutionLease | null = null;

    await executor.execute({
      candidateOptions: {
        root: tempDir,
        targetEnvironment: "PRODUCTION",
        stage13ReceiptId: receipt.candidate.stage13_receipt_id,
        stage13ReceiptDigest: receipt.candidate.stage13_receipt_digest,
        artifactDigest: receipt.candidate.artifact_digest,
        configDigest: receipt.candidate.config_digest,
        candidateId: "CAND-INT-1",
        clock: testClock,
      },
      receiptId: receipt.receipt_id,
      policyManager,
      registry,
      journal,
      clock: testClock,
      action: async (lease) => {
        capturedLease = lease;
        // First authorized use: deployment succeeds
        const res = await deployAdapter.deploy(lease, "CAND-INT-1", "PRODUCTION");
        expect(res.success).toBe(true);
        return { success: true, output: "Deployed successfully" };
      },
    });

    expect(capturedLease).not.toBeNull();

    // Attempting replay of the same consumed lease with tag adapter
    await expect(
      tagAdapter.createReleaseTag(capturedLease!, "CAND-INT-1", "v1.0.0")
    ).rejects.toThrow(/LEASE_ALREADY_CONSUMED/);
  });

  it("rejects using a lease for a mismatched candidate ID", async () => {
    const executor = new ProtectedReleaseExecutor(testClock);
    const deployAdapter = new ProtectedDeploymentAdapter(executor);
    const { receipt } = setupValidReceipt("CAND-INT-1");

    await executor.execute({
      candidateOptions: {
        root: tempDir,
        targetEnvironment: "PRODUCTION",
        stage13ReceiptId: receipt.candidate.stage13_receipt_id,
        stage13ReceiptDigest: receipt.candidate.stage13_receipt_digest,
        artifactDigest: receipt.candidate.artifact_digest,
        configDigest: receipt.candidate.config_digest,
        candidateId: "CAND-INT-1",
        clock: testClock,
      },
      receiptId: receipt.receipt_id,
      policyManager,
      registry,
      journal,
      clock: testClock,
      action: async (lease) => {
        // Attempting to consume lease for CAND-DIFFERENT
        await expect(
          deployAdapter.deploy(lease, "CAND-DIFFERENT", "PRODUCTION")
        ).rejects.toThrow(/LEASE_CANDIDATE_MISMATCH/);
        return { success: true };
      },
    });
  });

  it("invalidates lease immediately upon release action failure", async () => {
    const executor = new ProtectedReleaseExecutor(testClock);
    const deployAdapter = new ProtectedDeploymentAdapter(executor);
    const { receipt } = setupValidReceipt("CAND-INT-1");

    let failedLease: ReleaseExecutionLease | null = null;

    await expect(
      executor.execute({
        candidateOptions: {
          root: tempDir,
          targetEnvironment: "PRODUCTION",
          stage13ReceiptId: receipt.candidate.stage13_receipt_id,
          stage13ReceiptDigest: receipt.candidate.stage13_receipt_digest,
          artifactDigest: receipt.candidate.artifact_digest,
          configDigest: receipt.candidate.config_digest,
          candidateId: "CAND-INT-1",
          clock: testClock,
        },
        receiptId: receipt.receipt_id,
        policyManager,
        registry,
        journal,
        clock: testClock,
        action: async (lease) => {
          failedLease = lease;
          throw new Error("Simulated infrastructure deployment failure");
        },
      })
    ).rejects.toThrow(/RELEASE_ACTION_FAILED/);

    expect(failedLease).not.toBeNull();

    // Trying to use the failed lease afterwards is rejected as INVALIDATED
    await expect(
      deployAdapter.deploy(failedLease!, "CAND-INT-1", "PRODUCTION")
    ).rejects.toThrow(/LEASE_INVALIDATED/);
  });

  it("verifies monorepo packages have private: true preventing unauthorized npm publish", () => {
    const rootDir = existsSync(join(process.cwd(), "package.json"))
      ? process.cwd()
      : join(process.cwd(), "cdas");
    const rootPkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
    expect(rootPkg.private).toBe(true);

    const mcpPkg = JSON.parse(readFileSync(join(rootDir, "packages", "mcp", "package.json"), "utf8"));
    expect(mcpPkg.private).toBe(true);

    const releasePkg = JSON.parse(readFileSync(join(rootDir, "packages", "release", "package.json"), "utf8"));
    expect(releasePkg.private).toBe(true);
  });
});
