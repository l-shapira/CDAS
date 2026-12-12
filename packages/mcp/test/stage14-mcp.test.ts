import { describe, expect, it } from "vitest";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import { hasPythonSourcePath, mandatoryGateIds, PYTHON_ARCHITECTURE_COVERAGE_GATE, readRegularFileHead } from "../src/stage14.js";
import { getStatus, TOOL_NAMES, STAGE } from "../src/status.js";
import {
  generateEd25519KeyPair,
  signDecisionPayload,
  renderTrustedReviewDisplay,
  resolveReleaseCandidate,
  type ReleasePolicy,
  type SignedDecisionPayload,
} from "@cdas/release";
import {
  designReceiptRegistry,
  DESIGN_REGISTRAR_TOKEN,
  type DesignEvaluationReceipt,
} from "@cdas/design";

async function withClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const server = createServer();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client(
    { name: "stage14-test-client", version: "0.0.0" },
    { capabilities: {} }
  );
  await server.connect(st);
  await client.connect(ct);
  try {
    return await fn(client);
  } finally {
    await client.close();
  }
}

describe("Stage 14 MCP Human Authorization Tools", () => {
  it("makes Python architecture coverage mandatory even when release policy omits it", () => {
    expect(mandatoryGateIds(["ARCHITECTURE_CONSTRAINTS"], true)).toEqual([
      "ARCHITECTURE_CONSTRAINTS",
      PYTHON_ARCHITECTURE_COVERAGE_GATE,
    ]);
    expect(mandatoryGateIds(["ARCHITECTURE_CONSTRAINTS"], false)).toEqual(["ARCHITECTURE_CONSTRAINTS"]);
    expect(hasPythonSourcePath(["src/main.py", "src/types.pyi"])).toBe(true);
    expect(hasPythonSourcePath(["notebooks/demo.ipynb"])).toBe(true);
    expect(hasPythonSourcePath(["src/main.ts"])).toBe(false);
    expect(hasPythonSourcePath(["app/gui.pyw"])).toBe(true);
  });

  it("detects extension-less Python-shebang scripts in the live candidate; shell scripts, symlinks and extension files are not re-read", () => {
    const root = join(tmpdir(), `cdas-s14-shebang-${process.pid}-${Date.now()}`);
    mkdirSync(join(root, "bin"), { recursive: true });
    try {
      writeFileSync(join(root, "bin", "deploy"), "#!/usr/bin/env python3\nprint(1)\n");
      writeFileSync(join(root, "bin", "run"), "#!/bin/sh\necho 1\n");
      writeFileSync(join(root, "notes.md"), "#!/usr/bin/env python3\n");
      const reads: string[] = [];
      const head = (p: string): string | null => { reads.push(p); return readRegularFileHead(root, p); };
      expect(hasPythonSourcePath(["bin/deploy"], head)).toBe(true);
      expect(hasPythonSourcePath(["bin/run", "notes.md"], head)).toBe(false);
      expect(reads).toEqual(["bin/deploy", "bin/run"]);
      expect(hasPythonSourcePath(["bin/deploy"])).toBe(false); // without content access only extensions count
      expect(readRegularFileHead(root, "bin/missing")).toBeNull();
      expect(readRegularFileHead(root, "bin")).toBeNull();
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("status reports Stage 14 and all 41 registered tools", () => {
    const status = getStatus();
    expect(status.stage).toBe(14);
    expect(STAGE).toBe(14);
    expect(status.tools.length).toBe(41);
    expect(TOOL_NAMES.length).toBe(41);
    expect(new Set(TOOL_NAMES).size).toBe(41);

    const stage14Tools = [
      "cdas_request_human_decision",
      "cdas_submit_human_decision",
      "cdas_verify_release_authorization",
      "cdas_get_decision_receipt",
      "cdas_revoke_decision",
    ];

    for (const tool of stage14Tools) {
      expect(status.tools).toContain(tool);
      expect(TOOL_NAMES).toContain(tool);
    }
    expect(status.tools).toContain("cdas_analyze_python");
    expect(status.tools).toContain("cdas_supply_chain_review");
  });

  it("server exposes all 5 Stage 14 tools via McpServer tool listing", async () => {
    await withClient(async (client) => {
      const tools = await client.listTools();
      const toolNames = tools.tools.map((t) => t.name);
      expect(toolNames).toContain("cdas_request_human_decision");
      expect(toolNames).toContain("cdas_analyze_python");
      expect(toolNames).toContain("cdas_submit_human_decision");
      expect(toolNames).toContain("cdas_verify_release_authorization");
      expect(toolNames).toContain("cdas_get_decision_receipt");
      expect(toolNames).toContain("cdas_revoke_decision");
      // The served listing and cdas_status name the same tools.
      expect([...toolNames].sort()).toEqual([...TOOL_NAMES].sort());
    });
  });

  it("executes full end-to-end authorization lifecycle through MCP tools", async () => {
    const tempDir = join(
      tmpdir(),
      `cdas-mcp-stage14-${Date.now()}-${Math.random().toString(36).slice(2)}`
    );
    mkdirSync(tempDir, { recursive: true });
    mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });

    // Create a dummy codebase file
    writeFileSync(join(tempDir, "index.js"), "console.log('Production Service v1.0.0');\n");

    const reviewerKeyPair = generateEd25519KeyPair();
    const adminKeyPair = generateEd25519KeyPair();
    const adminKeyPair2 = generateEd25519KeyPair();

    const policy: ReleasePolicy = {
      schema: "cdas.release_policy.v1",
      policy_id: "POL-STAGE14-E2E",
      version: 1,
      prev_policy_digest: null,
      target_environments: ["PRODUCTION", "STAGING"],
      mandatory_hard_gates: ["ARCHITECTURE_CONSTRAINTS"],
      non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
      challenge_ttl_seconds: 900,
      receipt_ttl_seconds: 86400,
      clock_skew_tolerance_seconds: 30,
      enrolled_keys: [
        {
          key_id: "ADMIN-01",
          principal_id: "admin-alice",
          role: "SECURITY_ADMIN",
          algorithm: "Ed25519",
          public_key_spki_der_b64: adminKeyPair.publicKeySpkiDerB64,
          enrolled_at: "2026-01-01T00:00:00.000Z",
          expires_at: "2030-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
        {
          key_id: "ADMIN-02",
          principal_id: "admin-carol",
          role: "SECURITY_ADMIN",
          algorithm: "Ed25519",
          public_key_spki_der_b64: adminKeyPair2.publicKeySpkiDerB64,
          enrolled_at: "2026-01-01T00:00:00.000Z",
          expires_at: "2030-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
        {
          key_id: "REV-01",
          principal_id: "reviewer-bob",
          role: "RELEASE_OFFICER",
          algorithm: "Ed25519",
          public_key_spki_der_b64: reviewerKeyPair.publicKeySpkiDerB64,
          enrolled_at: "2026-01-01T00:00:00.000Z",
          expires_at: "2030-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
      ],
      admin_quorum_required: 2,
    };

    writeFileSync(
      join(tempDir, ".cdas", "release", "policy.json"),
      JSON.stringify(policy, null, 2)
    );

    // Register valid Stage 13 evaluation receipt matching candidate
    const s13Candidate = resolveReleaseCandidate({
      root: tempDir,
      candidateId: "CAND-STAGE14-001",
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-STAGE13-001",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    }).candidate;

    const mockS13Receipt: DesignEvaluationReceipt = {
      schema: "cdas.design_evaluation_receipt.v1",
      receipt_id: "REC-STAGE13-001",
      created_at: new Date().toISOString(),
      source_digest: s13Candidate.source_snapshot_digest,
      tool: "cdas.design@stage-13",
      hard_gates: {
        clean: true,
        results: [
          {
            gate_id: "ARCHITECTURE_CONSTRAINTS",
            status: "PASS",
            reason: "All architecture constraints satisfied",
            findings: [],
          },
        ],
      },
      raw_metrics: {
        modules: [],
        overall: {
          total_modules: 1,
          avg_instability: 0,
          max_cyclomatic_complexity: 1,
          avg_change_amplification: 1,
          dependency_depth: 0,
          attack_surface: {
            total_endpoints: 0,
            unverified_endpoints: 0,
            total_consumers: 0,
            trust_boundary_crossings: 0,
            unresolved_flows: 0,
            raw_score: 0,
            normalized_score: 0,
          },
        },
      },
      complexity_budgets: {
        clean: true,
        evaluations: [],
      },
      failure_paths: {
        clean: true,
        completeness: "EXHAUSTIVE",
        paths_enumerated: 0,
        unhandled_critical_paths: 0,
        category_coverage: {},
      },
      alternatives_comparison: {
        status: "NOT_PERFORMED",
        reason: null,
        selected_alternative: null,
        alternatives: [],
      },
      fitness: {
        scores: {
          correctness: 100,
          security: 100,
          reliability: 100,
          changeability: 100,
          complexity: 100,
          performance: 100,
          consistency: 100,
          weighted_total: 100,
        },
        status: "PASS",
      },
      overall_result: "PASS",
      releaseAuthorization: "BLOCKED_PENDING_STAGE_14",
    };

    const s13Digest = designReceiptRegistry.registerReceipt(mockS13Receipt, DESIGN_REGISTRAR_TOKEN);

    try {
      await withClient(async (client) => {
        // Step 1: Request human decision
        const reqRes = await client.callTool({
          name: "cdas_request_human_decision",
          arguments: {
            root: tempDir,
            candidate_id: "CAND-STAGE14-001",
            target_environment: "PRODUCTION",
            release_scope: "REPO",
            decision: "AUTHORIZED",
            justification: "Full architecture, security, and compliance verification approved",
            policy_id: "POL-STAGE14-E2E",
            reviewer_id: "reviewer-bob",
            public_key_id: "REV-01",
            stage13_receipt_id: "REC-STAGE13-001",
            stage13_receipt_digest: s13Digest,
            artifact_digest: "2".repeat(64),
            config_digest: "3".repeat(64),
          },
        });

        expect(reqRes.isError).toBeFalsy();
        const reqContent = reqRes.content as Array<{ type: string; text: string }>;
        const reqParsed = JSON.parse(reqContent[0]!.text);
        expect(reqParsed.status).toBe("REQUESTED");
        expect(reqParsed.reasonCodes).toContain("CHALLENGE_ISSUED");
        expect(reqParsed.challengeId).toBeDefined();

        const challenge = reqParsed.details.challenge;
        const decisionReq = reqParsed.details.decision_request;

        // Step 2: Sign payload using canonical review display hash
        const canonicalDisplay = renderTrustedReviewDisplay(decisionReq);

        const payload: SignedDecisionPayload = {
          schema: "cdas.signed_decision_payload.v1",
          decision_request: decisionReq,
          review_display_hash: canonicalDisplay.review_display_hash,
          signed_at: new Date().toISOString(),
        };

        const { signatureB64 } = signDecisionPayload(
          payload,
          reviewerKeyPair.privateKeyPkcs8DerB64
        );


        // Step 3: Submit human decision
        const submitRes = await client.callTool({
          name: "cdas_submit_human_decision",
          arguments: {
            root: tempDir,
            challenge_id: challenge.challenge_id,
            payload,
            signature: signatureB64,
          },
        });

        expect(submitRes.isError).toBeFalsy();
        const submitContent = submitRes.content as Array<{ type: string; text: string }>;
        const submitParsed = JSON.parse(submitContent[0]!.text);
        expect(submitParsed.status).toBe("AUTHORIZED");
        expect(submitParsed.reasonCodes).toContain("RECEIPT_COMMITTED");
        const receiptId = submitParsed.receiptId;
        expect(receiptId).toBeDefined();

        // Step 4: Retrieve decision receipt
        const getRes = await client.callTool({
          name: "cdas_get_decision_receipt",
          arguments: {
            root: tempDir,
            receipt_id: receiptId,
          },
        });

        expect(getRes.isError).toBeFalsy();
        const getContent = getRes.content as Array<{ type: string; text: string }>;
        const getParsed = JSON.parse(getContent[0]!.text);
        expect(getParsed.status).toBe("AUTHORIZED");
        expect(getParsed.receiptId).toBe(receiptId);
        expect(getParsed.details.receipt.candidate.candidate_id).toBe("CAND-STAGE14-001");

        // Step 5: Verify release authorization at boundary
        const verifyRes = await client.callTool({
          name: "cdas_verify_release_authorization",
          arguments: {
            root: tempDir,
            candidate_id: "CAND-STAGE14-001",
            receipt_id: receiptId,
            expected_environment: "PRODUCTION",
          },
        });

        expect(verifyRes.isError).toBeFalsy();
        const verifyContent = verifyRes.content as Array<{ type: string; text: string }>;
        const verifyParsed = JSON.parse(verifyContent[0]!.text);
        expect(verifyParsed.status).toBe("AUTHORIZED");
        expect(verifyParsed.details.authorized).toBe(true);
        expect(verifyParsed.details.code).toBe("AUTHORIZED");

        // Step 6: Revoke decision
        const revokeRes = await client.callTool({
          name: "cdas_revoke_decision",
          arguments: {
            root: tempDir,
            receipt_id: receiptId,
            revoked_by: "ADMIN-01",
            revocation_reason: "Emergency rollback: post-release regression flagged by security admin",
          },
        });

        expect(revokeRes.isError).toBeFalsy();
        const revokeContent = revokeRes.content as Array<{ type: string; text: string }>;
        const revokeParsed = JSON.parse(revokeContent[0]!.text);
        expect(revokeParsed.status).toBe("REVOKED");

        // Step 7: Verify release authorization after revocation
        const verifyAfterRevokeRes = await client.callTool({
          name: "cdas_verify_release_authorization",
          arguments: {
            root: tempDir,
            candidate_id: "CAND-STAGE14-001",
            receipt_id: receiptId,
            expected_environment: "PRODUCTION",
          },
        });

        const verifyAfterContent = verifyAfterRevokeRes.content as Array<{
          type: string;
          text: string;
        }>;
        const verifyAfterParsed = JSON.parse(verifyAfterContent[0]!.text);
        expect(verifyAfterParsed.status).toBe("REFUSED");
        expect(verifyAfterParsed.details.authorized).toBe(false);
        expect(verifyAfterParsed.details.code).toBe("RECEIPT_REVOKED");
      });
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("fails closed on replay, invalid signature, or unenrolled key", async () => {
    const tempDir = join(
      tmpdir(),
      `cdas-mcp-stage14-adv-${Date.now()}-${Math.random().toString(36).slice(2)}`
    );
    mkdirSync(tempDir, { recursive: true });
    mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
    writeFileSync(join(tempDir, "main.ts"), "export const x = 1;\n");

    const reviewerKeyPair = generateEd25519KeyPair();
    const attackerKeyPair = generateEd25519KeyPair();
    const adminKey1 = generateEd25519KeyPair();
    const adminKey2 = generateEd25519KeyPair();

    const policy: ReleasePolicy = {
      schema: "cdas.release_policy.v1",
      policy_id: "POL-STAGE14-ADV",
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
          principal_id: "admin-one",
          role: "SECURITY_ADMIN",
          algorithm: "Ed25519",
          public_key_spki_der_b64: adminKey1.publicKeySpkiDerB64,
          enrolled_at: "2026-01-01T00:00:00.000Z",
          expires_at: "2030-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
        {
          key_id: "ADMIN-02",
          principal_id: "admin-two",
          role: "SECURITY_ADMIN",
          algorithm: "Ed25519",
          public_key_spki_der_b64: adminKey2.publicKeySpkiDerB64,
          enrolled_at: "2026-01-01T00:00:00.000Z",
          expires_at: "2030-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
        {
          key_id: "REV-01",
          principal_id: "reviewer-bob",
          role: "RELEASE_OFFICER",
          algorithm: "Ed25519",
          public_key_spki_der_b64: reviewerKeyPair.publicKeySpkiDerB64,
          enrolled_at: "2026-01-01T00:00:00.000Z",
          expires_at: "2030-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
      ],
      admin_quorum_required: 2,
    };

    writeFileSync(
      join(tempDir, ".cdas", "release", "policy.json"),
      JSON.stringify(policy, null, 2)
    );

    // Register Stage 13 receipts for candidates
    const advCand = resolveReleaseCandidate({
      root: tempDir,
      candidateId: "CAND-ADV",
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-S13-ADV",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    }).candidate;

    const mockS13Adv: DesignEvaluationReceipt = {
      schema: "cdas.design_evaluation_receipt.v1",
      receipt_id: "REC-S13-ADV",
      created_at: new Date().toISOString(),
      source_digest: advCand.source_snapshot_digest,
      tool: "cdas.design@stage-13",
      hard_gates: {
        clean: true,
        results: [
          {
            gate_id: "ARCHITECTURE_CONSTRAINTS",
            status: "PASS",
            reason: "Constraints satisfied",
            findings: [],
          },
        ],
      },
      raw_metrics: {
        modules: [],
        overall: {
          total_modules: 1,
          avg_instability: 0,
          max_cyclomatic_complexity: 1,
          avg_change_amplification: 1,
          dependency_depth: 0,
          attack_surface: {
            total_endpoints: 0,
            unverified_endpoints: 0,
            total_consumers: 0,
            trust_boundary_crossings: 0,
            unresolved_flows: 0,
            raw_score: 0,
            normalized_score: 0,
          },
        },
      },
      complexity_budgets: { clean: true, evaluations: [] },
      failure_paths: {
        clean: true,
        completeness: "EXHAUSTIVE",
        paths_enumerated: 0,
        unhandled_critical_paths: 0,
        category_coverage: {},
      },
      alternatives_comparison: {
        status: "NOT_PERFORMED",
        reason: null,
        selected_alternative: null,
        alternatives: [],
      },
      fitness: {
        scores: {
          correctness: 100,
          security: 100,
          reliability: 100,
          changeability: 100,
          complexity: 100,
          performance: 100,
          consistency: 100,
          weighted_total: 100,
        },
        status: "PASS",
      },
      overall_result: "PASS",
      releaseAuthorization: "BLOCKED_PENDING_STAGE_14",
    };
    const s13AdvDigest = designReceiptRegistry.registerReceipt(mockS13Adv, DESIGN_REGISTRAR_TOKEN);

    const advCand2 = resolveReleaseCandidate({
      root: tempDir,
      candidateId: "CAND-ADV-2",
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-S13-ADV-2",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    }).candidate;

    const mockS13Adv2: DesignEvaluationReceipt = {
      ...mockS13Adv,
      receipt_id: "REC-S13-ADV-2",
      source_digest: advCand2.source_snapshot_digest,
    };
    const s13Adv2Digest = designReceiptRegistry.registerReceipt(mockS13Adv2, DESIGN_REGISTRAR_TOKEN);

    try {
      await withClient(async (client) => {
        // Case 1: Unenrolled key in decision request
        const unenrolledRes = await client.callTool({
          name: "cdas_request_human_decision",
          arguments: {
            root: tempDir,
            candidate_id: "CAND-ADV",
            target_environment: "PRODUCTION",
            release_scope: "REPO",
            decision: "AUTHORIZED",
            justification: "Trying to submit with attacker key",
            policy_id: "POL-STAGE14-ADV",
            reviewer_id: "attacker",
            public_key_id: "ATTACKER-KEY-999",
            stage13_receipt_id: "REC-S13-ADV",
            stage13_receipt_digest: s13AdvDigest,
            artifact_digest: "2".repeat(64),
            config_digest: "3".repeat(64),
          },
        });

        expect(unenrolledRes.isError).toBe(true);
        const unenrolledParsed = JSON.parse(
          (unenrolledRes.content as Array<{ text: string }>)[0]!.text
        );
        expect(unenrolledParsed.status).toBe("FAIL");
        expect(unenrolledParsed.reasonCodes).toContain("KEY_NOT_ACTIVE_OR_ENROLLED");

        // Issue valid challenge
        const reqRes = await client.callTool({
          name: "cdas_request_human_decision",
          arguments: {
            root: tempDir,
            candidate_id: "CAND-ADV",
            target_environment: "PRODUCTION",
            release_scope: "REPO",
            decision: "AUTHORIZED",
            justification: "Legitimate review request for candidate CAND-ADV",
            policy_id: "POL-STAGE14-ADV",
            reviewer_id: "reviewer-bob",
            public_key_id: "REV-01",
            stage13_receipt_id: "REC-S13-ADV",
            stage13_receipt_digest: s13AdvDigest,
            artifact_digest: "2".repeat(64),
            config_digest: "3".repeat(64),
          },
        });
        const reqParsed = JSON.parse(
          (reqRes.content as Array<{ text: string }>)[0]!.text
        );
        const challenge = reqParsed.details.challenge;
        const decisionReq = reqParsed.details.decision_request;

        const display = renderTrustedReviewDisplay(decisionReq);
        const payload: SignedDecisionPayload = {
          schema: "cdas.signed_decision_payload.v1",
          decision_request: decisionReq,
          review_display_hash: display.review_display_hash,
          signed_at: new Date().toISOString(),
        };

        // Case 2: Forged signature using attacker key
        const { signatureB64: forgedSig } = signDecisionPayload(
          payload,
          attackerKeyPair.privateKeyPkcs8DerB64
        );


        const forgedRes = await client.callTool({
          name: "cdas_submit_human_decision",
          arguments: {
            root: tempDir,
            challenge_id: challenge.challenge_id,
            payload,
            signature: forgedSig,
          },
        });

        expect(forgedRes.isError).toBe(true);
        const forgedParsed = JSON.parse(
          (forgedRes.content as Array<{ text: string }>)[0]!.text
        );
        expect(forgedParsed.reasonCodes).toContain("INVALID_CRYPTOGRAPHIC_SIGNATURE");

        // Case 3: Replay attack with same challenge
        const req2Res = await client.callTool({
          name: "cdas_request_human_decision",
          arguments: {
            root: tempDir,
            candidate_id: "CAND-ADV-2",
            target_environment: "PRODUCTION",
            release_scope: "REPO",
            decision: "AUTHORIZED",
            justification: "Legitimate review request 2 for replay testing",
            policy_id: "POL-STAGE14-ADV",
            reviewer_id: "reviewer-bob",
            public_key_id: "REV-01",
            stage13_receipt_id: "REC-S13-ADV-2",
            stage13_receipt_digest: s13Adv2Digest,
            artifact_digest: "2".repeat(64),
            config_digest: "3".repeat(64),
          },
        });
        const req2Parsed = JSON.parse(
          (req2Res.content as Array<{ text: string }>)[0]!.text
        );
        const challenge2 = req2Parsed.details.challenge;
        const decisionReq2 = req2Parsed.details.decision_request;

        const display2 = renderTrustedReviewDisplay(decisionReq2);
        const payload2: SignedDecisionPayload = {
          schema: "cdas.signed_decision_payload.v1",
          decision_request: decisionReq2,
          review_display_hash: display2.review_display_hash,
          signed_at: new Date().toISOString(),
        };

        const { signatureB64: legitimateSig } = signDecisionPayload(
          payload2,
          reviewerKeyPair.privateKeyPkcs8DerB64
        );

        // First submission succeeds
        const legitRes = await client.callTool({
          name: "cdas_submit_human_decision",
          arguments: {
            root: tempDir,
            challenge_id: challenge2.challenge_id,
            payload: payload2,
            signature: legitimateSig,
          },
        });
        expect(legitRes.isError).toBeFalsy();

        // Second submission of the same challenge replay must fail closed
        const replayRes = await client.callTool({
          name: "cdas_submit_human_decision",
          arguments: {
            root: tempDir,
            challenge_id: challenge2.challenge_id,
            payload: payload2,
            signature: legitimateSig,
          },
        });
        expect(replayRes.isError).toBe(true);
        const replayParsed = JSON.parse(
          (replayRes.content as Array<{ text: string }>)[0]!.text
        );
        expect(replayParsed.reasonCodes).toContain("CHALLENGE_REPLAY_DETECTED");
      });
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  describe("Stage 14 Targeted Adversarial Falsification & Gate Integrity", () => {
    const reviewerKeyPair = generateEd25519KeyPair();
    const adminKey1 = generateEd25519KeyPair();
    const adminKey2 = generateEd25519KeyPair();

    function createValidPolicy(): ReleasePolicy {
      return {
        schema: "cdas.release_policy.v1",
        policy_id: "POL-TARGETED-ADV",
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
            principal_id: "admin-one",
            role: "SECURITY_ADMIN",
            algorithm: "Ed25519",
            public_key_spki_der_b64: adminKey1.publicKeySpkiDerB64,
            enrolled_at: "2026-01-01T00:00:00.000Z",
            expires_at: "2030-01-01T00:00:00.000Z",
            status: "ACTIVE",
          },
          {
            key_id: "ADMIN-02",
            principal_id: "admin-two",
            role: "SECURITY_ADMIN",
            algorithm: "Ed25519",
            public_key_spki_der_b64: adminKey2.publicKeySpkiDerB64,
            enrolled_at: "2026-01-01T00:00:00.000Z",
            expires_at: "2030-01-01T00:00:00.000Z",
            status: "ACTIVE",
          },
          {
            key_id: "REV-01",
            principal_id: "reviewer-bob",
            role: "RELEASE_OFFICER",
            algorithm: "Ed25519",
            public_key_spki_der_b64: reviewerKeyPair.publicKeySpkiDerB64,
            enrolled_at: "2026-01-01T00:00:00.000Z",
            expires_at: "2030-01-01T00:00:00.000Z",
            status: "ACTIVE",
          },
        ],
        admin_quorum_required: 2,
      };
    }

    function createMockStage13Receipt(
      receiptId: string,
      sourceDigest: string,
      gateStatus: "PASS" | "FAIL" = "PASS"
    ): DesignEvaluationReceipt {
      return {
        schema: "cdas.design_evaluation_receipt.v1",
        receipt_id: receiptId,
        created_at: new Date().toISOString(),
        source_digest: sourceDigest,
        tool: "cdas.design@stage-13",
        hard_gates: {
          clean: gateStatus === "PASS",
          results: [
            {
              gate_id: "ARCHITECTURE_CONSTRAINTS",
              status: gateStatus,
              reason: gateStatus === "PASS" ? "Clean" : "Violation detected in forbidden boundary",
              findings: [],
            },
          ],
        },
        raw_metrics: {
          modules: [],
          overall: {
            total_modules: 1,
            avg_instability: 0,
            max_cyclomatic_complexity: 1,
            avg_change_amplification: 1,
            dependency_depth: 0,
            attack_surface: {
              total_endpoints: 0,
              unverified_endpoints: 0,
              total_consumers: 0,
              trust_boundary_crossings: 0,
              unresolved_flows: 0,
              raw_score: 0,
              normalized_score: 0,
            },
          },
        },
        complexity_budgets: { clean: true, evaluations: [] },
        failure_paths: {
          clean: true,
          completeness: "EXHAUSTIVE",
          paths_enumerated: 0,
          unhandled_critical_paths: 0,
          category_coverage: {},
        },
        alternatives_comparison: {
          status: "NOT_PERFORMED",
          reason: null,
          selected_alternative: null,
          alternatives: [],
        },
        fitness: {
          scores: {
            correctness: 100,
            security: 100,
            reliability: 100,
            changeability: 100,
            complexity: 100,
            performance: 100,
            consistency: 100,
            weighted_total: 100,
          },
          status: gateStatus === "PASS" ? "PASS" : "FAIL",
        },
        overall_result: gateStatus === "PASS" ? "PASS" : "FAIL",
        releaseAuthorization: "BLOCKED_PENDING_STAGE_14",
      };
    }

    it("rejects submission when Stage 13 receipt is missing (STAGE13_RECEIPT_NOT_FOUND)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-s13-missing-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const a = 1;\n");
      writeFileSync(
        join(tempDir, ".cdas", "release", "policy.json"),
        JSON.stringify(createValidPolicy(), null, 2)
      );

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-ADV-MISSING",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Valid justification for missing S13 receipt test",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
              stage13_receipt_id: "REC-NONEXISTENT-999",
              stage13_receipt_digest: "a".repeat(64),
              artifact_digest: "2".repeat(64),
              config_digest: "3".repeat(64),
            },
          });
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          const challenge = reqParsed.details.challenge;
          const decisionReq = reqParsed.details.decision_request;

          const display = renderTrustedReviewDisplay(decisionReq);
          const payload: SignedDecisionPayload = {
            schema: "cdas.signed_decision_payload.v1",
            decision_request: decisionReq,
            review_display_hash: display.review_display_hash,
            signed_at: new Date().toISOString(),
          };
          const { signatureB64 } = signDecisionPayload(payload, reviewerKeyPair.privateKeyPkcs8DerB64);

          const submitRes = await client.callTool({
            name: "cdas_submit_human_decision",
            arguments: {
              root: tempDir,
              challenge_id: challenge.challenge_id,
              payload,
              signature: signatureB64,
            },
          });

          expect(submitRes.isError).toBe(true);
          const submitParsed = JSON.parse((submitRes.content as Array<{ text: string }>)[0]!.text);
          expect(submitParsed.reasonCodes).toContain("STAGE13_RECEIPT_NOT_FOUND");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("refuses signed submission on non-waivable Python coverage even when policy omits that gate", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-gate-fail-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const b = 2;\n");
      writeFileSync(join(tempDir, "app.py"), "def handler(): return 1\n");
      writeFileSync(
        join(tempDir, ".cdas", "release", "policy.json"),
        JSON.stringify(createValidPolicy(), null, 2)
      );

      const cand = resolveReleaseCandidate({
        root: tempDir,
        candidateId: "CAND-ADV-FAIL-GATE",
        targetEnvironment: "PRODUCTION",
        stage13ReceiptId: "REC-FAIL-GATE-001",
        stage13ReceiptDigest: "1".repeat(64),
        artifactDigest: "2".repeat(64),
        configDigest: "3".repeat(64),
      }).candidate;

      const failedS13 = createMockStage13Receipt(
        "REC-FAIL-GATE-001",
        cand.source_snapshot_digest,
        "PASS"
      );
      failedS13.hard_gates.clean = false;
      failedS13.hard_gates.results.push({
        gate_id: PYTHON_ARCHITECTURE_COVERAGE_GATE,
        status: "NOT_PERFORMED",
        reason: "Python architecture analysis NOT_PERFORMED",
        findings: [{ location: null, message: "Python architecture analysis NOT_PERFORMED", severity: "BLOCKING" }],
      });
      const failedDigest = designReceiptRegistry.registerReceipt(failedS13, DESIGN_REGISTRAR_TOKEN);

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-ADV-FAIL-GATE",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Attempting to authorize candidate with failed architecture constraints",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
              stage13_receipt_id: "REC-FAIL-GATE-001",
              stage13_receipt_digest: failedDigest,
              artifact_digest: "2".repeat(64),
              config_digest: "3".repeat(64),
            },
          });
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          const challenge = reqParsed.details.challenge;
          const decisionReq = reqParsed.details.decision_request;

          const display = renderTrustedReviewDisplay(decisionReq);
          const payload: SignedDecisionPayload = {
            schema: "cdas.signed_decision_payload.v1",
            decision_request: decisionReq,
            review_display_hash: display.review_display_hash,
            signed_at: new Date().toISOString(),
          };
          const { signatureB64 } = signDecisionPayload(payload, reviewerKeyPair.privateKeyPkcs8DerB64);

          const submitRes = await client.callTool({
            name: "cdas_submit_human_decision",
            arguments: {
              root: tempDir,
              challenge_id: challenge.challenge_id,
              payload,
              signature: signatureB64,
            },
          });

          expect(submitRes.isError).toBe(true);
          const submitParsed = JSON.parse((submitRes.content as Array<{ text: string }>)[0]!.text);
          expect(submitParsed.reasonCodes).toContain("NON_WAIVABLE_VIOLATION");
          expect(submitParsed.reasonCodes.some((reason: string) => reason.includes(PYTHON_ARCHITECTURE_COVERAGE_GATE))).toBe(true);
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("rejects submission when Stage 13 receipt digest is zero-filled or substituted (STAGE13_RECEIPT_DIGEST_MISMATCH)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-digest-sub-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const c = 3;\n");
      writeFileSync(
        join(tempDir, ".cdas", "release", "policy.json"),
        JSON.stringify(createValidPolicy(), null, 2)
      );

      const cand = resolveReleaseCandidate({
        root: tempDir,
        candidateId: "CAND-ADV-DIGEST-SUB",
        targetEnvironment: "PRODUCTION",
        stage13ReceiptId: "REC-REAL-S13",
        stage13ReceiptDigest: "1".repeat(64),
        artifactDigest: "2".repeat(64),
        configDigest: "3".repeat(64),
      }).candidate;

      const realS13 = createMockStage13Receipt(
        "REC-REAL-S13",
        cand.source_snapshot_digest,
        "PASS"
      );
      designReceiptRegistry.registerReceipt(realS13, DESIGN_REGISTRAR_TOKEN);

      try {
        await withClient(async (client) => {
          // Zero-filled digest substitution in request
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-ADV-DIGEST-SUB",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Testing zero-filled digest substitution rejection",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
              stage13_receipt_id: "REC-REAL-S13",
              stage13_receipt_digest: "0".repeat(64), // Malicious zero-filled digest
              artifact_digest: "2".repeat(64),
              config_digest: "3".repeat(64),
            },
          });
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          const challenge = reqParsed.details.challenge;
          const decisionReq = reqParsed.details.decision_request;

          const display = renderTrustedReviewDisplay(decisionReq);
          const payload: SignedDecisionPayload = {
            schema: "cdas.signed_decision_payload.v1",
            decision_request: decisionReq,
            review_display_hash: display.review_display_hash,
            signed_at: new Date().toISOString(),
          };
          const { signatureB64 } = signDecisionPayload(payload, reviewerKeyPair.privateKeyPkcs8DerB64);

          const submitRes = await client.callTool({
            name: "cdas_submit_human_decision",
            arguments: {
              root: tempDir,
              challenge_id: challenge.challenge_id,
              stage13_receipt_id: "REC-REAL-S13",
              payload,
              signature: signatureB64,
            },
          });

          expect(submitRes.isError).toBe(true);
          const submitParsed = JSON.parse((submitRes.content as Array<{ text: string }>)[0]!.text);
          expect(submitParsed.reasonCodes).toContain("STAGE13_RECEIPT_DIGEST_MISMATCH");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("rejects submission when review display hash is mismatched (CANONICAL_DISPLAY_MISMATCH)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-display-mismatch-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const d = 4;\n");
      writeFileSync(
        join(tempDir, ".cdas", "release", "policy.json"),
        JSON.stringify(createValidPolicy(), null, 2)
      );

      const cand = resolveReleaseCandidate({
        root: tempDir,
        candidateId: "CAND-ADV-DISPLAY",
        targetEnvironment: "PRODUCTION",
        stage13ReceiptId: "REC-DISPLAY-S13",
        stage13ReceiptDigest: "1".repeat(64),
        artifactDigest: "2".repeat(64),
        configDigest: "3".repeat(64),
      }).candidate;

      const realS13 = createMockStage13Receipt(
        "REC-DISPLAY-S13",
        cand.source_snapshot_digest,
        "PASS"
      );
      const digest = designReceiptRegistry.registerReceipt(realS13, DESIGN_REGISTRAR_TOKEN);

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-ADV-DISPLAY",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Legitimate justification for display hash mismatch test",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
              stage13_receipt_id: "REC-DISPLAY-S13",
              stage13_receipt_digest: digest,
              artifact_digest: "2".repeat(64),
              config_digest: "3".repeat(64),
            },
          });
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          const challenge = reqParsed.details.challenge;
          const decisionReq = reqParsed.details.decision_request;

          // Intentionally inject forged / mismatched review display hash
          const payload: SignedDecisionPayload = {
            schema: "cdas.signed_decision_payload.v1",
            decision_request: decisionReq,
            review_display_hash: "e".repeat(64), // Mismatched hash!
            signed_at: new Date().toISOString(),
          };
          const { signatureB64 } = signDecisionPayload(payload, reviewerKeyPair.privateKeyPkcs8DerB64);

          const submitRes = await client.callTool({
            name: "cdas_submit_human_decision",
            arguments: {
              root: tempDir,
              challenge_id: challenge.challenge_id,
              stage13_receipt_id: "REC-DISPLAY-S13",
              payload,
              signature: signatureB64,
            },
          });

          expect(submitRes.isError).toBe(true);
          const submitParsed = JSON.parse((submitRes.content as Array<{ text: string }>)[0]!.text);
          expect(submitParsed.reasonCodes).toContain("CANONICAL_DISPLAY_MISMATCH");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("fails closed when trust policy is absent / uninitialized (POLICY_UNINITIALIZED)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-no-policy-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const e = 5;\n");
      // Intentionally do NOT create .cdas/release/policy.json

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-ADV-NO-POLICY",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Attempting decision request with no policy initialized",
              policy_id: "POL-NONEXISTENT",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
            },
          });

          expect(reqRes.isError).toBe(true);
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          expect(reqParsed.status).toBe("FAIL");
          expect(JSON.stringify(reqParsed)).toContain("POLICY_UNINITIALIZED");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("fails closed when production policy has insufficient admin quorum (INSUFFICIENT_ADMIN_QUORUM)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-low-quorum-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const f = 6;\n");

      // Policy targeting PRODUCTION with quorum 1 and only 1 admin key
      const badPolicy: ReleasePolicy = {
        ...createValidPolicy(),
        admin_quorum_required: 1,
        enrolled_keys: createValidPolicy().enrolled_keys.filter((k) => k.key_id !== "ADMIN-02"),
      };
      writeFileSync(
        join(tempDir, ".cdas", "release", "policy.json"),
        JSON.stringify(badPolicy, null, 2)
      );

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-ADV-LOW-QUORUM",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Attempting decision request with insufficient admin quorum",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
            },
          });

          expect(reqRes.isError).toBe(true);
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          expect(reqParsed.status).toBe("FAIL");
          expect(JSON.stringify(reqParsed)).toContain("INSUFFICIENT_ADMIN_QUORUM");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("fails closed when artifact digest is missing and cannot be measured (MISSING_ARTIFACT_DIGEST)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-no-artifact-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(tempDir, ".cdas", "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const a = 1;\n");
      writeFileSync(
        join(tempDir, ".cdas", "release", "policy.json"),
        JSON.stringify(createValidPolicy(), null, 2)
      );

      const s13 = createMockStage13Receipt("REC-S13-TEST", "a".repeat(64), "PASS");
      designReceiptRegistry.registerReceipt(s13, DESIGN_REGISTRAR_TOKEN);

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              candidate_id: "CAND-NO-ARTIFACT",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Testing missing artifact rejection",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
              stage13_receipt_id: "REC-S13-TEST",
              stage13_receipt_digest: "b".repeat(64),
              // artifact_digest omitted and no dist/ exists!
            },
          });

          expect(reqRes.isError).toBe(true);
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          expect(reqParsed.status).toBe("FAIL");
          expect(reqParsed.reasonCodes).toContain("MISSING_ARTIFACT_DIGEST");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("fails closed when configuration digest is missing and cannot be measured (MISSING_CONFIG_DIGEST)", async () => {
      const tempDir = join(tmpdir(), `cdas-adv-no-config-${Date.now()}`);
      const releaseDir = join(tmpdir(), `cdas-adv-no-config-rel-${Date.now()}`);
      mkdirSync(tempDir, { recursive: true });
      mkdirSync(join(releaseDir, "release"), { recursive: true });
      writeFileSync(join(tempDir, "index.ts"), "export const a = 1;\n");
      writeFileSync(
        join(releaseDir, "release", "policy.json"),
        JSON.stringify(createValidPolicy(), null, 2)
      );

      const s13 = createMockStage13Receipt("REC-S13-TEST", "a".repeat(64), "PASS");
      designReceiptRegistry.registerReceipt(s13, DESIGN_REGISTRAR_TOKEN);

      try {
        await withClient(async (client) => {
          const reqRes = await client.callTool({
            name: "cdas_request_human_decision",
            arguments: {
              root: tempDir,
              release_dir: join(releaseDir, "release"),
              candidate_id: "CAND-NO-CONFIG",
              target_environment: "PRODUCTION",
              release_scope: "REPO",
              decision: "AUTHORIZED",
              justification: "Testing missing configuration rejection",
              policy_id: "POL-TARGETED-ADV",
              reviewer_id: "reviewer-bob",
              public_key_id: "REV-01",
              stage13_receipt_id: "REC-S13-TEST",
              stage13_receipt_digest: "b".repeat(64),
              artifact_digest: "2".repeat(64),
              // config_digest omitted and no policy.json or package.json exists in tempDir root
            },
          });

          expect(reqRes.isError).toBe(true);
          const reqParsed = JSON.parse((reqRes.content as Array<{ text: string }>)[0]!.text);
          expect(reqParsed.status).toBe("FAIL");
          expect(reqParsed.reasonCodes).toContain("MISSING_CONFIG_DIGEST");
        });
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
        rmSync(releaseDir, { recursive: true, force: true });
      }
    });
  });
});
