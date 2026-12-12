import { describe, it, expect } from "vitest";
import {
  ReleaseCandidateSchema,
  DecisionRequestSchema,
  SignedDecisionPayloadSchema,
  DecisionReceiptSchema,
  WaiverSchema,
  ReleasePolicySchema,
  DOMAIN_SEPARATION_PREFIX,
} from "../src/schemas.js";

describe("Stage 14 Schemas & Strict Types", () => {
  it("enforces DOMAIN_SEPARATION_PREFIX invariant", () => {
    expect(DOMAIN_SEPARATION_PREFIX).toBe("CDAS-STAGE14-DECISION-PAYLOAD-V1:\n");
  });

  it("validates strict ReleaseCandidate schema", () => {
    const validCandidate = {
      schema: "cdas.release_candidate.v1",
      candidate_id: "CAND-1234567890abcdef",
      codebase_id: "codebase-1234567890ab",
      source_mode: "GIT",
      source_snapshot_digest: "a".repeat(64),
      manifest_digest: "b".repeat(64),
      git_commit: "c".repeat(40),
      config_digest: "d".repeat(64),
      stage13_receipt_id: "REC-STAGE13-123",
      stage13_receipt_digest: "e".repeat(64),
      artifact_digest: "f".repeat(64),
      target_environment: "PRODUCTION",
      release_scope: "REPO",
      created_at: "2026-10-20T12:00:00.000Z",
    };

    const parsed = ReleaseCandidateSchema.parse(validCandidate);
    expect(parsed.candidate_id).toBe("CAND-1234567890abcdef");

    // Rejects invalid sha256
    expect(() =>
      ReleaseCandidateSchema.parse({
        ...validCandidate,
        source_snapshot_digest: "not-a-hash",
      })
    ).toThrow();

    // Rejects invalid git_commit format
    expect(() =>
      ReleaseCandidateSchema.parse({
        ...validCandidate,
        git_commit: "not-40-chars",
      })
    ).toThrow();
  });

  it("validates strict Waiver schema and rejects short justifications", () => {
    const validWaiver = {
      schema: "cdas.waiver.v1",
      waiver_id: "W-001",
      gate_id: "EXPECTED_OUTCOMES",
      candidate_id: "CAND-123",
      source_snapshot_digest: "a".repeat(64),
      policy_version: 1,
      justification: "Approved exception with compensating external load balancer safeguards",
      compensating_controls: ["WAF_RATE_LIMITING", "MANUAL_RECONCILIATION"],
      requesting_identity: "dev-lead-1",
      authorizing_role: "RELEASE_OFFICER",
      expires_at: "2026-10-21T12:00:00.000Z",
      created_at: "2026-10-20T12:00:00.000Z",
    };

    const parsed = WaiverSchema.parse(validWaiver);
    expect(parsed.waiver_id).toBe("W-001");

    // Rejects insufficient justification (<10 chars)
    expect(() =>
      WaiverSchema.parse({
        ...validWaiver,
        justification: "ok",
      })
    ).toThrow();
  });

  it("validates DecisionRequest schema", () => {
    const req = {
      schema: "cdas.decision_request.v1",
      challenge_id: "CHAL-001",
      candidate_id: "CAND-001",
      source_mode: "LOCAL_SNAPSHOT",
      source_snapshot_digest: "1".repeat(64),
      stage13_receipt_id: "REC-13-01",
      stage13_receipt_digest: "2".repeat(64),
      artifact_digest: "3".repeat(64),
      config_digest: "6".repeat(64),
      target_environment: "STAGING",
      release_scope: "COMPONENT:packages/core",
      decision: "AUTHORIZED",
      justification: "Full independent Stage 13 gate review complete and verified",
      waivers: [],
      waivers_digest: "4".repeat(64),
      policy_id: "POL-MAIN",
      policy_version: 1,
      policy_digest: "5".repeat(64),
      reviewer_id: "reviewer-alice",
      public_key_id: "KEY-001",
      nonce: "a".repeat(64),
      expires_at: "2026-10-20T12:15:00.000Z",
    };

    const parsed = DecisionRequestSchema.parse(req);
    expect(parsed.decision).toBe("AUTHORIZED");
  });

  it("exports schemas that can be parsed", () => {
    expect(SignedDecisionPayloadSchema).toBeDefined();
    expect(DecisionReceiptSchema).toBeDefined();
    expect(ReleasePolicySchema).toBeDefined();
  });
});
