import { describe, it, expect } from "vitest";
import {
  validateWaiver,
  validateWaivers,
  computeWaiversDigest,
  WaiverValidationError,
} from "../src/waivers.js";
import { Waiver, ReleasePolicy, ReleaseCandidate } from "../src/schemas.js";

describe("Stage 14 Waiver Scoping, Precedence & Non-Waivable Gates", () => {
  const policy: ReleasePolicy = {
    schema: "cdas.release_policy.v1",
    policy_id: "POL-001",
    version: 1,
    prev_policy_digest: null,
    target_environments: ["PRODUCTION"],
    mandatory_hard_gates: ["ARCHITECTURE_CONSTRAINTS", "STRUCTURAL_CYCLES", "EXPECTED_OUTCOMES"],
    non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
    challenge_ttl_seconds: 900,
    receipt_ttl_seconds: 86400,
    clock_skew_tolerance_seconds: 30,
    enrolled_keys: [],
    admin_quorum_required: 1,
  };

  const candidate: ReleaseCandidate = {
    schema: "cdas.release_candidate.v1",
    candidate_id: "CAND-001",
    codebase_id: "codebase-1",
    source_mode: "GIT",
    source_snapshot_digest: "a".repeat(64),
    manifest_digest: "b".repeat(64),
    git_commit: "c".repeat(40),
    config_digest: "d".repeat(64),
    stage13_receipt_id: "REC-13",
    stage13_receipt_digest: "e".repeat(64),
    artifact_digest: "f".repeat(64),
    target_environment: "PRODUCTION",
    release_scope: "REPO",
    created_at: "2026-10-20T12:00:00.000Z",
  };

  const validWaiver: Waiver = {
    schema: "cdas.waiver.v1",
    waiver_id: "W-001",
    gate_id: "EXPECTED_OUTCOMES",
    candidate_id: "CAND-001",
    source_snapshot_digest: "a".repeat(64),
    policy_version: 1,
    justification: "Temporary exception for migration phase with active monitoring",
    compensating_controls: ["MANUAL_AUDIT_LOG_CHECK"],
    requesting_identity: "dev-lead-1",
    authorizing_role: "RELEASE_OFFICER",
    expires_at: "2027-10-20T12:00:00.000Z",
    created_at: "2026-10-20T12:00:00.000Z",
  };

  it("validates a properly scoped and permitted waiver", () => {
    expect(() => validateWaiver(validWaiver, policy, candidate)).not.toThrow();
    const digest = validateWaivers([validWaiver], policy, candidate);
    expect(digest).toBe(computeWaiversDigest([validWaiver]));
  });

  it("strictly rejects attempts to waive a non-waivable gate (NON_WAIVABLE_GATE_VIOLATION)", () => {
    const nonWaivableWaiver: Waiver = {
      ...validWaiver,
      gate_id: "ARCHITECTURE_CONSTRAINTS", // non-waivable in policy!
    };

    expect(() => validateWaiver(nonWaivableWaiver, policy, candidate)).toThrow(
      WaiverValidationError
    );
    try {
      validateWaiver(nonWaivableWaiver, policy, candidate);
    } catch (err) {
      expect((err as WaiverValidationError).code).toBe("NON_WAIVABLE_GATE_VIOLATION");
    }
  });

  it("rejects waiver with candidate ID mismatch", () => {
    const wrongCandWaiver: Waiver = {
      ...validWaiver,
      candidate_id: "CAND-OTHER",
    };
    expect(() => validateWaiver(wrongCandWaiver, policy, candidate)).toThrow(
      WaiverValidationError
    );
  });

  it("rejects waiver with source snapshot digest mismatch", () => {
    const wrongSourceWaiver: Waiver = {
      ...validWaiver,
      source_snapshot_digest: "9".repeat(64),
    };
    expect(() => validateWaiver(wrongSourceWaiver, policy, candidate)).toThrow(
      WaiverValidationError
    );
  });

  it("rejects expired waiver", () => {
    const expiredWaiver: Waiver = {
      ...validWaiver,
      expires_at: "2020-01-01T00:00:00.000Z", // expired!
    };
    expect(() => validateWaiver(expiredWaiver, policy, candidate)).toThrow(
      WaiverValidationError
    );
  });
});
