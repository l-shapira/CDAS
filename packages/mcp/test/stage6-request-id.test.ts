import { describe, expect, it } from "vitest";
import { evaluateDesignTool } from "../src/stage13.js";
import { validateFindingTool } from "../src/stage12.js";
import { getDecisionReceiptTool } from "../src/stage14.js";
import { repoOf } from "../../repo-intel/test/fixtures.js";
import { captureReviewStage0, dedePolicyIdentity, withDedeReview } from "../src/dede.js";
import { withStage0 } from "../src/stage0.js";

async function withExport<T>(root: string, fn: () => Promise<T>): Promise<T> {
  const intake = await captureReviewStage0(root);
  return withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity() }, fn));
}

describe("Stage 6: Process-Global requestId Determinism (Decision D6)", () => {
  it("Stage 13 (cdas_evaluate_design): same input twice produces same requestId, different input produces different requestId", async () => {
    const root1 = repoOf("node-express");
    const root2 = repoOf("node-multi");

    const r1 = await withExport(root1, () => evaluateDesignTool({ root: root1 }));
    const r2 = await withExport(root1, () => evaluateDesignTool({ root: root1 }));
    const r3 = await withExport(root2, () => evaluateDesignTool({ root: root2 }));

    const id1 = JSON.parse(r1.text).requestId;
    const id2 = JSON.parse(r2.text).requestId;
    const id3 = JSON.parse(r3.text).requestId;

    expect(id1).toMatch(/^req-eval-design-[0-9a-f]{12}$/);
    expect(id2).toBe(id1);
    expect(id3).not.toBe(id1);
  });

  it("Stage 12 (cdas_validate_finding): same input twice produces same requestId, different input produces different requestId", async () => {
    const root = repoOf("node-express");
    const input1 = { root, finding_id: "FIND-1", authorization_id: "AUTH-1", target_id: "pkg:npm/foo", hypothesis: "hyp-1" };
    const input2 = { root, finding_id: "FIND-2", authorization_id: "AUTH-1", target_id: "pkg:npm/foo", hypothesis: "hyp-1" };

    const r1 = await withExport(root, () => validateFindingTool(input1));
    const r2 = await withExport(root, () => validateFindingTool(input1));
    const r3 = await withExport(root, () => validateFindingTool(input2));

    const id1 = JSON.parse(r1.text).requestId;
    const id2 = JSON.parse(r2.text).requestId;
    const id3 = JSON.parse(r3.text).requestId;

    expect(id1).toMatch(/^req-val-[0-9a-f]{12}$/);
    expect(id2).toBe(id1);
    expect(id3).not.toBe(id1);
  });

  it("Stage 14 (cdas_get_decision_receipt): same input twice produces same requestId, different input produces different requestId", async () => {
    const root = repoOf("node-express");
    const input1 = { root, receipt_id: "REC-1" };
    const input2 = { root, receipt_id: "REC-2" };

    const r1 = await getDecisionReceiptTool(input1);
    const r2 = await getDecisionReceiptTool(input1);
    const r3 = await getDecisionReceiptTool(input2);

    const id1 = JSON.parse(r1.text).requestId;
    const id2 = JSON.parse(r2.text).requestId;
    const id3 = JSON.parse(r3.text).requestId;

    expect(id1).toMatch(/^req-get-receipt-[0-9a-f]{12}$/);
    expect(id2).toBe(id1);
    expect(id3).not.toBe(id1);
  });
});
