import { describe, expect, it } from "vitest";
import { EvidenceOutcomeSchema, parseEvidenceOutcome } from "../src/result-status.js";

describe("shared evidence outcomes", () => {
  it("validates all six outcomes without conflating readiness or authorization", () => {
    for (const status of ["PASS", "FAIL", "INCONCLUSIVE", "NOT_TESTED", "NOT_APPLICABLE", "ERROR"] as const)
      expect(EvidenceOutcomeSchema.parse(status)).toBe(status);
    expect(EvidenceOutcomeSchema.safeParse("READY").success).toBe(false);
    expect(EvidenceOutcomeSchema.safeParse("APPROVED").success).toBe(false);
  });

  it("maps legacy skipped spellings to NOT_TESTED and never defaults unknown values to PASS", () => {
    expect(parseEvidenceOutcome("SKIPPED")).toBe("NOT_TESTED");
    expect(parseEvidenceOutcome("NOT_PERFORMED")).toBe("NOT_TESTED");
    expect(parseEvidenceOutcome("scanner exited 0")).toBeNull();
  });
});
