import { describe, expect, it } from "vitest";
import { reconcileExpectedOutcomes } from "../src/outcomes.js";
import type { RequirementsFile } from "@cdas/requirements";

describe("Stage 13 Expected Outcomes Reconciliation", () => {
  const sampleReqs: RequirementsFile = {
    schemaVersion: "cdas.requirements.v1" as const,
    requirements: [],
    outcomes: [
      {
        outcome_id: "OUT-01",
        title: "Deterministic Parsing",
        statement: "Must parse deterministically",
        acceptance_criteria: ["AST is identical"],
        status: "APPROVED" as const,
      },
      {
        outcome_id: "OUT-02",
        title: "Error Handling",
        statement: "Must catch errors",
        acceptance_criteria: ["Logs errors"],
        status: "APPROVED" as const,
      },
    ],
  };

  it("passes when all declared expected outcomes are verified by observed test evidence", () => {
    const observed = new Set(["OUT-01", "OUT-02"]);
    const result = reconcileExpectedOutcomes(sampleReqs, observed);
    expect(result.clean).toBe(true);
    expect(result.verified_outcomes).toBe(2);
    expect(result.missing_outcomes.length).toBe(0);
    expect(result.gateResult.status).toBe("PASS");
  });

  it("fails hard gate when some declared outcomes lack observed evidence", () => {
    const observed = new Set(["OUT-01"]); // OUT-02 missing
    const result = reconcileExpectedOutcomes(sampleReqs, observed);
    expect(result.clean).toBe(false);
    expect(result.verified_outcomes).toBe(1);
    expect(result.missing_outcomes).toEqual(["OUT-02"]);
    expect(result.gateResult.status).toBe("FAIL");
    expect(result.gateResult.findings.length).toBe(1);
    expect(result.gateResult.findings[0]!.message).toContain("Expected outcome 'OUT-02' has no observed verification evidence");
  });

  it("fails closed to NEEDS_SPECIFICATION when requirements file is malformed", () => {
    const result = reconcileExpectedOutcomes(null, new Set(), {
      malformedError: "Unexpected token '}' at position 42",
    });
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("NEEDS_SPECIFICATION");
    expect(result.gateResult.findings[0]!.severity).toBe("BLOCKING");
    expect(result.gateResult.reason).toContain("Malformed requirements specification");
  });

  it("marks NOT_PERFORMED when requirements file is absent or empty", () => {
    const result = reconcileExpectedOutcomes(null, new Set());
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("NOT_PERFORMED");
    expect(result.gateResult.reason).toContain("outcome verification NOT_PERFORMED");
  });
});
