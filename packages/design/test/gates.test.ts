import { describe, expect, it } from "vitest";
import { evaluateDesignHardGates } from "../src/gates.js";
import type { HardGateResult } from "../src/schemas.js";

describe("Stage 13 Hard Gates Evaluation", () => {
  it("passes when all hard gates are PASS", () => {
    const gates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_COMPLEXITY_BUDGET", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_CRITICAL_FAILURES", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_REQUIRED_OUTCOMES", status: "PASS", reason: "clean", findings: [] },
    ];

    const result = evaluateDesignHardGates(gates);
    expect(result.clean).toBe(true);
    expect(result.overallStatus).toBe("PASS");
  });

  it("fails if any single hard gate fails, regardless of other gates", () => {
    const gates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", status: "FAIL", reason: "forbidden edge", findings: [] },
      { gate_id: "GATE_COMPLEXITY_BUDGET", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_CRITICAL_FAILURES", status: "PASS", reason: "clean", findings: [] },
    ];

    const result = evaluateDesignHardGates(gates);
    expect(result.clean).toBe(false);
    expect(result.overallStatus).toBe("FAIL");
  });

  it("fails closed to INCONCLUSIVE when a gate is INCONCLUSIVE", () => {
    const gates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_CRITICAL_FAILURES", status: "INCONCLUSIVE", reason: "truncated", findings: [] },
    ];

    const result = evaluateDesignHardGates(gates);
    expect(result.clean).toBe(false);
    expect(result.overallStatus).toBe("INCONCLUSIVE");
  });

  it("does not allow NOT_PERFORMED to produce a clean PASS", () => {
    const gates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_COMPLEXITY_BUDGET", status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_REQUIRED_OUTCOMES", status: "NOT_PERFORMED", reason: "unperformed", findings: [] },
    ];

    const result = evaluateDesignHardGates(gates);
    expect(result.clean).toBe(false);
    expect(result.overallStatus).toBe("NEEDS_SPECIFICATION");
  });

  it("fails closed to NEEDS_SPECIFICATION when requirements are malformed", () => {
    const gates: HardGateResult[] = [
      { gate_id: "GATE_REQUIRED_OUTCOMES", status: "NEEDS_SPECIFICATION", reason: "malformed JSON", findings: [] },
    ];

    const result = evaluateDesignHardGates(gates);
    expect(result.clean).toBe(false);
    expect(result.overallStatus).toBe("NEEDS_SPECIFICATION");
  });
});
