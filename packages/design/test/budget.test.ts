import { describe, expect, it } from "vitest";
import { evaluateComplexityBudgets, type CodebaseFacts } from "../src/budget.js";
import type { ComplexityBudget } from "../src/schemas.js";

describe("Stage 13 Complexity Budgets", () => {
  const sampleFacts: CodebaseFacts = {
    repository: {
      abstractions: 5,
      interfaces: 8,
      dependencies: 4,
      services: 2,
      configuration: 1,
      data_stores: 1,
      async_boundaries: 3,
      serialization_boundaries: 2,
      deployment_units: 1,
      failure_modes: 4,
    },
    components: [
      {
        path: "pkg/a.ts",
        abstractions: 3,
        interfaces: 4,
        dependencies: 2,
        async_boundaries: 2,
        serialization_boundaries: 1,
        failure_modes: 2,
      },
      {
        path: "pkg/b.ts",
        abstractions: 2,
        interfaces: 4,
        dependencies: 3,
        async_boundaries: 1,
        serialization_boundaries: 1,
        failure_modes: 2,
      },
    ],
  };

  it("passes when all dimensions are within or exactly at declared limits in PER_REPOSITORY scope", () => {
    const budgets: ComplexityBudget[] = [
      { dimension: "services", limit: 2, scope: "PER_REPOSITORY", severity: "BLOCKING" },
      { dimension: "dependencies", limit: 10, scope: "PER_REPOSITORY", severity: "BLOCKING" },
      { dimension: "data_stores", limit: 2, scope: "PER_REPOSITORY", severity: "BLOCKING" },
    ];

    const result = evaluateComplexityBudgets(sampleFacts, budgets);
    expect(result.clean).toBe(true);
    expect(result.gateResult.status).toBe("PASS");
    expect(result.evaluations.every((e) => e.status === "PASS")).toBe(true);
  });

  it("fails hard gate when a blocking budget is exceeded in PER_REPOSITORY scope", () => {
    const budgets: ComplexityBudget[] = [
      { dimension: "services", limit: 1, scope: "PER_REPOSITORY", severity: "BLOCKING" }, // observed 2 > limit 1
      { dimension: "dependencies", limit: 10, scope: "PER_REPOSITORY", severity: "BLOCKING" },
    ];

    const result = evaluateComplexityBudgets(sampleFacts, budgets);
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("FAIL");
    expect(result.evaluations.find((e) => e.dimension === "services")?.status).toBe("FAIL");
  });

  it("evaluates budgets under PER_COMPONENT scope correctly", () => {
    const budgets: ComplexityBudget[] = [
      { dimension: "dependencies", limit: 2, scope: "PER_COMPONENT", severity: "BLOCKING" }, // pkg/b has 3 > limit 2
    ];

    const result = evaluateComplexityBudgets(sampleFacts, budgets);
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("FAIL");
    expect(result.evaluations[0]!.message).toContain("per component (max in 'pkg/b.ts') (3 > 2");
  });

  it("emits advisory finding without blocking gate when severity is ADVISORY", () => {
    const budgets: ComplexityBudget[] = [
      { dimension: "abstractions", limit: 2, scope: "PER_REPOSITORY", severity: "ADVISORY" }, // observed 5 > limit 2
      { dimension: "services", limit: 5, scope: "PER_REPOSITORY", severity: "BLOCKING" },
    ];

    const result = evaluateComplexityBudgets(sampleFacts, budgets);
    expect(result.clean).toBe(true);
    expect(result.gateResult.status).toBe("PASS");
    const absEval = result.evaluations.find((e) => e.dimension === "abstractions")!;
    expect(absEval.status).toBe("FAIL");
    expect(absEval.severity).toBe("ADVISORY");
  });
});
