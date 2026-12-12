import { DesignEvaluationReceipt } from "@cdas/design";

export function createMockDesignReceipt(options: {
  receiptId: string;
  sourceDigest: string;
  gates?: Array<{ gate_id: string; status: "PASS" | "FAIL"; reason: string }>;
  overallResult?: "PASS" | "FAIL" | "INCONCLUSIVE" | "NEEDS_SPECIFICATION";
  createdAt?: string;
  tool?: string;
  releaseAuthorization?: string;
}): DesignEvaluationReceipt {
  return {
    schema: "cdas.design_evaluation_receipt.v1",
    receipt_id: options.receiptId,
    created_at: options.createdAt ?? "2026-10-20T12:00:00.000Z",
    source_digest: options.sourceDigest,
    tool: (options.tool ?? "cdas.design@stage-13") as "cdas.design@stage-13",
    hard_gates: {
      clean: options.gates ? options.gates.every((g) => g.status === "PASS") : true,
      results: (
        options.gates ?? [
          {
            gate_id: "ARCHITECTURE_CONSTRAINTS",
            status: "PASS",
            reason: "Passed constraints",
          },
        ]
      ).map((g) => ({
        gate_id: g.gate_id,
        status: g.status,
        reason: g.reason,
        findings: [],
      })),
    },
    raw_metrics: {
      modules: [],
      overall: {
        total_modules: 1,
        avg_instability: 0.5,
        max_cyclomatic_complexity: 5,
        avg_change_amplification: 1,
        dependency_depth: 2,
        attack_surface: {
          total_endpoints: 1,
          unverified_endpoints: 0,
          total_consumers: 1,
          trust_boundary_crossings: 0,
          unresolved_flows: 0,
          raw_score: 10,
          normalized_score: 10,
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
      paths_enumerated: 1,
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
    overall_result: options.overallResult ?? "PASS",
    releaseAuthorization: "BLOCKED_PENDING_STAGE_14",
  };
}
