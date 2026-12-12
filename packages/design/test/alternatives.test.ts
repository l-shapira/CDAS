import { describe, expect, it, beforeEach } from "vitest";
import { compareDesignAlternatives } from "../src/alternatives.js";
import { designReceiptRegistry, DESIGN_REGISTRAR_TOKEN } from "../src/registry.js";
import type { DeclaredAlternative, DimensionScores, FitnessWeights, HardGateResult, DesignEvaluationReceipt } from "../src/schemas.js";

const baseSourceDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const baseConfigDigest = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

function makeMockReceipt(params: {
  receiptId: string;
  targetId?: string;
  sourceDigest?: string;
  configDigest?: string;
  scores?: Partial<DimensionScores>;
  gateOverrides?: Partial<HardGateResult>[];
}): DesignEvaluationReceipt {
  const targetId = params.targetId ?? "DESIGN-A-PROPOSED";
  const sourceDigest = params.sourceDigest ?? baseSourceDigest;
  const configDigest = params.configDigest ?? baseConfigDigest;

  const defaultGates: HardGateResult[] = [
    { gate_id: "GATE_ARCH_CONSTRAINTS", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", status: "PASS", reason: "clean", findings: [] },
    { gate_id: "GATE_COMPLEXITY_BUDGET", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", status: "PASS", reason: "clean", findings: [] },
    { gate_id: "GATE_CRITICAL_FAILURES", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", status: "PASS", reason: "clean", findings: [] },
    { gate_id: "GATE_REQUIRED_OUTCOMES", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", status: "PASS", reason: "clean", findings: [] },
  ];

  const results = defaultGates.map((g) => {
    const override = params.gateOverrides?.find((o) => o.gate_id === g.gate_id);
    return override ? { ...g, ...override } : g;
  });

  return {
    schema: "cdas.design_evaluation_receipt.v1",
    receipt_id: params.receiptId,
    created_at: "2026-10-20T12:00:00.000Z",
    source_digest: sourceDigest,
    tool: "cdas.design@stage-13",
    hard_gates: {
      clean: results.every((r) => r.status === "PASS"),
      results,
    },
    raw_metrics: {
      modules: [],
      overall: {
        total_modules: 5,
        avg_instability: 0.2,
        max_cyclomatic_complexity: 5,
        avg_change_amplification: 1,
        dependency_depth: 2,
        attack_surface: {
          total_endpoints: 1,
          unverified_endpoints: 0,
          total_consumers: 0,
          trust_boundary_crossings: 0,
          unresolved_flows: 0,
          raw_score: 2,
          normalized_score: 98,
        },
      },
    },
    complexity_budgets: { clean: true, evaluations: [] },
    failure_paths: {
      clean: true,
      completeness: "EXHAUSTIVE",
      paths_enumerated: 12,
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
        correctness: params.scores?.correctness ?? 90,
        security: params.scores?.security ?? 85,
        reliability: params.scores?.reliability ?? 80,
        changeability: params.scores?.changeability ?? 60,
        complexity: params.scores?.complexity ?? 70,
        performance: params.scores?.performance ?? 85,
        consistency: params.scores?.consistency ?? 90,
        weighted_total: 80,
      },
      status: "PASS",
    },
    overall_result: "PASS",
    releaseAuthorization: "BLOCKED_PENDING_STAGE_14",
  };
}

const createPassingGates = (
  targetId: string,
  receiptDigest: string,
  sourceDigest = baseSourceDigest,
  configDigest = baseConfigDigest,
): HardGateResult[] => [
  { gate_id: "GATE_ARCH_CONSTRAINTS", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: receiptDigest, status: "PASS", reason: "clean", findings: [] },
  { gate_id: "GATE_COMPLEXITY_BUDGET", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: receiptDigest, status: "PASS", reason: "clean", findings: [] },
  { gate_id: "GATE_CRITICAL_FAILURES", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: receiptDigest, status: "PASS", reason: "clean", findings: [] },
  { gate_id: "GATE_REQUIRED_OUTCOMES", target_id: targetId, source_digest: sourceDigest, config_digest: configDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: receiptDigest, status: "PASS", reason: "clean", findings: [] },
];

describe("Stage 13 Alternatives Comparison", () => {
  beforeEach(() => {
    designReceiptRegistry.clear();
  });

  const weights: FitnessWeights = {
    correctness: 0.25,
    security: 0.20,
    reliability: 0.15,
    changeability: 0.15,
    complexity: 0.10,
    performance: 0.10,
    consistency: 0.05,
  };

  const sampleProposedScores: DimensionScores = {
    correctness: 95,
    security: 90,
    reliability: 92,
    changeability: 88,
    complexity: 85,
    performance: 90,
    consistency: 100,
    weighted_total: 91.55,
  };

  it("handles missing alternatives gracefully by marking NOT_PERFORMED with selected_alternative = null", () => {
    const result = compareDesignAlternatives(sampleProposedScores, true, [], weights);
    expect(result.status).toBe("NOT_PERFORMED");
    expect(result.selected_alternative).toBeNull();
    expect(result.alternatives.length).toBe(1);
    expect(result.reason).toContain("comparison NOT_PERFORMED");
  });

  it("disqualifies declared alternatives that lack independent hard-gate evaluation results (absence of failures is not proof of passing)", () => {
    const receipt = makeMockReceipt({ receiptId: "REC-EVID-001", targetId: "DESIGN-B-UNVERIFIED" });
    designReceiptRegistry.registerReceipt(receipt, DESIGN_REGISTRAR_TOKEN);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-UNVERIFIED",
        name: "Standard Alternative (No Gate Results)",
        description: "Declares metrics override but no hard gate evaluation results",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-EVID-001",
        hard_gate_results: [], // No evaluation results!
        metrics_override: {
          correctness: 90,
          security: 85,
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 85,
          consistency: 90,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-UNVERIFIED")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("Alternative was not independently evaluated against all mandatory hard gates");
  });

  it("disqualifies declared alternatives missing any of the 4 mandatory hard gates", () => {
    const receipt = makeMockReceipt({ receiptId: "REC-EVID-002", targetId: "DESIGN-B-PARTIAL-GATES" });
    const digest = designReceiptRegistry.registerReceipt(receipt, DESIGN_REGISTRAR_TOKEN);

    const partialGates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", target_id: "DESIGN-B-PARTIAL-GATES", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_COMPLEXITY_BUDGET", target_id: "DESIGN-B-PARTIAL-GATES", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
      // Missing GATE_CRITICAL_FAILURES and GATE_REQUIRED_OUTCOMES
    ];

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-PARTIAL-GATES",
        name: "Partial Gates Alternative",
        description: "Only evaluated 2 of 4 gates",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-EVID-002",
        hard_gate_results: partialGates,
        metrics_override: {
          correctness: 90,
          security: 85,
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 85,
          consistency: 90,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-PARTIAL-GATES")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("missing [GATE_CRITICAL_FAILURES, GATE_REQUIRED_OUTCOMES]");
  });

  it("disqualifies declared alternative when an independently evaluated hard gate fails", () => {
    const receipt = makeMockReceipt({
      receiptId: "REC-EVID-003",
      targetId: "DESIGN-B-FAILING-GATE",
      gateOverrides: [
        { gate_id: "GATE_ARCH_CONSTRAINTS", status: "FAIL", reason: "cycle in layers" },
      ],
    });
    const digest = designReceiptRegistry.registerReceipt(receipt, DESIGN_REGISTRAR_TOKEN);

    const failingGates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", target_id: "DESIGN-B-FAILING-GATE", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "FAIL", reason: "cycle in layers", findings: [] },
      { gate_id: "GATE_COMPLEXITY_BUDGET", target_id: "DESIGN-B-FAILING-GATE", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_CRITICAL_FAILURES", target_id: "DESIGN-B-FAILING-GATE", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_REQUIRED_OUTCOMES", target_id: "DESIGN-B-FAILING-GATE", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
    ];

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-FAILING-GATE",
        name: "Failing Gate Alternative",
        description: "Has arch violation",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-EVID-003",
        hard_gate_results: failingGates,
        metrics_override: {
          correctness: 90,
          security: 85,
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 85,
          consistency: 90,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-FAILING-GATE")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("Alternative failed mandatory hard gate: GATE_ARCH_CONSTRAINTS");
  });

  it("disqualifies declared alternative lacking evidence receipt identifier (evidence_receipt_id)", () => {
    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-NO-EVIDENCE-ID",
        name: "No Evidence ID Alternative",
        description: "Passing gates but no evidence ID",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: null,
        hard_gate_results: createPassingGates("DESIGN-B-NO-EVIDENCE-ID", "0000000000000000000000000000000000000000000000000000000000000000"),
        metrics_override: {
          correctness: 90,
          security: 85,
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 85,
          consistency: 90,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-NO-EVIDENCE-ID")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("lacks independent evidence identifier (evidence_receipt_id)");
  });

  it("evaluates and compares alternatives when all mandatory hard gates PASS with verifiable evidence in registry", () => {
    const receiptB = makeMockReceipt({
      receiptId: "REC-EVID-STD-001",
      targetId: "DESIGN-B-STANDARD",
      scores: { correctness: 90, security: 85, reliability: 80, performance: 85, consistency: 90 },
    });
    const receiptC = makeMockReceipt({
      receiptId: "REC-EVID-SIM-001",
      targetId: "DESIGN-C-SIMPLER",
      scores: { correctness: 95, security: 90, reliability: 90, performance: 95, consistency: 95 },
    });
    const digestB = designReceiptRegistry.registerReceipt(receiptB, DESIGN_REGISTRAR_TOKEN);
    const digestC = designReceiptRegistry.registerReceipt(receiptC, DESIGN_REGISTRAR_TOKEN);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-STANDARD",
        name: "Standard Alternative",
        description: "Monolithic repository-standard pattern",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-EVID-STD-001",
        hard_gate_results: createPassingGates("DESIGN-B-STANDARD", digestB),
        metrics_override: {
          correctness: 90,
          security: 85,
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 85,
          consistency: 90,
        },
      },
      {
        alternative_id: "DESIGN-C-SIMPLER",
        name: "Simpler Alternative",
        description: "Minimalist direct function call",
        type: "SIMPLER",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-EVID-SIM-001",
        hard_gate_results: createPassingGates("DESIGN-C-SIMPLER", digestC),
        metrics_override: {
          correctness: 95,
          security: 90,
          coupling_cost: 10,
          complexity_cost: 5,
          failure_resilience: 90,
          performance_score: 95,
          consistency: 95,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    expect(result.status).toBe("EVALUATED");
    expect(result.alternatives.length).toBe(3);
    expect(result.alternatives.every((a) => a.gate_pass)).toBe(true);
    expect(result.selected_alternative).toBeDefined();
  });

  it("disqualifies proposed design if it fails mandatory hard gates", () => {
    const result = compareDesignAlternatives(sampleProposedScores, false, [], weights);
    expect(result.alternatives[0]!.gate_pass).toBe(false);
    expect(result.alternatives[0]!.disqualification_reason).toContain("Failed mandatory architecture hard gates");
  });
});
