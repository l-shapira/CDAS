import { describe, expect, it, beforeEach } from "vitest";
import { compareDesignAlternatives } from "../src/alternatives.js";
import {
  designReceiptRegistry,
  DesignReceiptRegistry,
  DESIGN_REGISTRAR_TOKEN,
} from "../src/registry.js";
import type {
  DeclaredAlternative,
  DimensionScores,
  FitnessWeights,
  HardGateResult,
  DesignEvaluationReceipt,
} from "../src/schemas.js";

const baseSourceDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const baseConfigDigest = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

function makeReceipt(params: {
  receiptId: string;
  targetId?: string;
  sourceDigest?: string;
  configDigest?: string;
  scores?: Partial<DimensionScores>;
  rawScore?: number;
  gateOverrides?: Partial<HardGateResult>[];
  tool?: string;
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
    tool: (params.tool ?? "cdas.design@stage-13") as "cdas.design@stage-13",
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
          raw_score: params.rawScore ?? 2,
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

describe("Stage 13 13harden.txt & 13harden2.txt Hardening Verifications", () => {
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

  it("1. Rejects unknown or forged evidence receipt IDs not present in registry", () => {
    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-FORGED",
        name: "Forged Receipt Alternative",
        description: "Uses nonexistent receipt",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-FORGED-9999",
        hard_gate_results: createPassingGates("DESIGN-B-FORGED", "0000000000000000000000000000000000000000000000000000000000000000"),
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-FORGED")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("UNKNOWN_EVIDENCE_RECEIPT");
  });

  it("1b. Rejects revoked evidence receipts", () => {
    const rec = makeReceipt({ receiptId: "REC-REVOKED-001", targetId: "DESIGN-B-REVOKED" });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);
    designReceiptRegistry.revokeReceipt("REC-REVOKED-001", "Security defect discovered in benchmark harness");

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-REVOKED",
        name: "Revoked Receipt Alternative",
        description: "References revoked receipt",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-REVOKED-001",
        hard_gate_results: createPassingGates("DESIGN-B-REVOKED", digest),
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-REVOKED")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("REVOKED_EVIDENCE_RECEIPT");
    expect(alt.disqualification_reason).toContain("Security defect discovered");
  });

  it("1c. Rejects stale evidence receipts whose source digest does not match active snapshot", () => {
    const staleDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const rec = makeReceipt({ receiptId: "REC-STALE-001", targetId: "DESIGN-B-STALE", sourceDigest: staleDigest });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-STALE",
        name: "Stale Receipt Alternative",
        description: "References receipt for old commit",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-STALE-001",
        hard_gate_results: createPassingGates("DESIGN-B-STALE", digest, staleDigest),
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

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights, {
      sourceDigest: baseSourceDigest, // Active digest differs from staleDigest
    });
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-STALE")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("STALE_EVIDENCE_RECEIPT");
  });

  it("2 & 3. Rejects cross-alternative evidence reuse where gate target_id does not match alternative_id", () => {
    const rec = makeReceipt({ receiptId: "REC-CROSS-001", targetId: "DESIGN-C-SIMPLER" });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    // Gate results issued for DESIGN-C-SIMPLER reused for DESIGN-B-REUSE!
    const reusedGates = createPassingGates("DESIGN-C-SIMPLER", digest);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-REUSE",
        name: "Reused Gates Alternative",
        description: "Reuses gates from Design C",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-CROSS-001",
        hard_gate_results: reusedGates,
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-REUSE")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("CROSS_ALTERNATIVE_EVIDENCE_REUSE");
    expect(alt.disqualification_reason).toContain("DESIGN-C-SIMPLER");
  });

  it("3b. Rejects duplicate gate results with conflicting or redundant definitions", () => {
    const rec = makeReceipt({ receiptId: "REC-DUP-001", targetId: "DESIGN-B-DUP" });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const dupGates: HardGateResult[] = [
      ...createPassingGates("DESIGN-B-DUP", digest),
      // Duplicate entry for GATE_ARCH_CONSTRAINTS
      { gate_id: "GATE_ARCH_CONSTRAINTS", target_id: "DESIGN-B-DUP", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "FAIL", reason: "conflicting", findings: [] },
    ];

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-DUP",
        name: "Duplicate Gates Alternative",
        description: "Contains duplicate gate IDs",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-DUP-001",
        hard_gate_results: dupGates,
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-DUP")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("CONFLICTING_GATE_RESULTS");
  });

  it("3c. Rejects metrics_override scores inconsistent with referenced evaluation receipt", () => {
    const rec = makeReceipt({
      receiptId: "REC-INCONSISTENT-001",
      targetId: "DESIGN-B-INCONSISTENT",
      scores: { correctness: 90, performance: 85 },
    });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-INCONSISTENT",
        name: "Inconsistent Scores Alternative",
        description: "Claims performance 99 when receipt evaluated 85",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-INCONSISTENT-001",
        hard_gate_results: createPassingGates("DESIGN-B-INCONSISTENT", digest),
        metrics_override: {
          correctness: 90,
          security: 85,
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 99, // Inconsistent with verified 85!
          consistency: 90,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-INCONSISTENT")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("INCONSISTENT_EVALUATION_EVIDENCE");
  });

  it("4. Rejects missing-inventory receipt claiming positive security fitness", () => {
    const rec = makeReceipt({
      receiptId: "REC-MISSING-INV-001",
      targetId: "DESIGN-B-MISSING-INV",
      rawScore: -1,
      scores: { security: 0 },
    });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-MISSING-INV",
        name: "Missing Inventory Alternative",
        description: "Claims security 85 when inventory is missing",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-MISSING-INV-001",
        hard_gate_results: createPassingGates("DESIGN-B-MISSING-INV", digest),
        metrics_override: {
          correctness: 90,
          security: 85, // Claims positive security despite missing inventory!
          coupling_cost: 40,
          complexity_cost: 30,
          failure_resilience: 80,
          performance_score: 85,
          consistency: 90,
        },
      },
    ];

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights);
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-MISSING-INV")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("MISSING_INVENTORY_SECURITY_OVERSTATEMENT");
  });

  // 13harden2.txt Acceptance Criteria Verifications:

  it("5. Rejects gate results with missing provenance fields (MISSING_GATE_PROVENANCE)", () => {
    const rec = makeReceipt({ receiptId: "REC-PROV-001", targetId: "DESIGN-B-MISSING-PROV" });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    // Gate results missing target_id and receipt_digest
    const incompleteGates: HardGateResult[] = [
      { gate_id: "GATE_ARCH_CONSTRAINTS", status: "PASS", reason: "clean", findings: [] }, // missing provenance!
      { gate_id: "GATE_COMPLEXITY_BUDGET", target_id: "DESIGN-B-MISSING-PROV", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_CRITICAL_FAILURES", target_id: "DESIGN-B-MISSING-PROV", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
      { gate_id: "GATE_REQUIRED_OUTCOMES", target_id: "DESIGN-B-MISSING-PROV", source_digest: baseSourceDigest, config_digest: baseConfigDigest, evaluator_identity: "cdas.design@stage-13", receipt_digest: digest, status: "PASS", reason: "clean", findings: [] },
    ];

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-MISSING-PROV",
        name: "Missing Provenance Alternative",
        description: "Lacks target_id, source_digest, etc.",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-PROV-001",
        hard_gate_results: incompleteGates,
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-MISSING-PROV")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("MISSING_GATE_PROVENANCE");
  });

  it("6. Rejects gate results with mismatched source_digest or config_digest", () => {
    const rec = makeReceipt({ receiptId: "REC-MISMATCH-001", targetId: "DESIGN-B-MISMATCH" });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const wrongSourceDigestGates: HardGateResult[] = [
      {
        gate_id: "GATE_ARCH_CONSTRAINTS",
        target_id: "DESIGN-B-MISMATCH",
        source_digest: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // Mismatched!
        config_digest: baseConfigDigest,
        evaluator_identity: "cdas.design@stage-13",
        receipt_digest: digest,
        status: "PASS",
        reason: "clean",
        findings: [],
      },
      ...createPassingGates("DESIGN-B-MISMATCH", digest).slice(1),
    ];

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-MISMATCH",
        name: "Mismatched Digest Alternative",
        description: "Supplies wrong source digest",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-MISMATCH-001",
        hard_gate_results: wrongSourceDigestGates,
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

    const result = compareDesignAlternatives(sampleProposedScores, true, alternatives, weights, {
      sourceDigest: baseSourceDigest,
      configDigest: baseConfigDigest,
    });
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-MISMATCH")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("PROVENANCE_SOURCE_DIGEST_MISMATCH");
  });

  it("7. Rejects gate results with forged evaluator identity (FORGED_EVALUATOR_IDENTITY)", () => {
    const rec = makeReceipt({ receiptId: "REC-FORGED-TOOL-001", targetId: "DESIGN-B-FORGED-TOOL" });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const forgedToolGates: HardGateResult[] = [
      {
        gate_id: "GATE_ARCH_CONSTRAINTS",
        target_id: "DESIGN-B-FORGED-TOOL",
        source_digest: baseSourceDigest,
        config_digest: baseConfigDigest,
        evaluator_identity: "untrusted-evaluator@stage-13", // Forged!
        receipt_digest: digest,
        status: "PASS",
        reason: "clean",
        findings: [],
      },
      ...createPassingGates("DESIGN-B-FORGED-TOOL", digest).slice(1),
    ];

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-FORGED-TOOL",
        name: "Forged Tool Alternative",
        description: "Claims evaluation by untrusted evaluator",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-FORGED-TOOL-001",
        hard_gate_results: forgedToolGates,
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-FORGED-TOOL")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("FORGED_EVALUATOR_IDENTITY");
  });

  it("8. Rejects gate results with forged receipt digest (FORGED_RECEIPT_DIGEST)", () => {
    const rec = makeReceipt({ receiptId: "REC-FORGED-DIGEST-001", targetId: "DESIGN-B-FORGED-DIGEST" });
    designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    const forgedDigestGates = createPassingGates(
      "DESIGN-B-FORGED-DIGEST",
      "9999999999999999999999999999999999999999999999999999999999999999", // Forged digest!
    );

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-FORGED-DIGEST",
        name: "Forged Digest Alternative",
        description: "Supplies forged receipt digest",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-FORGED-DIGEST-001",
        hard_gate_results: forgedDigestGates,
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-FORGED-DIGEST")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("FORGED_RECEIPT_DIGEST");
  });

  it("9. Rejects valid receipt paired with unrelated gate results or contradictory status", () => {
    // Receipt evaluated GATE_ARCH_CONSTRAINTS as FAIL
    const rec = makeReceipt({
      receiptId: "REC-UNRELATED-001",
      targetId: "DESIGN-B-CONTRADICTION",
      gateOverrides: [{ gate_id: "GATE_ARCH_CONSTRAINTS", status: "FAIL", reason: "forbidden import" }],
    });
    const digest = designReceiptRegistry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    // Alternative pairs the receipt but claims GATE_ARCH_CONSTRAINTS is PASS!
    const contradictoryGates = createPassingGates("DESIGN-B-CONTRADICTION", digest);

    const alternatives: DeclaredAlternative[] = [
      {
        alternative_id: "DESIGN-B-CONTRADICTION",
        name: "Contradictory Gates Alternative",
        description: "Claims PASS when receipt evaluated FAIL",
        type: "REPOSITORY_STANDARD",
        declared_outcomes: ["OUT-01"],
        evidence_receipt_id: "REC-UNRELATED-001",
        hard_gate_results: contradictoryGates,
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
    const alt = result.alternatives.find((a) => a.alternative_id === "DESIGN-B-CONTRADICTION")!;
    expect(alt.gate_pass).toBe(false);
    expect(alt.disqualification_reason).toContain("CONTRADICTORY_GATE_STATUS");
  });

  it("10. Enforces that registrar capability is genuinely inaccessible without authorized token", () => {
    const registry = new DesignReceiptRegistry();
    const rec = makeReceipt({ receiptId: "REC-UNAUTH-001" });

    // Call without token -> throws
    expect(() => registry.registerReceipt(rec)).toThrow("UNAUTHORIZED_RECEIPT_REGISTRATION");

    // Call with fake Symbol.for token -> throws (since genuine token is non-global Symbol)
    const forgedSymbol = Symbol.for("CDAS_DESIGN_REGISTRAR_TOKEN");
    expect(() => registry.registerReceipt(rec, forgedSymbol)).toThrow("UNAUTHORIZED_RECEIPT_REGISTRATION");

    // Call with legitimate private token -> succeeds
    expect(() => registry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN)).not.toThrow();
  });

  it("11. Rejects tampered receipt where in-memory cryptographic integrity is compromised (INTEGRITY_COMPROMISED)", () => {
    const registry = new DesignReceiptRegistry();
    const rec = makeReceipt({ receiptId: "REC-TAMPER-001" });
    registry.registerReceipt(rec, DESIGN_REGISTRAR_TOKEN);

    // Tamper with in-memory stored receipt after registration
    const stored = registry.getReceipt("REC-TAMPER-001")!;
    stored.receipt.source_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    const validation = registry.validateReceipt("REC-TAMPER-001");
    expect(validation.ok).toBe(false);
    expect(validation.code).toBe("INTEGRITY_COMPROMISED");
    expect(validation.reason).toContain("cryptographic integrity compromised");
  });

  it("12. Rejects receipt issued by untrusted evaluator tool at registration or validation", () => {
    const registry = new DesignReceiptRegistry();
    const untrustedReceipt = makeReceipt({ receiptId: "REC-UNTRUSTED-TOOL-001" }) as unknown as Record<string, unknown>;
    untrustedReceipt.tool = "rogue-agent-tool@v1";

    // Attempting to register untrusted tool fails schema validation immediately
    expect(() => registry.registerReceipt(untrustedReceipt as unknown as DesignEvaluationReceipt, DESIGN_REGISTRAR_TOKEN)).toThrow();
  });
});
