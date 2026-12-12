import {
  DESIGN_TOOL_ID,
  type DeclaredAlternative,
  type AlternativeEvaluation,
  type DimensionScores,
  type FitnessWeights,
  type HardGateResult,
} from "./schemas.js";
import { designReceiptRegistry, DesignReceiptRegistry } from "./registry.js";

export const MANDATORY_HARD_GATES = [
  "GATE_ARCH_CONSTRAINTS",
  "GATE_COMPLEXITY_BUDGET",
  "GATE_CRITICAL_FAILURES",
  "GATE_REQUIRED_OUTCOMES",
] as const;

export interface CompareAlternativesOptions {
  sourceDigest?: string | undefined;
  configDigest?: string | undefined;
  registry?: DesignReceiptRegistry | undefined;
}

export interface AlternativesComparisonResult {
  status: "EVALUATED" | "NOT_PERFORMED" | "INCONCLUSIVE";
  reason: string | null;
  selected_alternative: string | null;
  alternatives: AlternativeEvaluation[];
}

export function compareDesignAlternatives(
  proposedScores: DimensionScores,
  proposedGatePass: boolean,
  declaredAlternatives: DeclaredAlternative[],
  weights: FitnessWeights,
  options: CompareAlternativesOptions = {},
): AlternativesComparisonResult {
  const evaluations: AlternativeEvaluation[] = [];
  const registry = options.registry ?? designReceiptRegistry;

  // Design A: Proposed implementation
  evaluations.push({
    alternative_id: "DESIGN-A-PROPOSED",
    name: "Design A (Proposed Implementation)",
    type: "PROPOSED",
    gate_pass: proposedGatePass,
    scores: proposedScores,
    disqualification_reason: proposedGatePass ? null : "Failed mandatory architecture hard gates",
  });

  if (declaredAlternatives.length === 0) {
    return {
      status: "NOT_PERFORMED",
      reason: "No alternatives declared in design configuration (.cdas/design.json); comparison NOT_PERFORMED",
      selected_alternative: null,
      alternatives: evaluations,
    };
  }

  for (const alt of declaredAlternatives) {
    // Helper to push a disqualified alternative
    const disqualify = (reason: string, scores?: Partial<DimensionScores>) => {
      evaluations.push({
        alternative_id: alt.alternative_id,
        name: alt.name,
        type: alt.type,
        gate_pass: false,
        scores: {
          correctness: scores?.correctness ?? 0,
          security: scores?.security ?? 0,
          reliability: scores?.reliability ?? 0,
          changeability: scores?.changeability ?? 0,
          complexity: scores?.complexity ?? 0,
          performance: scores?.performance ?? 0,
          consistency: scores?.consistency ?? 0,
          weighted_total: 0,
        },
        disqualification_reason: reason,
      });
    };

    // 1. Resolve evidence receipt against trusted registry
    if (!alt.evidence_receipt_id) {
      disqualify("Declared alternative lacks independent evidence identifier (evidence_receipt_id); self-declared metrics cannot substitute for evaluated evidence");
      continue;
    }

    const receiptValidation = registry.validateReceipt(alt.evidence_receipt_id, {
      expectedSourceDigest: options.sourceDigest,
      expectedConfigDigest: options.configDigest,
    });

    if (!receiptValidation.ok) {
      disqualify(`Evidence receipt validation failed: ${receiptValidation.reason} (${receiptValidation.code})`);
      continue;
    }

    const refReceiptRecord = receiptValidation.record!;
    const refReceipt = refReceiptRecord.receipt;
    const expectedReceiptDigest = refReceiptRecord.receiptDigest;

    // 2. Reject missing-inventory receipt claiming positive security (Item 4)
    if (refReceipt.raw_metrics.overall.attack_surface.raw_score === -1 && (alt.metrics_override?.security ?? 0) > 0) {
      disqualify("Referenced evaluation receipt was evaluated against missing repository inventory; cannot claim positive security fitness score (MISSING_INVENTORY_SECURITY_OVERSTATEMENT)");
      continue;
    }

    // 3. Mandatory independent hard-gate evaluation check
    if (!alt.hard_gate_results || alt.hard_gate_results.length === 0) {
      disqualify("Alternative was not independently evaluated against all mandatory hard gates (hard_gate_results empty)");
      continue;
    }

    // 4. Check for duplicate gate results (deterministic rejection)
    const seenGates = new Set<string>();
    let duplicateDetected = false;
    for (const g of alt.hard_gate_results) {
      if (seenGates.has(g.gate_id)) {
        duplicateDetected = true;
        break;
      }
      seenGates.add(g.gate_id);
    }
    if (duplicateDetected) {
      disqualify("Conflicting duplicate gate results detected in alternative evaluation (CONFLICTING_GATE_RESULTS)");
      continue;
    }

    // 5. Check mandatory hard gates are present
    const gateMap = new Map<string, HardGateResult>(alt.hard_gate_results.map((g) => [g.gate_id, g]));
    const missingMandatoryGates = MANDATORY_HARD_GATES.filter((id) => !gateMap.has(id));
    if (missingMandatoryGates.length > 0) {
      disqualify(`Alternative lacks independent evaluation evidence for mandatory hard gates: missing [${missingMandatoryGates.join(", ")}]`);
      continue;
    }

    // 6. Strict Provenance Validation and Cryptographic/Receipt Binding
    let provenanceError: string | null = null;
    for (const g of alt.hard_gate_results) {
      // 6a. Required provenance fields: missing values must reject the alternative
      if (!g.target_id || !g.source_digest || !g.config_digest || !g.evaluator_identity || !g.receipt_digest) {
        const missingFields: string[] = [];
        if (!g.target_id) missingFields.push("target_id");
        if (!g.source_digest) missingFields.push("source_digest");
        if (!g.config_digest) missingFields.push("config_digest");
        if (!g.evaluator_identity) missingFields.push("evaluator_identity");
        if (!g.receipt_digest) missingFields.push("receipt_digest");
        provenanceError = `Gate result '${g.gate_id}' is missing required provenance fields [${missingFields.join(", ")}] (MISSING_GATE_PROVENANCE)`;
        break;
      }

      // 6b. Target ID binding: must match alternative_id exactly
      if (g.target_id !== alt.alternative_id) {
        provenanceError = `Cross-alternative evidence reuse detected: gate '${g.gate_id}' target '${g.target_id}' does not match alternative '${alt.alternative_id}' (CROSS_ALTERNATIVE_EVIDENCE_REUSE)`;
        break;
      }

      // 6c. Source digest binding: must match verified receipt and evaluation context
      if (g.source_digest !== refReceipt.source_digest) {
        provenanceError = `Gate result '${g.gate_id}' source digest '${g.source_digest}' does not match verified receipt source digest '${refReceipt.source_digest}' (PROVENANCE_SOURCE_DIGEST_MISMATCH)`;
        break;
      }
      if (options.sourceDigest && g.source_digest !== options.sourceDigest) {
        provenanceError = `Gate result '${g.gate_id}' source digest '${g.source_digest}' does not match active snapshot '${options.sourceDigest}' (PROVENANCE_SOURCE_DIGEST_MISMATCH)`;
        break;
      }

      // 6d. Config digest binding: must match evaluation configuration
      if (options.configDigest && g.config_digest !== options.configDigest) {
        provenanceError = `Gate result '${g.gate_id}' config digest '${g.config_digest}' does not match active configuration digest '${options.configDigest}' (PROVENANCE_CONFIG_DIGEST_MISMATCH)`;
        break;
      }

      // 6e. Evaluator identity binding: must match trusted evaluator and receipt tool
      if (g.evaluator_identity !== refReceipt.tool || g.evaluator_identity !== DESIGN_TOOL_ID) {
        provenanceError = `Gate result '${g.gate_id}' evaluator identity '${g.evaluator_identity}' is not trusted evaluator '${DESIGN_TOOL_ID}' (FORGED_EVALUATOR_IDENTITY)`;
        break;
      }

      // 6f. Receipt digest binding: must match verified receipt's canonical digest
      if (g.receipt_digest !== expectedReceiptDigest) {
        provenanceError = `Gate result '${g.gate_id}' receipt digest '${g.receipt_digest}' does not match verified receipt digest '${expectedReceiptDigest}' (FORGED_RECEIPT_DIGEST)`;
        break;
      }

      // 6g. Authenticate gate result against referenced receipt (Sign-off blocker 2)
      const refGate = refReceipt.hard_gates.results.find((rg) => rg.gate_id === g.gate_id);
      if (!refGate) {
        provenanceError = `Gate result '${g.gate_id}' was not evaluated in referenced receipt '${alt.evidence_receipt_id}' (UNRELATED_GATE_RESULTS)`;
        break;
      }
      if (refGate.status !== g.status) {
        provenanceError = `Gate result '${g.gate_id}' status '${g.status}' contradicts referenced receipt status '${refGate.status}' (CONTRADICTORY_GATE_STATUS)`;
        break;
      }
      if (refGate.target_id && refGate.target_id !== g.target_id) {
        provenanceError = `Gate result '${g.gate_id}' target '${g.target_id}' contradicts referenced receipt target '${refGate.target_id}' (RECEIPT_TARGET_MISMATCH)`;
        break;
      }
      if (refGate.reason !== g.reason) {
        provenanceError = `Gate result '${g.gate_id}' reason contradicts referenced receipt reason (INCONSISTENT_GATE_EVIDENCE)`;
        break;
      }
    }

    if (provenanceError) {
      disqualify(provenanceError);
      continue;
    }

    // 7. Gate pass verification
    const failingMandatoryGates = MANDATORY_HARD_GATES.filter((id) => {
      const res = gateMap.get(id);
      return !res || res.status !== "PASS";
    });

    if (failingMandatoryGates.length > 0) {
      disqualify(`Alternative failed mandatory hard gate: ${failingMandatoryGates.map((id) => `${id} (${gateMap.get(id)?.reason})`).join("; ")}`);
      continue;
    }

    // 8. Verify score consistency between metrics_override and referenced receipt (Item 3)
    if (!alt.metrics_override) {
      disqualify("Declared alternative lacks required comparable metrics evidence");
      continue;
    }

    const override = alt.metrics_override;
    const hasRequiredEvidence =
      override.correctness !== undefined &&
      override.security !== undefined &&
      override.failure_resilience !== undefined &&
      override.coupling_cost !== undefined &&
      override.complexity_cost !== undefined &&
      override.performance_score !== undefined &&
      override.consistency !== undefined;

    if (!hasRequiredEvidence) {
      disqualify("Declared alternative lacks comparable evidence across all required evaluation dimensions");
      continue;
    }

    // Verify consistency with referenced evaluation receipt scores
    const refScores = refReceipt.fitness.scores;
    const isConsistentWithReceipt =
      Math.abs(override.correctness! - refScores.correctness) < 0.01 &&
      Math.abs(override.security! - refScores.security) < 0.01 &&
      Math.abs(override.failure_resilience! - refScores.reliability) < 0.01 &&
      Math.abs(override.performance_score! - refScores.performance) < 0.01 &&
      Math.abs(override.consistency! - refScores.consistency) < 0.01;

    if (!isConsistentWithReceipt) {
      disqualify(`Declared scores in metrics_override are inconsistent with referenced evaluation receipt '${alt.evidence_receipt_id}' (INCONSISTENT_EVALUATION_EVIDENCE)`);
      continue;
    }

    const correctness = override.correctness!;
    const security = override.security!;
    const reliability = override.failure_resilience!;
    const changeability = Math.max(0, 100 - override.coupling_cost!);
    const complexity = Math.max(0, 100 - override.complexity_cost!);
    const performance = override.performance_score!;
    const consistency = override.consistency!;

    const weighted =
      weights.correctness * correctness +
      weights.security * security +
      weights.reliability * reliability +
      weights.changeability * changeability +
      weights.complexity * complexity +
      weights.performance * performance +
      weights.consistency * consistency;

    const weightedTotal = Number(weighted.toFixed(2));

    const scores: DimensionScores = {
      correctness,
      security,
      reliability,
      changeability,
      complexity,
      performance,
      consistency,
      weighted_total: weightedTotal,
    };

    evaluations.push({
      alternative_id: alt.alternative_id,
      name: alt.name,
      type: alt.type,
      gate_pass: true,
      scores,
      disqualification_reason: null,
    });
  }

  // Determine winning alternative among qualifying alternatives
  const qualifying = evaluations.filter((e) => e.gate_pass);

  if (qualifying.length === 0) {
    return {
      status: "INCONCLUSIVE",
      reason: "No alternatives (including proposed) passed mandatory hard gates with verified evidence",
      selected_alternative: null,
      alternatives: evaluations,
    };
  }

  // Sort descending by weighted total
  qualifying.sort((a, b) => {
    if (b.scores.weighted_total !== a.scores.weighted_total) {
      return b.scores.weighted_total - a.scores.weighted_total;
    }
    // Deterministic tie-breaking: prefer PROPOSED, then REPOSITORY_STANDARD, then SIMPLER
    const order = { PROPOSED: 0, REPOSITORY_STANDARD: 1, SIMPLER: 2 };
    return order[a.type] - order[b.type];
  });

  const winner = qualifying[0]!;

  return {
    status: "EVALUATED",
    reason: `Selected alternative '${winner.name}' with weighted fitness score ${winner.scores.weighted_total.toFixed(2)}`,
    selected_alternative: winner.alternative_id,
    alternatives: evaluations,
  };
}
