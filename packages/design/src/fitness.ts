import type { DimensionScores, FitnessWeights } from "./schemas.js";
import type { MetricComputationResult } from "./metrics.js";
import type { AttackSurfaceMetric } from "./schemas.js";
import type { FailurePathAnalysisResult } from "./failure-paths.js";
import type { OutcomeReconciliationResult } from "./outcomes.js";

export function computeArchitectureFitness(
  weights: FitnessWeights,
  metrics: MetricComputationResult,
  attackSurface: AttackSurfaceMetric,
  failurePaths: FailurePathAnalysisResult,
  outcomes: OutcomeReconciliationResult,
  hasConstraintViolations: boolean,
): DimensionScores {
  // 1. Correctness (0-100)
  // Missing or unperformed expected outcomes must not default to 100%
  const correctness = outcomes.total_outcomes > 0
    ? Number(((outcomes.verified_outcomes / outcomes.total_outcomes) * 100).toFixed(2))
    : 0.0;

  // 2. Security (0-100)
  // Missing inventory yields 0.0 normalized score
  const security = attackSurface.normalized_score;

  // 3. Reliability (0-100)
  // Bounded or unperformed failure paths must not be awarded full reliability
  const totalFailurePaths = failurePaths.paths_enumerated;
  const reliability = (totalFailurePaths > 0 && failurePaths.completeness === "EXHAUSTIVE")
    ? Number((((totalFailurePaths - failurePaths.unhandled_critical_paths) / totalFailurePaths) * 100).toFixed(2))
    : (totalFailurePaths > 0 && failurePaths.completeness === "BOUNDED_PARTIAL")
      ? Number((((totalFailurePaths - failurePaths.unhandled_critical_paths) / totalFailurePaths) * 75).toFixed(2))
      : 0.0;

  // 4. Changeability (0-100)
  const changePenalty = metrics.overall.avg_change_amplification * 5 + metrics.overall.avg_instability * 20;
  const changeability = Number(Math.max(0, 100 - changePenalty).toFixed(2));

  // 5. Complexity (0-100)
  const complexityPenalty = metrics.overall.max_cyclomatic_complexity * 3;
  const complexity = Number(Math.max(0, 100 - complexityPenalty).toFixed(2));

  // 6. Performance (0-100)
  const perfPenalty = metrics.overall.dependency_depth * 4;
  const performance = Number(Math.max(0, 100 - perfPenalty).toFixed(2));

  // 7. Consistency (0-100)
  const consistency = hasConstraintViolations ? 0 : 100;

  // Weighted Total
  const weighted =
    weights.correctness * correctness +
    weights.security * security +
    weights.reliability * reliability +
    weights.changeability * changeability +
    weights.complexity * complexity +
    weights.performance * performance +
    weights.consistency * consistency;

  const weightedTotal = Number(weighted.toFixed(2));

  return {
    correctness,
    security,
    reliability,
    changeability,
    complexity,
    performance,
    consistency,
    weighted_total: weightedTotal,
  };
}
