import type { Inventory } from "@cdas/repo-intel";
import type { AttackSurfaceMetric } from "./schemas.js";

/**
 * Computes attack-surface complexity and derived security fitness score.
 * 
 * - raw_score: direct attack surface complexity measure (higher indicates larger, more complex attack surface).
 * - normalized_score: derived security fitness score on [0, 100] (higher indicates lower risk / smaller surface).
 */
export function computeAttackSurfaceComplexity(
  inventory: Inventory | null,
  trustBoundaryCrossingsCount = 0,
  unresolvedFlowsCount = 0,
  verifiedEndpointIds: Set<string> = new Set(),
): AttackSurfaceMetric {
  if (inventory === null) {
    // Missing inventory cannot be treated as zero risk or awarded a passing security score
    return {
      total_endpoints: 0,
      unverified_endpoints: 0,
      total_consumers: 0,
      trust_boundary_crossings: trustBoundaryCrossingsCount,
      unresolved_flows: unresolvedFlowsCount,
      raw_score: -1,
      normalized_score: 0.0,
    };
  }

  const totalEndpoints = inventory.endpoints.length;
  // An endpoint is unverified if it is from production and has not been verified by test evidence
  const unverifiedEndpoints = inventory.endpoints.filter((e) => {
    const isVerified = verifiedEndpointIds.has(e.endpoint_id);
    return !isVerified && e.origin === "production";
  }).length;

  const totalConsumers = inventory.consumers.length;

  // Direct attack-surface complexity calculation (higher = more complex surface)
  const rawScore =
    totalEndpoints * 2 +
    unverifiedEndpoints * 5 +
    totalConsumers * 3 +
    trustBoundaryCrossingsCount * 3 +
    unresolvedFlowsCount * 4;

  // Derived security fitness score (100 - clamped raw score; higher = better containment)
  const normalizedScore = Number(Math.max(0, 100 - Math.min(100, rawScore)).toFixed(2));

  return {
    total_endpoints: totalEndpoints,
    unverified_endpoints: unverifiedEndpoints,
    total_consumers: totalConsumers,
    trust_boundary_crossings: trustBoundaryCrossingsCount,
    unresolved_flows: unresolvedFlowsCount,
    raw_score: rawScore,
    normalized_score: normalizedScore,
  };
}
