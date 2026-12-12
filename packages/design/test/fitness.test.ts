import { describe, expect, it } from "vitest";
import { computeArchitectureFitness } from "../src/fitness.js";
import { FitnessWeightsSchema } from "../src/schemas.js";

describe("Stage 13 Architecture Fitness Function", () => {
  const defaultWeights = FitnessWeightsSchema.parse({
    correctness: 0.25,
    security: 0.20,
    reliability: 0.15,
    changeability: 0.15,
    complexity: 0.10,
    performance: 0.10,
    consistency: 0.05,
  });

  const mockMetrics = {
    modules: [],
    overall: {
      total_modules: 5,
      avg_instability: 0.25,
      max_cyclomatic_complexity: 4,
      avg_change_amplification: 1.5,
      dependency_depth: 3,
      has_cycles: false,
      cycles: [],
    },
  };

  const mockAttackSurface = {
    total_endpoints: 2,
    unverified_endpoints: 0,
    total_consumers: 0,
    trust_boundary_crossings: 0,
    unresolved_flows: 0,
    raw_score: 4,
    normalized_score: 96,
  };

  const mockFailurePaths = {
    clean: true,
    completeness: "EXHAUSTIVE" as const,
    paths_enumerated: 12,
    unhandled_critical_paths: 0,
    category_coverage: {},
    records: [],
    gateResult: { gate_id: "G", status: "PASS" as const, reason: "ok", findings: [] },
  };

  it("validates that fitness weights must sum to exactly 1.0 (rejection of invalid sums)", () => {
    // Sum > 1.0
    expect(() =>
      FitnessWeightsSchema.parse({
        correctness: 0.50,
        security: 0.50,
        reliability: 0.10,
        changeability: 0.0,
        complexity: 0.0,
        performance: 0.0,
        consistency: 0.0,
      })
    ).toThrow("Fitness weights must sum to exactly 1.0");

    // Sum < 1.0
    expect(() =>
      FitnessWeightsSchema.parse({
        correctness: 0.20,
        security: 0.20,
        reliability: 0.20,
        changeability: 0.10,
        complexity: 0.10,
        performance: 0.10,
        consistency: 0.0,
      })
    ).toThrow("Fitness weights must sum to exactly 1.0");

    // All zero
    expect(() =>
      FitnessWeightsSchema.parse({
        correctness: 0,
        security: 0,
        reliability: 0,
        changeability: 0,
        complexity: 0,
        performance: 0,
        consistency: 0,
      })
    ).toThrow("Fitness weights must sum to exactly 1.0");
  });

  it("computes weighted fitness score correctly across all 7 dimensions", () => {
    const mockOutcomes = {
      clean: true,
      total_outcomes: 2,
      verified_outcomes: 2,
      missing_outcomes: [],
      gateResult: { gate_id: "G", status: "PASS" as const, reason: "ok", findings: [] },
    };

    const scores = computeArchitectureFitness(
      defaultWeights,
      mockMetrics,
      mockAttackSurface,
      mockFailurePaths,
      mockOutcomes,
      false, // zero constraint violations
    );

    expect(scores.correctness).toBe(100);
    expect(scores.security).toBe(96);
    expect(scores.reliability).toBe(100);
    expect(scores.consistency).toBe(100);
    expect(scores.weighted_total).toBeGreaterThan(90);
  });

  it("sets correctness to 0.0 when expected outcomes are missing (never defaulting to 100%)", () => {
    const emptyOutcomes = {
      clean: false,
      total_outcomes: 0,
      verified_outcomes: 0,
      missing_outcomes: [],
      gateResult: { gate_id: "G", status: "NOT_PERFORMED" as const, reason: "none", findings: [] },
    };

    const scores = computeArchitectureFitness(
      defaultWeights,
      mockMetrics,
      mockAttackSurface,
      mockFailurePaths,
      emptyOutcomes,
      false,
    );

    expect(scores.correctness).toBe(0.0);
    expect(scores.weighted_total).toBeLessThan(80);
  });
});
