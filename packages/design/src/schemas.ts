import { z } from "zod";
import { RuleStatusSchema, LocationSchema } from "@cdas/findings";

export const DESIGN_CONFIG_SCHEMA = "cdas.design_config.v1" as const;
export const DESIGN_EVALUATION_RECEIPT_SCHEMA = "cdas.design_evaluation_receipt.v1" as const;
export const DESIGN_TOOL_ID = "cdas.design@stage-13" as const;
export const STAGE_14_RELEASE_GATE_INVARIANT = "BLOCKED_PENDING_STAGE_14" as const;

export const FAILURE_CATEGORIES = [
  "timeout",
  "null_missing_data",
  "malformed_input",
  "dependency_failure",
  "partial_write",
  "duplicate_request",
  "retry",
  "concurrency",
  "stale_data",
  "network_partition",
  "resource_exhaustion",
  "process_restart",
] as const;
export const FailureCategorySchema = z.enum(FAILURE_CATEGORIES);
export type FailureCategory = z.infer<typeof FailureCategorySchema>;

export const COMPLEXITY_DIMENSIONS = [
  "abstractions",
  "interfaces",
  "dependencies",
  "services",
  "configuration",
  "data_stores",
  "async_boundaries",
  "serialization_boundaries",
  "deployment_units",
  "failure_modes",
] as const;
export const ComplexityDimensionSchema = z.enum(COMPLEXITY_DIMENSIONS);
export type ComplexityDimension = z.infer<typeof ComplexityDimensionSchema>;

export const ArchitectureConstraintSchema = z.strictObject({
  rule_id: z.string().min(1),
  description: z.string().min(1),
  from_pattern: z.string().min(1),
  to_pattern: z.string().min(1),
  relationship: z.enum(["ALLOWED", "FORBIDDEN"]),
  severity: z.enum(["BLOCKING", "ADVISORY"]).default("BLOCKING"),
});
export type ArchitectureConstraint = z.infer<typeof ArchitectureConstraintSchema>;

export const ComplexityBudgetSchema = z.strictObject({
  dimension: ComplexityDimensionSchema,
  limit: z.number().int().nonnegative(),
  scope: z.enum(["PER_COMPONENT", "PER_REPOSITORY"]).default("PER_REPOSITORY"),
  severity: z.enum(["BLOCKING", "ADVISORY"]).default("BLOCKING"),
});
export type ComplexityBudget = z.infer<typeof ComplexityBudgetSchema>;

export const FailurePathConfigSchema = z.strictObject({
  max_depth: z.number().int().positive().default(10),
  max_paths_per_entry: z.number().int().positive().default(100),
  required_categories: z.array(FailureCategorySchema).default([...FAILURE_CATEGORIES]),
});
export type FailurePathConfig = z.infer<typeof FailurePathConfigSchema>;

export const FitnessWeightsSchema = z.strictObject({
  correctness: z.number().min(0).max(1).default(0.25),
  security: z.number().min(0).max(1).default(0.20),
  reliability: z.number().min(0).max(1).default(0.15),
  changeability: z.number().min(0).max(1).default(0.15),
  complexity: z.number().min(0).max(1).default(0.10),
  performance: z.number().min(0).max(1).default(0.10),
  consistency: z.number().min(0).max(1).default(0.05),
}).refine(
  (w) => Math.abs((w.correctness + w.security + w.reliability + w.changeability + w.complexity + w.performance + w.consistency) - 1.0) < 1e-6,
  { message: "Fitness weights must sum to exactly 1.0" },
);
export type FitnessWeights = z.infer<typeof FitnessWeightsSchema>;


export const HardGateResultSchema = z.strictObject({
  gate_id: z.string().min(1),
  target_id: z.string().min(1).optional(),
  source_digest: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  config_digest: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  evaluator_identity: z.string().min(1).optional(),
  evidence_id: z.string().nullable().optional(),
  receipt_digest: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  status: RuleStatusSchema,
  reason: z.string().min(1),
  findings: z.array(z.strictObject({
    location: LocationSchema.nullable(),
    message: z.string().min(1),
    severity: z.enum(["BLOCKING", "ADVISORY"]),
  })),
});
export type HardGateResult = z.infer<typeof HardGateResultSchema>;

export const DeclaredAlternativeSchema = z.strictObject({
  alternative_id: z.string().min(1),
  name: z.string().min(1),
  description: z.string().min(1),
  type: z.enum(["PROPOSED", "REPOSITORY_STANDARD", "SIMPLER"]),
  declared_outcomes: z.array(z.string()).default([]),
  evidence_receipt_id: z.string().nullable().default(null),
  hard_gate_results: z.array(HardGateResultSchema).default([]),
  metrics_override: z.strictObject({
    correctness: z.number().min(0).max(100).optional(),
    security: z.number().min(0).max(100).optional(),
    coupling_cost: z.number().min(0).max(100).optional(),
    complexity_cost: z.number().min(0).max(100).optional(),
    failure_resilience: z.number().min(0).max(100).optional(),
    performance_score: z.number().min(0).max(100).optional(),
    consistency: z.number().min(0).max(100).optional(),
  }).optional(),
});
export type DeclaredAlternative = z.infer<typeof DeclaredAlternativeSchema>;

export const DesignConfigSchema = z.strictObject({
  schema: z.literal(DESIGN_CONFIG_SCHEMA),
  version: z.literal(1),
  architecture_constraints: z.array(ArchitectureConstraintSchema).default([]),
  complexity_budgets: z.array(ComplexityBudgetSchema).default([]),
  failure_path_config: FailurePathConfigSchema.default({
    max_depth: 10,
    max_paths_per_entry: 100,
    required_categories: [...FAILURE_CATEGORIES],
  }),
  fitness_weights: FitnessWeightsSchema.default({
    correctness: 0.25,
    security: 0.20,
    reliability: 0.15,
    changeability: 0.15,
    complexity: 0.10,
    performance: 0.10,
    consistency: 0.05,
  }),
  min_fitness_threshold: z.number().min(0).max(100).nullable().default(null),
  alternatives: z.array(DeclaredAlternativeSchema).default([]),
});
export type DesignConfig = z.infer<typeof DesignConfigSchema>;

export const ModuleMetricSchema = z.strictObject({
  path: z.string().min(1),
  ca: z.number().int().nonnegative(),
  ce: z.number().int().nonnegative(),
  instability: z.number().min(0).max(1),
  cyclomatic_complexity: z.number().int().nonnegative(),
  change_amplification: z.number().int().nonnegative(),
  interface_size: z.number().int().nonnegative(),
});
export type ModuleMetric = z.infer<typeof ModuleMetricSchema>;

export const AttackSurfaceMetricSchema = z.strictObject({
  total_endpoints: z.number().int().nonnegative(),
  unverified_endpoints: z.number().int().nonnegative(),
  total_consumers: z.number().int().nonnegative(),
  trust_boundary_crossings: z.number().int().nonnegative(),
  unresolved_flows: z.number().int().nonnegative(),
  raw_score: z.number(),
  normalized_score: z.number().min(0).max(100),
});
export type AttackSurfaceMetric = z.infer<typeof AttackSurfaceMetricSchema>;


export const BudgetEvaluationSchema = z.strictObject({
  dimension: ComplexityDimensionSchema,
  observed: z.number().int().nonnegative(),
  limit: z.number().int().nonnegative(),
  status: z.enum(["PASS", "FAIL"]),
  severity: z.enum(["BLOCKING", "ADVISORY"]),
  message: z.string().min(1),
});
export type BudgetEvaluation = z.infer<typeof BudgetEvaluationSchema>;

export const FailurePathRecordSchema = z.strictObject({
  path_id: z.string().min(1),
  entry_point: z.string().min(1),
  category: FailureCategorySchema,
  propagates: z.boolean(),
  inconsistent_state: z.boolean(),
  retry_safe: z.boolean(),
  idempotent: z.boolean(),
  cascades: z.boolean(),
  has_recovery_path: z.boolean(),
  steps: z.array(z.string()),
});
export type FailurePathRecord = z.infer<typeof FailurePathRecordSchema>;

export const DimensionScoresSchema = z.strictObject({
  correctness: z.number().min(0).max(100),
  security: z.number().min(0).max(100),
  reliability: z.number().min(0).max(100),
  changeability: z.number().min(0).max(100),
  complexity: z.number().min(0).max(100),
  performance: z.number().min(0).max(100),
  consistency: z.number().min(0).max(100),
  weighted_total: z.number().min(0).max(100),
});
export type DimensionScores = z.infer<typeof DimensionScoresSchema>;

export const AlternativeEvaluationSchema = z.strictObject({
  alternative_id: z.string().min(1),
  name: z.string().min(1),
  type: z.enum(["PROPOSED", "REPOSITORY_STANDARD", "SIMPLER"]),
  gate_pass: z.boolean(),
  scores: DimensionScoresSchema,
  disqualification_reason: z.string().nullable(),
});
export type AlternativeEvaluation = z.infer<typeof AlternativeEvaluationSchema>;

export const DesignEvaluationReceiptSchema = z.strictObject({
  schema: z.literal(DESIGN_EVALUATION_RECEIPT_SCHEMA),
  receipt_id: z.string().min(1),
  created_at: z.string().min(1),
  source_digest: z.string().regex(/^[0-9a-f]{64}$/),
  tool: z.literal(DESIGN_TOOL_ID),
  hard_gates: z.strictObject({
    clean: z.boolean(),
    results: z.array(HardGateResultSchema),
  }),
  raw_metrics: z.strictObject({
    modules: z.array(ModuleMetricSchema),
    overall: z.strictObject({
      total_modules: z.number().int().nonnegative(),
      avg_instability: z.number().min(0).max(1),
      max_cyclomatic_complexity: z.number().int().nonnegative(),
      avg_change_amplification: z.number().nonnegative(),
      dependency_depth: z.number().int().nonnegative(),
      attack_surface: AttackSurfaceMetricSchema,
    }),
  }),
  complexity_budgets: z.strictObject({
    clean: z.boolean(),
    evaluations: z.array(BudgetEvaluationSchema),
  }),
  failure_paths: z.strictObject({
    clean: z.boolean(),
    completeness: z.enum(["EXHAUSTIVE", "BOUNDED_PARTIAL", "NOT_PERFORMED"]),
    paths_enumerated: z.number().int().nonnegative(),
    unhandled_critical_paths: z.number().int().nonnegative(),
    category_coverage: z.record(z.string(), z.number().int().nonnegative()),
  }),
  alternatives_comparison: z.strictObject({
    status: z.enum(["EVALUATED", "NOT_PERFORMED", "INCONCLUSIVE"]),
    reason: z.string().nullable(),
    selected_alternative: z.string().nullable(),
    alternatives: z.array(AlternativeEvaluationSchema),
  }),
  fitness: z.strictObject({
    scores: DimensionScoresSchema,
    status: RuleStatusSchema,
  }),
  overall_result: z.enum(["PASS", "FAIL", "INCONCLUSIVE", "NEEDS_SPECIFICATION"]),
  releaseAuthorization: z.literal(STAGE_14_RELEASE_GATE_INVARIANT),
});
export type DesignEvaluationReceipt = z.infer<typeof DesignEvaluationReceiptSchema>;
