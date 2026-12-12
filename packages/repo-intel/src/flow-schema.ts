import { z } from "zod";
import { LocationSchema, PathStepSchema } from "@cdas/findings";
import { AnalysisSchema } from "./schemas.js";

/**
 * `cdas.dataflow.v1` — Stage 6 Node/JS/TS source→sink dataflow and §34.9 envelope-guard dominance (buildplan Stage 6).
 * Syntax-only: no type checker, no module resolution through node_modules, no execution. Every limit is a stated
 * status (PARTIAL / INCONCLUSIVE / NOT_PERFORMED), never an empty result. There is no PASS: an enforced guard is
 * `ENFORCED_STATIC` evidence, not a verified control (runtime verification is Stage 8/9).
 */

export const DATAFLOW_SCHEMA = "cdas.dataflow.v1";
export const ATTACK_GRAPH_SCHEMA = "cdas.attack_graph.v1";
const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);

export const ORIGIN_KINDS = ["REQUEST", "MESSAGE", "CONSTANT", "CONFIGURATION", "EXTERNAL_CALL", "UNRESOLVED"] as const;
export const OriginKindSchema = z.enum(ORIGIN_KINDS);

/**
 * RESOLVED_FROM_ENTRY: a statically resolved chain from a registered endpoint/consumer handler to the sink.
 * NOT_FROM_ENTRY: the value is a constant, configuration or an external read; no request input reaches it by this chain.
 * UNRESOLVED: a hop could not be resolved (dynamic dispatch, unresolved import, limit); this is not evidence of absence.
 */
export const REACHABILITY = ["RESOLVED_FROM_ENTRY", "NOT_FROM_ENTRY", "UNRESOLVED"] as const;

export const GUARD_VERDICTS = [
  "ENFORCED_STATIC", "MISSING", "NOT_DOMINATING", "WEAKER_THAN_HARD", "ONE_SIDED", "APPROVAL_BYPASS",
  "BOUND_UNRESOLVED", "UNIT_UNCERTAIN", "NO_ENVELOPE", "NOT_EVALUATED",
] as const;
export const GuardVerdictSchema = z.enum(GUARD_VERDICTS);
export type GuardVerdict = z.infer<typeof GuardVerdictSchema>;

export const ConstraintSchema = z.strictObject({
  side: z.enum(["upper", "lower"]),
  inclusive: z.boolean(),
  /** Exact decimal string, or null when the bound is not a statically resolvable constant. */
  bound: z.string().nullable(),
  bound_text: z.string(),
  subject: z.string(),
  location: LocationSchema,
  site: z.number().int().nonnegative(),
  /** `arithmetic`: the compared value is derived from the sink value by ×÷+−; its unit is not tied to the envelope. */
  derived: z.enum(["none", "arithmetic"]),
  /** The tracked value is reassigned between this guard and the sink. */
  invalidated: z.boolean(),
  how: z.string(),
});
export type Constraint = z.infer<typeof ConstraintSchema>;

export const GuardSchema = z.strictObject({
  verdict: GuardVerdictSchema,
  required: z.strictObject({ declaration_id: z.string(), hard: z.strictObject({ min: z.string(), max: z.string() }) }).nullable(),
  constraints: z.array(ConstraintSchema),
  /** Non-terminating guards, validator calls and approval-conditional checks seen on the path. */
  indicators: z.array(z.strictObject({ kind: z.enum(["NON_TERMINATING_GUARD", "SCHEMA_VALIDATOR", "APPROVAL_CONDITIONAL", "ASSERTION", "GUARD_FUNCTION"]), location: LocationSchema, detail: z.string() })),
  reasons: z.array(z.string()),
});
export type Guard = z.infer<typeof GuardSchema>;

export const FlowOriginSchema = z.strictObject({
  origin_id: z.string(),
  kind: OriginKindSchema,
  channel: z.string().nullable(),
  property: z.string().nullable(),
  endpoint_ids: z.array(z.string()),
  consumer_ids: z.array(z.string()),
  detail: z.string(),
  reachability: z.enum(REACHABILITY),
  /** source → transform… → validation/authorization indicators → sink → side-effect (`cdas.finding.v1` path steps). */
  steps: z.array(PathStepSchema),
  hops: z.number().int().nonnegative(),
  guard: GuardSchema.nullable(),
  transposition: z.strictObject({
    sink_field: z.string(), source_property: z.string(), source_identifier_words: z.array(z.string()), basis: z.literal("NAME_BASED_STATIC"),
  }).nullable(),
});
export type FlowOrigin = z.infer<typeof FlowOriginSchema>;

export const FlowSchema = z.strictObject({
  flow_id: z.string(),
  candidate_id: z.string(),
  symbol: z.string(),
  location: LocationSchema,
  /** `test`: the sink argument is in a test-classified source: analysed, never gating. */
  origin_class: z.enum(["production", "test"]),
  sink: z.strictObject({ sink_id: z.string(), category: z.string(), callee: z.string(), location: LocationSchema }),
  /** Repository function(s) the value passes through before the sink (call sites, source→sink order). */
  via: z.array(LocationSchema),
  envelope: z.strictObject({ status: z.enum(["COVERED", "MISSING", "CONFLICT", "BLOCKED_FILE"]), declaration_id: z.string().nullable() }),
  spec_request_id: z.string().nullable(),
  origins: z.array(FlowOriginSchema),
});
export type Flow = z.infer<typeof FlowSchema>;

export const FlowRuleResultSchema = z.strictObject({
  rule_id: z.enum(["CDAS-FLOW-ENVELOPE-GUARD", "CDAS-FLOW-APPROVAL-BYPASS", "CDAS-FLOW-FIELD-TRANSPOSITION"]),
  status: z.enum(["FAIL", "NOT_PERFORMED", "INCONCLUSIVE"]),
  origin_class: z.enum(["production", "test"]),
  flow_id: z.string(),
  origin_id: z.string(),
  location: LocationSchema,
  endpoint_ids: z.array(z.string()),
  message: z.string(),
  evidence_basis: z.enum(["STATIC_DOMINANCE", "NAME_BASED_STATIC"]),
});
export type FlowRuleResult = z.infer<typeof FlowRuleResultSchema>;

export const DataflowSchema = z.strictObject({
  schema: z.literal(DATAFLOW_SCHEMA),
  cdas: z.strictObject({ tool: z.string(), stage: z.literal("6"), parser: z.strictObject({ name: z.literal("typescript"), version: z.string() }), rules_hash: Sha256, rules_version: z.number().int() }),
  binding: z.strictObject({ subject_hash: Sha256, binding_hash: Sha256, lexicon_hash: Sha256, declaration_set_hash: Sha256 }),
  mode: z.literal("SYNTAX_ONLY"),
  flows: z.array(FlowSchema),
  rules: z.array(FlowRuleResultSchema),
  summary: z.strictObject({
    flows: z.number().int(), origins: z.number().int(),
    by_kind: z.record(z.string(), z.number().int()),
    by_verdict: z.record(z.string(), z.number().int()),
    rule_fail: z.number().int(), rule_not_performed: z.number().int(), rule_inconclusive: z.number().int(),
    test_fail: z.number().int(),
  }),
  analyses: z.array(AnalysisSchema),
  gate: z.strictObject({ clean: z.boolean(), blockers: z.array(z.string()) }),
});
export type Dataflow = z.infer<typeof DataflowSchema>;

/* ---------- attack graph ---------- */

export const GraphNodeSchema = z.strictObject({
  node_id: z.string(),
  type: z.enum(["entry", "source", "transform", "validation", "authorization", "sink", "side-effect"]),
  label: z.string(),
  location: LocationSchema.nullable(),
  /** Static indicators are lexical/AST observations: presence is not proof the control works or runs first. */
  evidence: z.enum(["STATIC_FACT", "STATIC_INDICATOR"]),
});
export const GraphEdgeSchema = z.strictObject({ from: z.string(), to: z.string(), order: z.number().int().nonnegative(), path_id: z.string() });
export const GraphPathSchema = z.strictObject({
  path_id: z.string(),
  flow_id: z.string(),
  origin_id: z.string(),
  /** Endpoint id (HTTP-style entry) or, when `entry_kind` is "CONSUMER", the message consumer id. */
  entry: z.string().nullable(),
  /** Present only for message-consumer entries; absent for endpoint entries (so endpoint paths are byte-identical to before). */
  entry_kind: z.literal("CONSUMER").optional(),
  reachability: z.enum(REACHABILITY),
  guard_verdict: GuardVerdictSchema.nullable(),
  origin_class: z.enum(["production", "test"]),
  steps: z.array(PathStepSchema),
  node_ids: z.array(z.string()),
});
export const SarifThreadFlowLocationSchema = z.strictObject({
  location: z.strictObject({
    physicalLocation: z.strictObject({
      artifactLocation: z.strictObject({ uri: z.string() }),
      region: z.strictObject({ startLine: z.number().int() }).optional(),
    }),
    message: z.strictObject({ text: z.string() }),
  }),
  nestingLevel: z.literal(0),
});
export type SarifThreadFlowLocation = z.infer<typeof SarifThreadFlowLocationSchema>;

export const PathCodeFlowSchema = z.strictObject({
  path_id: z.string(),
  codeFlows: z.array(z.strictObject({
    threadFlows: z.array(z.strictObject({
      locations: z.array(SarifThreadFlowLocationSchema),
    })),
  })),
});
export type PathCodeFlow = z.infer<typeof PathCodeFlowSchema>;

export const AttackGraphSchema = z.strictObject({
  schema: z.literal(ATTACK_GRAPH_SCHEMA),
  dataflow_digest: Sha256,
  nodes: z.array(GraphNodeSchema),
  edges: z.array(GraphEdgeSchema),
  paths: z.array(GraphPathSchema),
  entries: z.array(z.strictObject({ endpoint_id: z.string(), kind: z.string(), method: z.string().nullable(), path: z.string().nullable(), origin: z.enum(["production", "test"]), flows: z.number().int(), unresolved_flows: z.number().int() })),
  /** Message consumers that are entries; omitted when none were supplied, so endpoint-only graphs are unchanged. */
  consumer_entries: z.array(z.strictObject({ consumer_id: z.string(), framework: z.string(), source: z.string().nullable(), origin: z.enum(["production", "test"]), flows: z.number().int(), unresolved_flows: z.number().int() })).optional(),
  code_flows: z.array(PathCodeFlowSchema).optional(),
  limits: z.array(z.string()),
});
export type AttackGraph = z.infer<typeof AttackGraphSchema>;
