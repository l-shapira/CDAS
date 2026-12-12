import { z } from "zod";
import { LocationSchema, RuleStatusSchema, SpecRequestSchema } from "@cdas/findings";
import { ASSERTION_TYPES, CRITICALITY, HTTP_METHODS, ORACLE_CLASSES, QUERY_KINDS, REQUIREMENT_KINDS } from "./vocab.js";

/**
 * Stage 7 schemas (all `cdas.*.v1`). The two input artifacts are authoritative only when schema-valid; every object is
 * strict (an unknown key is an error, never silently dropped). Output schemas reuse `cdas.spec_request.v1`, the finding
 * rule-status vocabulary and `cdas.finding.v1` locations unchanged: no parallel finding schema or gate is defined here.
 */

export const REQUIREMENTS_FILE_SCHEMA = "cdas.requirements_file.v1";
export const EXPECTED_OUTCOME_SCHEMA = "cdas.expected_outcome.v1";
export const PLAN_SCHEMA = "cdas.plan.v1";
export const TRACEABILITY_SCHEMA = "cdas.traceability.v1";
export const COVERAGE_SCHEMA = "cdas.requirement_coverage.v1";
export const OUTCOME_DELTA_SCHEMA = "cdas.outcome_delta.v1";
export const PLAN_CHALLENGE_SCHEMA = "cdas.plan_challenge.v1";

export const REQUIREMENTS_FILE_PATH = ".cdas/requirements.json";
export const PLAN_FILE_PATH = ".cdas/plan.json";

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const prefixed = (p: string): z.ZodString => z.string().regex(new RegExp(`^${p}-[A-Za-z0-9][A-Za-z0-9._:-]*$`)).max(200);
const Token = z.string().min(1).max(200);
const Text = z.string().min(1).max(2000);
const Pointer = z.string().regex(/^(\/[^/]+)+$/, "absolute JSON pointer").max(500);
const RelPath = z.string().min(1).max(4096).refine((p) => !p.startsWith("/") && !/^[A-Za-z]:/.test(p) && !p.includes("\\") && !p.split("/").includes("..") && !p.includes("//"), "root-relative posix path without '..'");
const Glob = z.string().min(1).max(500).regex(/^[A-Za-z0-9._\-/*?]+$/, "glob: letters, digits, . _ - / * ? only");
const Version = z.number().int().positive();

export const ReqId = prefixed("REQ");
export const UcId = prefixed("UC");
export const AcId = prefixed("AC");
export const OutId = prefixed("OUT");
export const LinkId = prefixed("LNK");
export const TaskId = prefixed("TASK");
export const AsmId = prefixed("ASM");
export const FieldId = prefixed("FLD");
export const TestId = prefixed("TST");
export const ChangeId = prefixed("CHG");

export const CriticalitySchema = z.enum(CRITICALITY);
export const OracleClassSchema = z.enum(ORACLE_CLASSES);
export const MethodSchema = z.enum(HTTP_METHODS);
export const TargetSchema = z.strictObject({ path: RelPath, symbol: Token.nullable() });
export type Target = z.infer<typeof TargetSchema>;

/* ---------- assertions (closed vocabulary; argument structure fixed per type) ---------- */

const A = <T extends string, S extends z.ZodType>(type: T, args: S) => z.strictObject({ type: z.literal(type), args });
export const AssertionSchema = z.discriminatedUnion("type", [
  A("status_equals", z.strictObject({ status: z.number().int().min(100).max(599) })),
  A("persisted_count", z.strictObject({ entity: Token, count: z.number().int().nonnegative() })),
  A("response_references_persisted", z.strictObject({ entity: Token, response_pointer: Pointer })),
  A("audit_record_created", z.strictObject({ event: Token })),
  A("duplicate_has_no_additional_effect", z.strictObject({ idempotency_key: Token })),
  A("rejected_no_side_effect", z.strictObject({ error_code: Token })),
  A("out_of_envelope_rejected_no_side_effect", z.strictObject({ field: Token, declaration_id: Token, error_code: Token })),
  A("field_equals", z.strictObject({ pointer: Pointer, value: z.union([z.string().max(2000), z.number().refine(Number.isFinite), z.boolean(), z.null()]) })),
]);
export type Assertion = z.infer<typeof AssertionSchema>;
// Compile-time check that the discriminated union covers exactly the closed vocabulary.
const _assertionTypes: (typeof ASSERTION_TYPES)[number] extends Assertion["type"] ? true : never = true;
void _assertionTypes;

export const TriggerSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("http"), method: MethodSchema, route: z.string().regex(/^\/[^\s]*$/).max(500) }),
  z.strictObject({ kind: z.literal("message"), source: Token }),
  z.strictObject({ kind: z.literal("call"), path: RelPath, symbol: Token }),
]);
export type Trigger = z.infer<typeof TriggerSchema>;

/** cdas.expected_outcome.v1 (doc §48.7: actor / trigger / expected, with a deterministic oracle class). */
export const ExpectedOutcomeSchema = z.strictObject({
  schema: z.literal(EXPECTED_OUTCOME_SCHEMA),
  outcome_id: OutId,
  requirement_ids: z.array(ReqId).min(1).max(200),
  actor: Token,
  trigger: TriggerSchema,
  oracle_classes: z.array(OracleClassSchema).min(1).max(4),
  expected: z.array(AssertionSchema).min(1).max(100),
  mandatory: z.boolean(),
  criticality: CriticalitySchema,
});
export type ExpectedOutcome = z.infer<typeof ExpectedOutcomeSchema>;

/* ---------- cdas.requirements_file.v1 ---------- */

export const CheckRefSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("outcome"), outcome_id: OutId }),
  z.strictObject({ kind: z.literal("test"), path: RelPath, name: Token.nullable() }),
]);
export type CheckRef = z.infer<typeof CheckRefSchema>;

export const RequirementSchema = z.strictObject({
  id: ReqId, title: Token, kind: z.enum(REQUIREMENT_KINDS), statement: Text,
  mandatory: z.boolean(), criticality: CriticalitySchema,
  /** References to other requirements; a cycle is reported (CDAS-REQ-REFERENCE-CYCLE). */
  depends_on: z.array(ReqId).max(200),
});
export const UseCaseSchema = z.strictObject({ id: UcId, title: Token, actor: Token, trigger: Text, requirement_ids: z.array(ReqId).max(200) });
export const AcceptanceCriterionSchema = z.strictObject({
  id: AcId, statement: Text, requirement_ids: z.array(ReqId).min(1).max(200), use_case_ids: z.array(UcId).max(200), check: CheckRefSchema.nullable(),
});
export const LinkSchema = z.strictObject({ link_id: LinkId, requirement_id: ReqId, kind: z.enum(["implements", "verified_by"]), target: TargetSchema });

export const RequirementsFileSchema = z.strictObject({
  schema: z.literal(REQUIREMENTS_FILE_SCHEMA),
  requirements_version: Version,
  requirements: z.array(z.unknown()).max(2000),
  use_cases: z.array(z.unknown()).max(2000),
  acceptance_criteria: z.array(z.unknown()).max(5000),
  outcomes: z.array(z.unknown()).max(5000),
  links: z.array(z.unknown()).max(10000),
});
export interface RequirementsFile {
  schema: typeof REQUIREMENTS_FILE_SCHEMA;
  requirements_version: number;
  requirements: z.infer<typeof RequirementSchema>[];
  use_cases: z.infer<typeof UseCaseSchema>[];
  acceptance_criteria: z.infer<typeof AcceptanceCriterionSchema>[];
  outcomes: ExpectedOutcome[];
  links: z.infer<typeof LinkSchema>[];
}

/* ---------- counterfactual queries (closed vocabulary, §48.11) ---------- */

export const QuerySchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("SOLE_CALLER"), target: z.strictObject({ path: RelPath, symbol: Token }), expected_caller: TargetSchema }),
  z.strictObject({ kind: z.literal("NO_OTHER_REFERENCES"), target: TargetSchema, allowed_paths: z.array(RelPath).max(500) }),
  z.strictObject({ kind: z.literal("ENDPOINT_EXISTS"), method: MethodSchema, route: z.string().regex(/^\/[^\s]*$/).max(500) }),
  z.strictObject({ kind: z.literal("FIELD_TYPE_CHANGE_CONSUMERS"), target: z.strictObject({ path: RelPath, symbol: Token }), from_type: Token, to_type: Token }),
]);
export type Query = z.infer<typeof QuerySchema>;
const _queryKinds: (typeof QUERY_KINDS)[number] extends Query["kind"] ? true : never = true;
void _queryKinds;

/* ---------- cdas.plan.v1 ---------- */

export const ComponentSchema = z.strictObject({
  path: RelPath, symbol: Token.nullable(), change: z.enum(["ADD", "MODIFY", "REMOVE"]),
  /** PLAN-011: required to ADD a symbol whose name already exists in the code index. */
  duplicate_justification: Text.nullable(),
});
export const TaskSchema = z.strictObject({
  task_id: TaskId, title: Token, kind: z.enum(["OUTCOME", "ENABLING"]),
  outcome_ids: z.array(OutId).max(200), requirement_ids: z.array(ReqId).max(200), enabling_reason: Text.nullable(),
  components: z.array(ComponentSchema).min(1).max(500),
  /** New dependency edges (importer path → imported path) this task introduces (PLAN-003). */
  dependencies: z.array(z.strictObject({ from: RelPath, to: RelPath })).max(500),
  trust_boundary: z.strictObject({ new_inputs: z.array(Token).max(100), attested_none: z.boolean() }),
  error_paths: z.array(Token).max(100),
  security_controls: z.array(Token).max(100),
  observability: z.array(Token).max(100),
  affects_persistent_state: z.boolean(),
  rollback: Text.nullable(),
  pattern_use: z.array(z.strictObject({ pattern_id: Token, exception: Text.nullable() })).max(100),
  complexity: z.array(z.strictObject({ unit: Token, outcome_ids: z.array(OutId).max(200), requirement_ids: z.array(ReqId).max(200) })).max(100),
  assumption_ids: z.array(AsmId).max(200),
});
export const InterfaceChangeSchema = z.strictObject({
  change_id: ChangeId, task_id: TaskId,
  target: z.discriminatedUnion("kind", [
    z.strictObject({ kind: z.literal("endpoint"), method: MethodSchema, route: z.string().regex(/^\/[^\s]*$/).max(500) }),
    z.strictObject({ kind: z.literal("symbol"), path: RelPath, symbol: Token }),
  ]),
  compatibility: z.enum(["COMPATIBLE", "BREAKING"]),
  affected_consumers: z.array(TargetSchema).max(1000),
  migration: Text.nullable(), versioning: Text.nullable(),
});
export const PlannedTestSchema = z.strictObject({
  test_id: TestId, task_id: TaskId, path: RelPath,
  covers_outcome_ids: z.array(OutId).max(200), covers_ac_ids: z.array(AcId).max(200),
});
export const AssumptionSchema = z.strictObject({
  assumption_id: AsmId, statement: Text, risk: z.enum(["high", "medium", "low"]), falsifier: QuerySchema.nullable(),
});
/**
 * A planned-field envelope: a NON-OPERATIVE planned contract. It is never read by the Stage 4a envelope loader and is
 * never active enforcement. Promotion requires the field to exist, its selector to be verified against the code, and
 * a declaration to be added to `.cdas/envelopes.json` (decision of 2026-10-11).
 */
export const PlannedFieldSchema = z.strictObject({
  /** Stable id, independent of any code selector (which cannot resolve before implementation). */
  field_id: FieldId,
  task_id: TaskId,
  name: Token,
  category: z.enum(["money", "quantity"]),
  /** The anticipated implementation field or sink location; not required to resolve. */
  intended_selector: TargetSchema,
  /** Value-moving sink the value will reach, and the requirements/outcomes it supports. */
  sink: Token.nullable(),
  purpose: z.strictObject({ requirement_ids: z.array(ReqId).max(200), outcome_ids: z.array(OutId).max(200) }),
  /** The proposed value constraints. Null members are reported as incomplete; CDAS never supplies a default. */
  proposed_envelope: z.strictObject({
    value_kind: z.enum(["integer", "decimal"]).nullable(),
    unit: Token.nullable(),
    hard_min: z.number().finite().nullable(),
    hard_max: z.number().finite().nullable(),
    scale: z.number().int().min(0).max(18).nullable(),
  }),
  /** The id the active declaration will carry in .cdas/envelopes.json. Never inferred from the field name. */
  declaration_id: Token.nullable().optional(),
  binding_status: z.literal("PENDING_IMPLEMENTATION_BINDING"),
});

export const PlanSchema = z.strictObject({
  schema: z.literal(PLAN_SCHEMA),
  plan_id: Token,
  plan_version: Version,
  /** Canonical digest of the requirements file this plan was authored against (plan/implementation separation, §48.21). */
  requirements_digest: Sha256,
  scope: z.strictObject({ allow: z.array(Glob).min(1).max(500) }),
  /** Declared architecture direction as forbidden edges; null = no direction declared. */
  architecture: z.strictObject({ forbidden_dependencies: z.array(z.strictObject({ from: Glob, to: Glob, reason: Text })).max(500) }).nullable(),
  tasks: z.array(TaskSchema).min(1).max(2000),
  interface_changes: z.array(InterfaceChangeSchema).max(2000),
  tests: z.array(PlannedTestSchema).max(5000),
  assumptions: z.array(AssumptionSchema).max(2000),
  planned_fields: z.array(PlannedFieldSchema).max(2000),
});
export type Plan = z.infer<typeof PlanSchema>;
export type Task = z.infer<typeof TaskSchema>;

/* ---------- outputs ---------- */

const Provenance = z.enum(["DECLARED", "EVIDENCED"]);
export const EVIDENCE_BASIS = [
  "DECLARED_ONLY", "FILE_BOUND", "FILE_BOUND_SYMBOL_NOT_ANALYZED", "INVENTORY_ENDPOINT", "INVENTORY_TEST_FILE", "CODE_INDEX_SYMBOL",
  "OUTCOME_CONTRACT", "PLAN_TASK",
] as const;

export const TraceNodeSchema = z.object({
  node_id: z.string(),
  type: z.enum(["requirement", "use_case", "acceptance_criterion", "outcome", "check", "code", "test", "endpoint", "task"]),
  label: z.string(),
  location: LocationSchema.nullable(),
});
export const TraceEdgeSchema = z.object({
  from: z.string(), to: z.string(),
  type: z.enum(["decomposes", "refines", "checked_by", "asserted_by", "implemented_by", "verified_by", "triggers", "depends_on", "planned_by"]),
  provenance: Provenance,
  basis: z.enum(EVIDENCE_BASIS),
  /** The edge establishes a relation, never that the linked behavior is correct. */
  note: z.string(),
});

export const TraceabilitySchema = z.object({
  schema: z.literal(TRACEABILITY_SCHEMA),
  nodes: z.array(TraceNodeSchema),
  edges: z.array(TraceEdgeSchema),
  dangling: z.array(z.object({ from: z.string(), reference: z.string(), reason: z.string() })),
  orphans: z.object({
    requirements_without_implementation: z.array(z.string()),
    requirements_without_verification: z.array(z.string()),
    code_without_requirement: z.array(z.object({ kind: z.enum(["endpoint", "symbol"]), id: z.string(), location: LocationSchema.nullable() })),
    tests_without_requirement: z.array(z.string()),
  }),
  limits: z.array(z.string()),
  digest: Sha256,
});

const Dim = z.object({ total: z.number().int().nonnegative(), covered: z.number().int().nonnegative(), not_covered: z.array(z.string()) });
export const CoverageSchema = z.object({
  schema: z.literal(COVERAGE_SCHEMA),
  /** Raw counts per dimension (§48.7); no aggregate is a verdict. */
  dimensions: z.object({
    requirements_with_use_case: Dim, requirements_with_acceptance_criterion: Dim, acceptance_criteria_with_check: Dim,
    requirements_with_outcome_contract: Dim, requirements_with_declared_implementation: Dim, requirements_with_evidenced_implementation: Dim, requirements_with_planned_task: Dim,
    requirements_with_declared_verification: Dim, requirements_with_evidenced_verification: Dim,
    outcomes_planned: Dim, outcomes_observed: Dim,
  }),
  reverse: z.object({
    endpoints: z.object({ total: z.number(), linked: z.number(), unlinked: z.array(z.string()) }),
    tests: z.object({ total: z.number(), linked: z.number(), unlinked: z.array(z.string()) }),
  }),
  observed_outcomes: z.object({ status: z.literal("NOT_PERFORMED"), reason: z.string() }),
  /** Explanatory only; never a gate input. */
  scalar: z.object({ value: z.string().nullable(), basis: z.string() }),
  digest: Sha256,
});

/** cdas.outcome_delta.v1: the schema Stage 8 populates. Stage 7 emits it only with observed = NOT_PERFORMED. */
export const OutcomeDeltaSchema = z.object({
  schema: z.literal(OUTCOME_DELTA_SCHEMA),
  outcome_id: z.string(),
  expected: z.array(AssertionSchema),
  observed: z.object({ status: z.enum(["NOT_PERFORMED", "OBSERVED"]), value: z.unknown().nullable(), reason: z.string().nullable() }),
  delta: z.array(z.object({ assertion_index: z.number().int().nonnegative(), expected: z.unknown(), observed: z.unknown() })),
  evidence: z.array(z.string()),
  status: RuleStatusSchema,
});

export const RuleOutcomeSchema = z.object({
  rule_id: z.string(),
  /** The task, outcome, requirement, assumption or field this result is about; null for a whole-plan result. */
  subject: z.string().nullable(),
  status: RuleStatusSchema,
  reason: z.string(),
  locations: z.array(LocationSchema),
  /** A blocking result keeps the plan from being READY. */
  blocking: z.boolean(),
  evidence_basis: z.string(),
});

export const CounterfactualResultSchema = z.object({
  assumption_id: z.string(),
  query: QuerySchema,
  status: RuleStatusSchema,
  expected: z.string(),
  observed: z.string(),
  observed_count: z.number().int().nonnegative().nullable(),
  locations: z.array(LocationSchema),
  reasons: z.array(z.string()),
  limits: z.array(z.string()),
});

const Digest = z.object({ path: z.string(), file_sha256: Sha256, content_digest: Sha256 });
const ArtifactReport = z.object({
  path: z.string(),
  status: z.enum(["ABSENT", "VALID", "BLOCKED"]),
  file_sha256: Sha256.nullable(),
  content_digest: Sha256.nullable(),
  errors: z.array(z.object({ code: z.string(), pointer: z.string(), message: z.string() })),
});

export const PlanChallengeSchema = z.object({
  schema: z.literal(PLAN_CHALLENGE_SCHEMA),
  stage: z.literal("7"),
  tool: z.string(),
  vocabulary: z.object({ version: z.number(), hash: Sha256 }),
  inputs: z.object({
    requirements: ArtifactReport, plan: ArtifactReport,
    subject_hash: Sha256, binding_hash: Sha256,
    /** Stage 7 context component bound into `binding_hash`: hash of tool id, vocabulary hash, requirements path and plan path. */
    context_component: Sha256,
    plan_requirements_digest_matches: z.boolean().nullable(),
  }),
  /** Plan digest bound into the evidence (§48.21). Dependent implementation-phase evidence records it. */
  bound: z.object({ plan: Digest.nullable(), requirements: Digest.nullable(), traceability_digest: Sha256.nullable(), coverage_digest: Sha256.nullable() }),
  requirement_checks: z.array(RuleOutcomeSchema),
  plan_rules: z.array(RuleOutcomeSchema),
  counterfactuals: z.array(CounterfactualResultSchema),
  specification_requests: z.array(SpecRequestSchema),
  outcome_deltas: z.array(OutcomeDeltaSchema),
  gaps: z.array(z.object({ gap_id: z.string(), area: z.string(), status: z.enum(["NOT_PERFORMED", "INCONCLUSIVE", "NEEDS_SPECIFICATION"]), reason: z.string() })),
  limits: z.array(z.string()),
  /** READY/NOT_READY is distinct from PASS/FAIL/WAIVED (CR-11/CRV-014): it states only whether Stage 7 inputs are complete. */
  readiness: z.object({ verdict: z.enum(["READY", "NOT_READY"]), blockers: z.array(z.string()) }),
  execution: z.literal("NONE: no repository code, test or build was executed"),
  authority: z.literal("NONE: this report authorizes no gate, waives nothing and converts no prose into a requirement or plan"),
  digest: Sha256,
});
export type PlanChallenge = z.infer<typeof PlanChallengeSchema>;
export type RuleOutcome = z.infer<typeof RuleOutcomeSchema>;
export type CounterfactualResult = z.infer<typeof CounterfactualResultSchema>;
export type Traceability = z.infer<typeof TraceabilitySchema>;
export type Coverage = z.infer<typeof CoverageSchema>;
