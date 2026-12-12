import { z } from "zod";
import { DECIMAL_RE } from "./decimal.js";

/**
 * Evidence & finding model (doc §0A.1, §0A.13, §36–38, §40, §48.8, §48.16, §48.19, §54.5, §54.7).
 * §54.7 supersedes §36/§48.16: there is no `confidence` field. E-levels describe evidence, not probability.
 */

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const Decimal = z.string().regex(DECIMAL_RE);
const Id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200);

/** doc §54.7 (authoritative over §0A.13/§38): E0 is declaration/policy only, never "AI assertion". */
export const EVIDENCE_LEVELS = ["E0", "E1", "E2", "E3", "E4", "E5"] as const;
export const EvidenceLevelSchema = z.enum(EVIDENCE_LEVELS);
export type EvidenceLevel = z.infer<typeof EvidenceLevelSchema>;

/** The kind of an evidence item fixes its level; a level can never be asserted independently. */
export const EVIDENCE_KIND_LEVEL = {
  declaration: "E0", static: "E1", dataflow: "E2", test: "E3", runtime: "E4", poc: "E5",
} as const satisfies Record<string, EvidenceLevel>;
export const EvidenceKindSchema = z.enum(["declaration", "static", "dataflow", "test", "runtime", "poc"]);
export type EvidenceKind = z.infer<typeof EvidenceKindSchema>;

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const SeveritySchema = z.enum(SEVERITIES);
export type Severity = z.infer<typeof SeveritySchema>;

/** doc §0A.1 lifecycle. */
export const FINDING_STATES = ["observed", "suspected", "reachable", "exploitable", "validated", "disproven", "inconclusive"] as const;
export const FindingStateSchema = z.enum(FINDING_STATES);
export type FindingState = z.infer<typeof FindingStateSchema>;

/** Validation thresholds differ by class (user decision 2026-10-09): correctness E3, security E4. */
export const FindingClassSchema = z.enum(["correctness", "security"]);
export type FindingClass = z.infer<typeof FindingClassSchema>;

export const DispositionSchema = z.enum(["OPEN", "WAIVED"]);

/** doc §54.7 + §54.5. */
export const RULE_STATUSES = ["PASS", "FAIL", "NOT_APPLICABLE", "NOT_PERFORMED", "INCONCLUSIVE", "NEEDS_SPECIFICATION", "WAIVED"] as const;
export const RuleStatusSchema = z.enum(RULE_STATUSES);
export type RuleStatus = z.infer<typeof RuleStatusSchema>;

export const LocationSchema = z.object({
  path: z.string().min(1),
  line: z.number().int().positive().nullable(),
  column: z.number().int().positive().nullable(),
  symbol: z.string().nullable(),
});
export type Location = z.infer<typeof LocationSchema>;

export const EndpointSchema = z.object({ kind: z.string().min(1), name: z.string(), location: LocationSchema.nullable() });

export const EvidenceItemSchema = z.object({
  evidence_id: Id,
  kind: EvidenceKindSchema,
  level: EvidenceLevelSchema,
  /** "supports" the finding or "refutes" it (needed for `disproven`). */
  polarity: z.enum(["supports", "refutes"]),
  description: z.string().min(1),
  /** Path inside the verification package evidence/ dir + its hash, or a source location. */
  artifact: z.object({ path: z.string(), sha256: Sha256 }).nullable(),
  location: LocationSchema.nullable(),
  provider: z.object({ tool: z.string(), version: z.string() }),
});
export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;

/** doc §48.8: expected vs observed with a mechanical delta. */
export const DeltaSchema = z.object({
  expected: z.unknown(),
  observed: z.unknown(),
  differences: z.array(z.object({ pointer: z.string(), expected: z.unknown(), observed: z.unknown() })),
});
export type Delta = z.infer<typeof DeltaSchema>;

export const PathStepSchema = z.object({
  role: z.enum(["source", "transform", "validation", "authorization", "sink", "side-effect"]),
  location: LocationSchema,
  note: z.string(),
});
export const DataflowPathSchema = z.object({ path_id: Id, steps: z.array(PathStepSchema).min(2) });
export type DataflowPath = z.infer<typeof DataflowPathSchema>;

export const TransitionRecordSchema = z.object({
  from: FindingStateSchema.nullable(),
  to: FindingStateSchema,
  evidence_ids: z.array(Id),
  reason: z.string().min(1),
});

export const FINDING_SCHEMA = "cdas.finding.v1";
/** doc §48.16 fields (minus `confidence`, see §54.7). */
export const FindingSchema = z.object({
  schema: z.literal(FINDING_SCHEMA),
  finding_id: Id,
  rule_id: Id,
  category: z.string().min(1),
  class: FindingClassSchema,
  severity: z.object({ value: SeveritySchema, origin: z.enum(["rule", "policy"]), reason: z.string().nullable() }),
  state: FindingStateSchema,
  disposition: DispositionSchema,
  evidence_level: EvidenceLevelSchema,
  subject_hash: Sha256,
  commit: z.string().nullable(),
  locations: z.array(LocationSchema).min(1),
  source: EndpointSchema.nullable(),
  sink: EndpointSchema.nullable(),
  path: DataflowPathSchema.nullable(),
  expected: z.string(),
  observed: z.string(),
  delta: DeltaSchema.nullable(),
  reproduction: z.object({ input: z.unknown(), actual: z.unknown(), receipt_id: z.string().nullable() }).nullable(),
  evidence: z.array(EvidenceItemSchema),
  providers: z.array(z.object({ tool: z.string(), version: z.string() })).min(1),
  root_cause_key: Sha256,
  /** Specification request this finding is waiting on (doc §54.5, §34.9). */
  spec_request_id: Id.nullable(),
  history: z.array(TransitionRecordSchema).min(1),
});
export type Finding = z.infer<typeof FindingSchema>;

export const RuleResultSchema = z.object({
  rule_id: Id,
  status: RuleStatusSchema,
  reason: z.string().min(1),
  finding_ids: z.array(Id),
  subject_hash: Sha256,
});
export type RuleResult = z.infer<typeof RuleResultSchema>;

/** doc §48.19 execution receipt. */
export const ExecutionReceiptSchema = z.object({
  action_id: Id,
  goal: z.string().min(1),
  tool: z.string().min(1),
  tool_version: z.string(),
  parameters: z.record(z.string(), z.unknown()),
  expected_outcome: z.string().min(1),
  validation_strategy: z.array(z.string()).min(1),
  result: RuleStatusSchema,
  delta: DeltaSchema.nullable(),
  evidence_refs: z.array(Id),
  subject_hash: Sha256,
});
export type ExecutionReceipt = z.infer<typeof ExecutionReceiptSchema>;

/** doc §48.18 / GR-022: disagreement is resolved by a probe, never by averaging or dropping. */
export const ConflictSchema = z.object({
  conflict_id: Id,
  root_cause_key: Sha256,
  claims: z.array(z.object({ provider: z.string(), status: RuleStatusSchema, finding_id: Id.nullable() })).min(2),
  status: z.enum(["OPEN", "RESOLVED"]),
  probe_action_id: Id.nullable(),
  resolution: RuleStatusSchema.nullable(),
});
export type Conflict = z.infer<typeof ConflictSchema>;

/* ---------- §34.9 domain plausibility (user-added) ---------- */

export const ENVELOPE_SCHEMA = "cdas.value_envelope.v1";
export const ValueEnvelopeSchema = z.object({
  schema: z.literal(ENVELOPE_SCHEMA),
  envelope_id: Id,
  quantity: z.object({
    name: z.string().min(1),
    /** ISO 4217 code for money, or a unit name. */
    unit: z.string().min(1),
    scale: z.enum(["major", "minor"]),
    minor_per_major: z.number().int().positive().nullable(),
  }),
  applies_to: z.array(z.object({ field: z.string().min(1), sink: z.string().nullable() })).min(1),
  /** Absolute bounds. No approval of any count can override `hard` (Citi $81T was approved by two people). */
  hard: z.object({ min: Decimal, max: Decimal }),
  /** Contextual plausible ranges, e.g. { when: { category: "costume-jewelry" }, min: "1", max: "500" }. */
  plausible: z.array(z.object({ when: z.record(z.string(), z.string()), min: Decimal, max: Decimal })),
  /** Relative bounds against a named baseline (balance, amount due, order subtotal, recorded baseline). */
  relative: z.array(z.object({ baseline: z.string().min(1), max_ratio: Decimal })),
  /** Between plausible max and hard max: allowed only through a gate that displays magnitude + verdict. */
  escalation: z.object({ above: Decimal, display: z.array(z.enum(["normalized_amount", "baseline_ratio", "envelope_verdict"])).min(3) }).nullable(),
  declared_by: z.string().min(1),
  reason: z.string().min(1),
});
export type ValueEnvelope = z.infer<typeof ValueEnvelopeSchema>;

export const SPEC_REQUEST_SCHEMA = "cdas.spec_request.v1";
/** A blocking question to a human (doc §54.5). CDAS asks; it never invents a range. */
export const SpecRequestSchema = z.object({
  schema: z.literal(SPEC_REQUEST_SCHEMA),
  request_id: Id,
  kind: z.enum(["VALUE_ENVELOPE", "POLICY", "THRESHOLD", "ACCEPTANCE_CRITERION"]),
  status: z.enum(["OPEN", "ANSWERED", "DECLINED"]),
  raised_at: z.enum(["PLAN", "CODE_INSPECTION"]),
  subject: z.object({ field: z.string().min(1), sink: z.string().nullable(), locations: z.array(LocationSchema).min(1) }),
  question: z.string().min(1),
  required: z.array(z.string()).min(1),
  answer: z.object({ ref: z.string(), sha256: Sha256, by: z.string().min(1) }).nullable(),
});
export type SpecRequest = z.infer<typeof SpecRequestSchema>;

/* ---------- evidence graph ---------- */

export const EvidenceGraphSchema = z.object({
  nodes: z.array(z.object({ id: Id, type: z.enum(["observation", "finding", "path", "evidence", "action", "spec_request"]) })),
  edges: z.array(z.object({
    from: Id, to: Id, type: z.enum(["enables", "dedupes", "supersedes", "supports", "refutes", "awaits"]),
  })),
});
export type EvidenceGraph = z.infer<typeof EvidenceGraphSchema>;
