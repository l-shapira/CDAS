import { z } from "zod";
import { LimitsSchema } from "@cdas/core";

/** Control-plane schemas (doc §2, §5–7, §48.1, §54.4). Versions are bumped on any breaking change. */

export const PHASES = ["DISCOVER", "BASELINE", "DETERMINISTIC", "ADVERSARIAL", "REPAIR", "RETEST", "COVERAGE", "HUMAN_GATE"] as const;
export const TERMINALS = ["PASS", "FAIL", "WAIVED", "INCOMPLETE"] as const;
/** doc §0A.2 */
export const REVIEW_MODES = [
  "SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME",
] as const;

export const PhaseSchema = z.enum(PHASES);
export const TerminalSchema = z.enum(TERMINALS);
export const ReviewModeSchema = z.enum(REVIEW_MODES);
export type Phase = z.infer<typeof PhaseSchema>;
export type Terminal = z.infer<typeof TerminalSchema>;
export type ReviewMode = z.infer<typeof ReviewModeSchema>;

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const GitObject = z.string().regex(/^[0-9a-f]{40}([0-9a-f]{24})?$/);

/** doc §6: allow/deny paths and tools; enforced in code, never by instruction. */
export const ScopeSpecSchema = z.object({
  allow: z.array(z.string()).min(1),
  deny: z.array(z.string()),
  tools: z.array(z.string()),
});
export type ScopeSpec = z.infer<typeof ScopeSpecSchema>;

/** Written by every new binding. v2 differs from v1 only in `dirty`: `null` means unknown (no version control). */
export const BINDING_SCHEMA = "cdas.binding.v2";
/** Historical persisted bindings. Readable, never written, never upgraded or reinterpreted as v2. */
export const BINDING_SCHEMA_V1 = "cdas.binding.v1";
/** Every binding schema version this build can read. Anything else is UNSUPPORTED_SCHEMA (see UnsupportedSchemaError). */
export const SUPPORTED_BINDING_SCHEMAS = [BINDING_SCHEMA_V1, BINDING_SCHEMA] as const;

const bindingFields = {
  repo: z.object({ vcs: z.enum(["git", "none"]), identity: z.string() }),
  base: z.object({ ref: z.string(), commit: GitObject, tree: GitObject }).nullable(),
  head: z.object({ commit: GitObject, tree: GitObject }).nullable(),
  files: z.array(z.object({ path: z.string(), sha256: Sha256 })),
  changed_files: z.array(z.string()),
  components: z.object({ rule_set: z.string(), policy: z.string(), context: z.string(), config: z.string() }),
  tools: z.array(z.object({ name: z.string(), version: z.string() })),
  env: z.record(z.string(), z.string()),
  scope: ScopeSpecSchema,
  /** Limits in force; they decide what is rejected, so they are bound like any other input. */
  limits: LimitsSchema,
  subject_hash: Sha256,
};
/**
 * doc §5, §48.1: everything the reviewed subject and its evidence are bound to (current version, v2).
 * `dirty`: true = positively dirty; false = positively clean (Git state read); null = UNKNOWN (not a Git work tree).
 */
export const SourceBindingSchema = z.object({ schema: z.literal(BINDING_SCHEMA), ...bindingFields, dirty: z.boolean().nullable() });
export type SourceBinding = z.infer<typeof SourceBindingSchema>;
/** v1 as it was persisted: `dirty` is a plain boolean (false was reported for non-Git directories). */
export const SourceBindingV1Schema = z.object({ schema: z.literal(BINDING_SCHEMA_V1), ...bindingFields, dirty: z.boolean() });
export type SourceBindingV1 = z.infer<typeof SourceBindingV1Schema>;
/** What a persisted binding.json may hold. Each version keeps its own validation; nothing is converted. */
export const StoredBindingSchema = z.union([SourceBindingSchema, SourceBindingV1Schema]);
export type StoredBinding = SourceBinding | SourceBindingV1;

/**
 * Explicit result for a schema version this build does not support (never a generic parse failure, never a silent
 * upgrade/downgrade). `code` is stable: UNSUPPORTED_SCHEMA. `readable_not_writable` is true for a known historical version
 * offered where only the current version may be written or supplied.
 */
export class UnsupportedSchemaError extends Error {
  readonly code = "UNSUPPORTED_SCHEMA" as const;
  constructor(
    readonly artifact: string, readonly found: string | null, readonly supported: readonly string[],
    readonly readable_not_writable = false, where = "",
  ) {
    super(`UNSUPPORTED_SCHEMA: ${artifact}${where ? ` ${where}` : ""} has schema ${found === null ? "(missing)" : `'${found}'`}; `
      + (readable_not_writable ? `'${found}' is readable but not accepted here (only the current version is written or supplied); recompute the binding. `
        : "no migration or reinterpretation is performed. ")
      + `Supported: ${supported.join(", ")}`);
    this.name = "UnsupportedSchemaError";
  }
}

/** Parse a binding supplied by a caller (createRun/completePhase): current version only. */
export function parseCurrentBinding(raw: unknown, where: string): SourceBinding {
  const found = typeof raw === "object" && raw !== null && typeof (raw as { schema?: unknown }).schema === "string" ? (raw as { schema: string }).schema : null;
  if (found === BINDING_SCHEMA) return SourceBindingSchema.parse(raw);
  throw new UnsupportedSchemaError("binding", found, [BINDING_SCHEMA], found === BINDING_SCHEMA_V1, where);
}

export const PhaseResultSchema = z.object({
  phase: PhaseSchema,
  iteration: z.number().int().positive(),
  status: z.enum(["COMPLETED", "INSUFFICIENT", "ERROR"]),
  open_findings: z.number().int().nonnegative(),
  subject_hash: Sha256,
  receipt_hash: Sha256,
  reason: z.string(),
});
export type PhaseResult = z.infer<typeof PhaseResultSchema>;

export const DECISIONS = ["APPROVE", "REJECT", "WAIVE", "REMEDIATE"] as const;
export const DECISION_SCHEMA = "cdas.human_decision.v1";
/** doc §54.4: immutable external decision. It never alters deterministic results. */
export const HumanDecisionSchema = z.object({
  schema: z.literal(DECISION_SCHEMA),
  review_id: z.string(),
  subject_hash: Sha256,
  findings_considered: z.array(z.string()),
  policy_hash: z.string(),
  time: z.string(),
  identity: z.string().min(1),
  decision: z.enum(DECISIONS),
  reason: z.string().min(1),
});
export type HumanDecision = z.infer<typeof HumanDecisionSchema>;

export const STATE_SCHEMA = "cdas.run_state.v1";
export const RunStateSchema = z.object({
  schema: z.literal(STATE_SCHEMA),
  run_id: z.string(),
  mode: ReviewModeSchema,
  subject_hash: Sha256,
  binding_hash: Sha256,
  max_iterations: z.number().int().positive(),
  iteration: z.number().int().positive(),
  phase: PhaseSchema.nullable(),
  terminal: TerminalSchema.nullable(),
  terminal_reason: z.string().nullable(),
  open_findings: z.number().int().nonnegative(),
  /** Explicit, never-silent reasons a human must see at the gate (e.g. repair budget exhausted). */
  escalations: z.array(z.string()),
  history: z.array(z.object({
    phase: PhaseSchema, iteration: z.number().int().positive(), status: z.string(), receipt_hash: Sha256.nullable(),
  })),
});
export type RunState = z.infer<typeof RunStateSchema>;

export const EvidenceRefSchema = z.object({
  /** Path relative to the run's evidence/ directory, posix separators. */
  path: z.string(),
  sha256: Sha256,
  /** Dependency key → hash at evidence creation (see freshness.ts dependencyKeys). */
  deps: z.record(z.string(), z.string()),
});
export type EvidenceRef = z.infer<typeof EvidenceRefSchema>;

export const RECEIPT_SCHEMA = "cdas.receipt.v1";
/** doc §7 receipt, extended with binding/deps for freshness (§48.14). */
export const ReceiptSchema = z.object({
  schema: z.literal(RECEIPT_SCHEMA),
  receipt_id: z.string(),
  review_id: z.string(),
  phase: PhaseSchema,
  iteration: z.number().int().positive(),
  mode: ReviewModeSchema,
  asset_hash: Sha256,
  binding_hash: Sha256,
  rule_set_hash: z.string(),
  toolchain_hash: Sha256,
  started: z.string(),
  completed: z.string(),
  scope: ScopeSpecSchema,
  status: z.enum(["COMPLETED", "INSUFFICIENT", "ERROR"]),
  open_findings: z.number().int().nonnegative(),
  reason: z.string(),
  evidence: z.array(EvidenceRefSchema),
  deps: z.record(z.string(), z.string()),
});
export type Receipt = z.infer<typeof ReceiptSchema>;

export const AuditEntrySchema = z.object({
  seq: z.number().int().nonnegative(),
  prev_hash: z.string(),
  at: z.string(),
  kind: z.enum(["RUN_CREATED", "PHASE_COMPLETED", "HUMAN_DECISION", "SCOPE_DECISION", "REJECTED",
    "INTAKE_SNAPSHOT_RECORDED", "INTAKE_SUBMISSION_CAPTURED", "INTAKE_ACKNOWLEDGED", "INTAKE_INVALIDATED", "INTAKE_DISPATCH_ADMITTED"]),
  data: z.unknown(),
  hash: Sha256,
});
export type AuditEntry = z.infer<typeof AuditEntrySchema>;
