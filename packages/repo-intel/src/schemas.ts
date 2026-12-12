import { z } from "zod";
import { LocationSchema, SpecRequestSchema } from "@cdas/findings";

/**
 * `cdas.inventory.v1` — the Stage 4a output (doc §0A.3, §39 Phase A, §48.2–48.6 inventory part, §55 items 8–9, §34.9).
 * Statuses are explicit everywhere. Coverage counts are raw counts (no score). NOT_PERFORMED / INCONCLUSIVE are
 * never verified coverage, and runtime coverage is NOT_PERFORMED until the Stage 8 sandbox exists.
 */

export const INVENTORY_SCHEMA = "cdas.inventory.v1";
const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);

export const AnalysisStatusSchema = z.enum(["PERFORMED", "PARTIAL", "NOT_PERFORMED", "INCONCLUSIVE"]);
export type AnalysisStatus = z.infer<typeof AnalysisStatusSchema>;

/** One unit of analysis CDAS did, could not do, or could only partly do — the explicit coverage ledger. */
export const AnalysisSchema = z.object({
  analysis_id: z.string(),
  status: AnalysisStatusSchema,
  reason: z.string().min(1),
  units: z.array(z.string()),
  deferred_to: z.string().nullable(),
});
export type Analysis = z.infer<typeof AnalysisSchema>;

export const HandlerSchema = z.object({
  kind: z.enum(["inline", "function", "unresolved", "none"]),
  name: z.string().nullable(),
  location: LocationSchema.nullable(),
});

const IndicatorSchema = z.object({ indicator: z.string(), location: LocationSchema });
export const STAGE_STATUSES = ["STATIC_INDICATOR", "NO_INDICATOR_FOUND", "NOT_ANALYZED"] as const;
export const ChainStageSchema = z.object({
  status: z.enum(STAGE_STATUSES),
  /** Lexical/AST indicators only: presence is not proof the control works or runs first. */
  indicators: z.array(IndicatorSchema),
});
export type ChainStage = z.infer<typeof ChainStageSchema>;
export const RuntimeCheckSchema = z.object({ check: z.string(), status: z.literal("NOT_PERFORMED"), reason: z.string() });

export const WebhookSchema = z.object({
  classification: z.literal("CANDIDATE"),
  reasons: z.array(z.string()).min(1),
  chain: z.object({
    authentication: ChainStageSchema, trust: ChainStageSchema, replay: ChainStageSchema,
    schema_validation: ChainStageSchema, idempotency: ChainStageSchema, processing: ChainStageSchema,
  }),
  chain_order: z.object({ status: z.literal("NOT_PERFORMED"), reason: z.string() }),
  runtime_checks: z.array(RuntimeCheckSchema),
});

export const EndpointSchema = z.object({
  endpoint_id: z.string(),
  language: z.enum(["node", "csharp", "cpp", "python"]),
  /** `test` when registered in a test-classified file (inventoried, counted separately, never dropped). */
  origin: z.enum(["production", "test"]),
  origin_evidence: z.string().nullable(),
  framework: z.string(),
  kind: z.enum(["http", "websocket", "websocket-message", "graphql", "rpc"]),
  method: z.string().nullable(),
  path: z.string().nullable(),
  route_path: z.string().nullable(),
  status: z.enum(["CLASSIFIED", "INCONCLUSIVE"]),
  reasons: z.array(z.string()),
  registration: LocationSchema,
  handler: HandlerSchema,
  middlewares: z.array(z.string()),
  mount_chain: z.array(z.string()),
  documented_by: z.array(z.string()),
  test_refs: z.array(LocationSchema),
  client_refs: z.array(LocationSchema),
  statically_analyzed: z.boolean(),
  runtime: z.literal("NOT_PERFORMED"),
  webhook: WebhookSchema.nullable(),
});
export type Endpoint = z.infer<typeof EndpointSchema>;

export const ConsumerSchema = z.object({
  consumer_id: z.string(),
  origin: z.enum(["production", "test"]),
  origin_evidence: z.string().nullable(),
  framework: z.string(),
  source: z.string().nullable(),
  status: z.enum(["CLASSIFIED", "INCONCLUSIVE"]),
  reasons: z.array(z.string()),
  registration: LocationSchema,
  handler: HandlerSchema,
  chain: z.object({ schema_validation: ChainStageSchema, idempotency: ChainStageSchema, processing: ChainStageSchema }),
  runtime: z.literal("NOT_PERFORMED"),
});
export type Consumer = z.infer<typeof ConsumerSchema>;

export const CountsSchema = z.object({
  discovered: z.number().int().nonnegative(),
  documented: z.number().int().nonnegative(),
  classified: z.number().int().nonnegative(),
  statically_analyzed: z.number().int().nonnegative(),
  test_referenced: z.number().int().nonnegative(),
  runtime_tested: z.number().int().nonnegative(),
  not_performed: z.number().int().nonnegative(),
  inconclusive: z.number().int().nonnegative(),
  documented_only: z.number().int().nonnegative(),
});
export type Counts = z.infer<typeof CountsSchema>;

/* ---------- §34.9 ---------- */

export const CandidateSchema = z.object({
  candidate_id: z.string(),
  kind: z.enum(["declaration", "sink-argument"]),
  symbol: z.string(),
  location: LocationSchema,
  families: z.array(z.enum(["money", "quantity", "unrecognized"])),
  matches: z.array(z.object({ word: z.string(), term: z.string(), rule: z.string(), origin: z.enum(["cdas", "repository"]) })),
  declared_type: z.string().nullable(),
  context: z.string(),
  applicability: z.enum(["APPLICABLE", "NOT_APPLICABLE"]),
  applicability_reason: z.string(),
  sinks: z.array(z.object({ sink_id: z.string(), category: z.string(), callee: z.string(), location: LocationSchema })),
  path: z.object({
    status: z.enum(["DETERMINED", "UNDETERMINED"]),
    steps: z.array(z.object({ role: z.enum(["source", "transform", "sink"]), location: LocationSchema, note: z.string() })),
  }),
  envelope: z.object({ status: z.enum(["COVERED", "MISSING", "CONFLICT", "BLOCKED_FILE"]), declaration_id: z.string().nullable() }),
});
export type Candidate = z.infer<typeof CandidateSchema>;

export const ValueSpecRequestSchema = z.object({
  request: SpecRequestSchema,
  candidate_id: z.string().nullable(),
  category: z.string(),
  detection: z.string(),
  missing: z.array(z.string()),
});
export type ValueSpecRequest = z.infer<typeof ValueSpecRequestSchema>;

const LangSchema = z.enum(["C", "C++"]).nullable();
const ContextSchema = z.object({
  language: LangSchema, basis: z.string(), explicit: z.boolean(), source: z.string(), configuration: z.string().nullable(), conditional: z.boolean(),
  quote_dirs: z.array(z.string()), include_dirs: z.array(z.string()), unresolved_include_dirs: z.array(z.string()),
});
const HeaderLanguageSchema = z.object({
  counts: z.record(z.string(), z.number()),
  headers: z.array(z.object({
    path: z.string(),
    result: z.enum(["DEFINITE_C", "DEFINITE_CPP", "C_CONTEXT", "CPP_CONTEXT", "BOTH_C_AND_CPP", "INCONCLUSIVE"]),
    reasons: z.array(z.string()),
    direct: z.array(z.object({ language: LangSchema, basis: z.string(), explicit: z.boolean(), source: z.string(), configuration: z.string().nullable(), conditional: z.boolean() })),
    included_by: z.array(z.object({ tu: z.string(), language: LangSchema, language_basis: z.string(), source: z.string(), configuration: z.string().nullable(), conditional: z.boolean(), via: z.array(z.string()) })),
    possible_unresolved_consumers: z.array(z.string()),
    declared_in: z.array(z.object({ source: z.string(), kind: z.string(), detail: z.string(), conditional: z.boolean() })),
    project_context: z.array(z.object({ source: z.string(), kind: z.string(), languages: z.array(z.string()), basis: z.string(), conditional: z.boolean() })),
  })),
  translation_units: z.array(z.object({ path: z.string(), contexts: z.array(ContextSchema) })),
  compile_entries: z.array(z.object({
    db: z.string(), index: z.number(), file: z.string(), path: z.string().nullable(), mapping: z.string(), compiler: z.string().nullable(),
    language: LangSchema, language_basis: z.string(), explicit: z.boolean(), configuration: z.string(),
  })),
  unresolved_includes: z.array(z.object({ from: z.string(), name: z.string(), form: z.string(), reason: z.string(), contexts: z.array(z.string()) })),
  external_includes: z.number(),
});

export const InventorySchema = z.object({
  schema: z.literal(INVENTORY_SCHEMA),
  cdas: z.object({
    stage: z.literal("5"), tool: z.string(), parser: z.object({ name: z.literal("typescript"), version: z.string() }),
    /** Stage 5: the syntax-only Roslyn helper that produced the C# facts (null when no C# was analyzed). */
    csharp: z.object({ helper: z.string(), roslyn_version: z.string(), language_version: z.string(), mode: z.literal("SYNTAX_ONLY"), helper_hash: Sha256 }).nullable(),
  }),
  binding: z.object({
    subject_hash: Sha256, binding_hash: Sha256,
    components: z.object({ rule_set: z.string(), policy: z.string(), context: z.string(), config: z.string() }),
    catalog: z.object({ version: z.number(), hash: Sha256 }),
    lexicon: z.object({ version: z.number(), hash: Sha256, default_hash: Sha256 }),
    cdas_policy: z.object({ version: z.number(), hash: Sha256, source: z.string() }),
    declaration_set_hash: Sha256,
    /** dependency key → hash (store freshness keys) this inventory's evidence depends on. */
    deps: z.record(z.string(), z.string()),
  }),
  files: z.object({ total: z.number(), by_language: z.record(z.string(), z.number()), unclassified: z.number() }),
  inventory: z.object({
    projects: z.array(z.unknown()),
    lockfiles: z.array(z.string()),
    dockerfiles: z.array(z.object({ path: z.string(), facts: z.array(z.object({ key: z.string(), value: z.string(), line: z.number() })) })),
    ci: z.array(z.string()),
    config: z.array(z.string()),
    /** Every test-classified file with its path evidence; test files stay in every inventory and analysis. */
    tests: z.array(z.object({ path: z.string(), evidence: z.string() })),
    contracts: z.array(z.object({ path: z.string(), kind: z.string(), status: z.string(), reasons: z.array(z.string()), version: z.string().nullable(), operations: z.number() })),
    frameworks: z.array(z.object({ framework: z.string(), language: z.string(), adapter: z.string(), deferred_to: z.string().nullable(), evidence: z.array(z.string()) })),
    entry_points: z.array(z.object({ path: z.string(), kind: z.string(), value: z.string(), line: z.number().nullable() })),
    cpp: z.object({
      sources: z.number(), headers: z.number(), ambiguous_headers: z.number(),
      build_metadata: z.array(z.object({ path: z.string(), format: z.string(), status: z.string() })),
      targets: z.array(z.object({ project: z.string(), name: z.string(), kind: z.string(), unresolved: z.boolean() })),
      toolchain: z.array(z.object({ path: z.string(), key: z.string(), value: z.string() })),
      flags_of_interest: z.array(z.object({ path: z.string(), flag: z.string() })),
      compile_db: z.object({ present: z.boolean(), covered_sources: z.number(), uncovered_sources: z.array(z.string()) }),
      network_frameworks: z.array(z.string()),
      /** Per-'.h' language evidence (Stage 4a correction 4); null when the repository has no C/C++ content. */
      header_language: HeaderLanguageSchema.nullable(),
    }),
    interop: z.array(z.object({ boundary: z.string(), evidence: z.array(z.string()), status: z.string() })),
  }),
  analyses: z.array(AnalysisSchema),
  endpoints: z.array(EndpointSchema),
  /** Stage 5 C# facts that are not endpoints: parse state, interop sites, CDAS rule results, unresolved routing constructs. */
  csharp: z.object({
    helper: z.object({ id: z.string(), roslyn_version: z.string(), language_version: z.string(), hash: Sha256, mode: z.literal("SYNTAX_ONLY") }),
    files: z.array(z.object({ path: z.string(), status: z.enum(["PARSED", "PARSE_ERRORS"]), parse_errors: z.number().int(), conditional_compilation: z.boolean() })),
    interop: z.array(z.object({ kind: z.string(), location: LocationSchema, symbol: z.string().nullable(), detail: z.string(), library: z.string().nullable(), entry_point: z.string().nullable() })),
    rules: z.array(z.object({ rule_id: z.string(), status: z.enum(["FAIL", "NOT_PERFORMED", "STATICALLY_CONFIRMED", "UNRESOLVED", "OUTSIDE_CAPABILITY"]), origin: z.enum(["production", "test"]), origin_evidence: z.string().nullable(), location: LocationSchema, symbol: z.string().nullable(), message: z.string(), evidence: z.string() })),
    /** fail / not_performed count production sources only; test-source observations are counted separately and never gate. */
    rule_summary: z.array(z.object({ rule_id: z.string(), description: z.string(), evaluated: z.number().int(), fail: z.number().int(), not_performed: z.number().int(), test_fail: z.number().int(), test_not_performed: z.number().int() })),
    unresolved: z.array(z.object({ kind: z.string(), location: LocationSchema, detail: z.string() })),
  }).nullable(),
  documented_only: z.array(z.object({ method: z.string(), path: z.string(), source: z.string() })),
  unmatched_references: z.array(z.object({ method: z.string().nullable(), path: z.string(), location: LocationSchema, from: z.enum(["test", "client"]) })),
  consumers: z.array(ConsumerSchema),
  graphql_operations: z.array(z.object({ kind: z.string(), name: z.string(), source: z.string() })),
  /** Production counts; registrations in test-classified files are counted under test_* and never mixed in. */
  coverage: z.object({ endpoints: CountsSchema, webhooks: CountsSchema, consumers: CountsSchema, test_endpoints: CountsSchema, test_consumers: CountsSchema }),
  values: z.object({
    lexicon_extension: z.object({ status: z.string(), issues: z.array(z.object({ code: z.string(), message: z.string() })) }),
    envelope_file: z.object({
      path: z.string(), status: z.enum(["ABSENT", "VALID", "BLOCKED"]),
      errors: z.array(z.object({ code: z.string(), declaration_id: z.string().nullable(), message: z.string() })),
      effective: z.array(z.string()), conflicts: z.array(z.unknown()),
    }),
    candidates: z.array(CandidateSchema),
    spec_requests: z.array(ValueSpecRequestSchema),
  }),
  gate: z.object({
    complete_endpoint_verification: z.literal(false),
    /** Stage 4a never claims complete configuration coverage (YAML and other formats are not all parsed). */
    complete_configuration_coverage: z.literal(false),
    clean: z.boolean(),
    blockers: z.array(z.string()),
  }),
});
export type Inventory = z.infer<typeof InventorySchema>;
