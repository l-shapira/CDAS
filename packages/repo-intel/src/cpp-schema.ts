import { z } from "zod";
import { LocationSchema, PathStepSchema } from "@cdas/findings";
import { AnalysisSchema } from "./schemas.js";

/**
 * `cdas.cpp_analysis.v1` — Stage 5B CDAS-owned C++ source-level analysis over a tree-sitter-cpp concrete syntax tree.
 * Syntax only: no preprocessing, no include resolution, no build, no compilation, no execution. Tree-sitter parses;
 * CDAS decides what the syntax means. Risky API call sites are OBSERVATIONS; a FAIL exists only for the narrow
 * deterministic rules in `rules` whose sufficiency conditions are stated in each message. There is no PASS.
 */

export const CPP_ANALYSIS_SCHEMA = "cdas.cpp_analysis.v1";
const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);

export const CppCategoryIdSchema = z.enum([
  "memory-safety", "undefined-behavior", "bounds-integer", "object-lifetimes", "resource-safety", "concurrency",
  "parsers-deserialization", "network-api", "native-interfaces", "build-flags",
]);

const Origin = z.enum(["production", "test"]);
const Arg = z.strictObject({ index: z.number().int().nonnegative(), text: z.string(), form: z.enum(["string-literal", "identifier", "number", "expression"]) });

export const CppFileSchema = z.strictObject({
  path: z.string(),
  language_basis: z.enum(["cpp-extension", "ambiguous-header-parsed-as-cpp"]),
  origin_class: Origin,
  status: z.enum(["PARSED", "PARSED_WITH_ERRORS", "NOT_PARSED"]),
  error_count: z.number().int().nonnegative(),
  first_error_line: z.number().int().positive().nullable(),
  /** `#if/#ifdef/#elif` present: some code may be inactive and the tree reflects one textual reading. */
  conditional_compilation: z.boolean(),
  includes: z.array(z.string()),
  reason: z.string().nullable(),
});

export const CppRouteSchema = z.strictObject({
  route_id: z.string(),
  pattern_id: z.string(),
  framework: z.string(),
  kind: z.enum(["http", "websocket", "rpc", "transport"]),
  mechanism: z.enum(["macro", "method", "function"]),
  callee: z.string(),
  method: z.string().nullable(),
  path: z.string().nullable(),
  handler: z.strictObject({ kind: z.enum(["inline", "function", "named", "unresolved", "none"]), name: z.string().nullable(), location: LocationSchema.nullable() }),
  location: LocationSchema,
  origin_class: Origin,
  /** CLASSIFIED: framework corroborated in this file (include) or by build metadata, path literal, handler resolved. */
  status: z.enum(["CLASSIFIED", "INCONCLUSIVE"]),
  corroboration: z.array(z.string()),
  reasons: z.array(z.string()),
  evidence_basis: z.literal("NAME_BASED_STATIC"),
});

export const CppClassEntrySchema = z.strictObject({
  entry_id: z.string(),
  pattern_id: z.string(),
  framework: z.string(),
  kind: z.enum(["http", "websocket", "rpc", "transport"]),
  class_name: z.string(),
  bases: z.array(z.string()),
  methods: z.array(z.string()),
  location: LocationSchema,
  origin_class: Origin,
  status: z.enum(["CLASSIFIED", "INCONCLUSIVE"]),
  reasons: z.array(z.string()),
});

export const CppCustomRegistrationSchema = z.strictObject({
  registration_id: z.string(),
  callee: z.string(),
  path: z.string(),
  location: LocationSchema,
  origin_class: Origin,
  status: z.literal("INCONCLUSIVE"),
  reasons: z.array(z.string()),
});

export const CppBoundarySchema = z.strictObject({
  boundary_id: z.string(),
  kind: z.enum(["EXTERN_C", "EXPORT_ATTRIBUTE", "JNI", "NODE_ADDON", "PYBIND11"]),
  name: z.string(),
  parameters: z.array(z.string()),
  location: LocationSchema,
  origin_class: Origin,
  evidence_basis: z.enum(["SYNTAX_STRUCTURE", "NAME_BASED_STATIC"]),
});

export const CppObservationSchema = z.strictObject({
  observation_id: z.string(),
  category: CppCategoryIdSchema,
  kind: z.string(),
  api: z.string(),
  location: LocationSchema,
  function: z.string().nullable(),
  origin_class: Origin,
  arguments: z.array(Arg),
  /** Argument indexes that syntactically reference a request-derived identifier of the enclosing handler (one-level aliases). */
  /** Argument indexes that refer to the request parameter through direct local aliases (syntactic reference). */
  request_derived: z.array(z.number().int().nonnegative()),
  /** Argument indexes reached only through unresolved call results: a candidate, not established dependence. */
  request_related: z.array(z.number().int().nonnegative()),
  /** The size/count argument contains an arithmetic operator over non-constant operands. */
  size_arithmetic: z.boolean(),
  detail: z.string(),
  evidence_basis: z.enum(["NAME_BASED_STATIC", "SYNTAX_STRUCTURE"]),
  status: z.literal("OBSERVATION"),
  /** `cdas.finding.v1` path steps: handler parameter → aliases → call site. Empty when no request-derived argument. */
  path: z.array(PathStepSchema),
});

export const CppRuleResultSchema = z.strictObject({
  rule_id: z.enum(["CDAS-CPP-GETS-CALL", "CDAS-CPP-STRCPY-LITERAL-OVERFLOW"]),
  status: z.enum(["FAIL", "INCONCLUSIVE"]),
  origin_class: Origin,
  observation_id: z.string(),
  location: LocationSchema,
  message: z.string(),
  evidence_basis: z.enum(["STATIC_DETERMINISTIC", "NAME_BASED_STATIC"]),
});

export const CppCategorySchema = z.strictObject({
  id: CppCategoryIdSchema,
  title: z.string(),
  status: z.enum(["PARTIAL", "NOT_PERFORMED"]),
  performed: z.array(z.string()),
  not_performed: z.array(z.string()),
  deferred_to: z.string(),
  observations: z.number().int().nonnegative(),
});

export const CppAnalysisSchema = z.strictObject({
  schema: z.literal(CPP_ANALYSIS_SCHEMA),
  cdas: z.strictObject({
    tool: z.string(), stage: z.literal("5B"), rules_hash: Sha256, rules_version: z.number().int(), catalog_version: z.number().int(),
    parser: z.strictObject({
      runtime: z.strictObject({ name: z.string(), version: z.string(), sha256: z.record(z.string(), z.string()) }),
      grammar: z.strictObject({ name: z.string(), version: z.string(), sha256: z.string(), abi: z.number().int() }),
    }).nullable(),
  }),
  binding: z.strictObject({ subject_hash: Sha256, binding_hash: Sha256 }),
  mode: z.literal("SYNTAX_ONLY"),
  files: z.array(CppFileSchema),
  routes: z.array(CppRouteSchema),
  class_entries: z.array(CppClassEntrySchema),
  custom_registrations: z.array(CppCustomRegistrationSchema),
  boundaries: z.array(CppBoundarySchema),
  observations: z.array(CppObservationSchema),
  rules: z.array(CppRuleResultSchema),
  categories: z.array(CppCategorySchema),
  build_flags: z.array(z.strictObject({ path: z.string(), flag: z.string() })),
  analyses: z.array(AnalysisSchema),
  summary: z.strictObject({
    files: z.number().int(), parsed: z.number().int(), parse_errors: z.number().int(), not_parsed: z.number().int(),
    routes: z.number().int(), routes_classified: z.number().int(), observations: z.number().int(),
    by_kind: z.record(z.string(), z.number().int()),
    request_derived_observations: z.number().int(),
    request_related_observations: z.number().int(),
    rule_fail: z.number().int(), rule_inconclusive: z.number().int(), test_fail: z.number().int(),
  }),
  gate: z.strictObject({ clean: z.boolean(), blockers: z.array(z.string()) }),
});
export type CppAnalysis = z.infer<typeof CppAnalysisSchema>;
export type CppObservation = z.infer<typeof CppObservationSchema>;
export type CppRoute = z.infer<typeof CppRouteSchema>;
