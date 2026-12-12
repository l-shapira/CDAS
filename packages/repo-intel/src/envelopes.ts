import { z } from "zod";
import { hashJson, sha256Hex, logSwallowed } from "@cdas/core";
import {
  compareDecimal, EnvelopeError, SPEC_REQUEST_SCHEMA, SpecRequestSchema, validateEnvelope, ValueEnvelopeSchema,
  type SpecRequest, type ValueEnvelope,
} from "@cdas/findings";
import {
  BINARY_FLOAT_TYPES, TYPE_LANGUAGES, TYPE_TABLE, typeTableHash,
  type Ceiling, type ConcreteType, type LoadedPolicy, type TypeLanguage,
} from "./policy.js";
import { lineCol } from "./source.js";
import { strictParse } from "./strict.js";

/**
 * Repository envelope declarations (user decision 2026-10-09, "Option 1"):
 * - `cdas.value_envelope.v1` is unchanged and parsed strictly (unknown keys block).
 * - `cdas.envelope_declaration.v1` wraps one v1 envelope with the metadata needed to interpret and enforce it.
 * - `cdas.envelope_file.v1` is the top-level `.cdas/envelopes.json` document.
 * Schema version, declaration version and CDAS policy version are distinct; none is evidence of validity.
 * The whole file is validated before any declaration is used; any error blocks the whole file.
 * Conflicts with CDAS policy never resolve to the more permissive value: they raise a blocking POLICY request.
 */

export const ENVELOPE_FILE_PATH = ".cdas/envelopes.json";
export const ENVELOPE_FILE_SCHEMA = "cdas.envelope_file.v1";
export const ENVELOPE_DECLARATION_SCHEMA = "cdas.envelope_declaration.v1";

const Id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200);
const RelPath = z.string().min(1).max(4096).refine((p) => !p.startsWith("/") && !/^[A-Za-z]:/.test(p) && !p.split("/").includes(".."), "root-relative path without '..'");

export const SelectorSchema = z.discriminatedUnion("kind", [
  /** A declared source symbol, e.g. `Order.total`, `Order.lines[].price`, `charge(amount)`. Exact, never a pattern. */
  z.strictObject({ kind: z.literal("symbol"), path: RelPath, symbol: z.string().min(1).regex(/^[^*?]+$/, "no wildcards") }),
  /** A field of an API contract, by JSON pointer into a bound JSON document. */
  z.strictObject({ kind: z.literal("openapi"), path: RelPath, pointer: z.string().regex(/^(\/[^/]+)+$/, "absolute JSON pointer") }),
]);
export type Selector = z.infer<typeof SelectorSchema>;

const ScalarTypeSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("decimal"), precision: z.number().int().min(1).max(1000), scale: z.number().int().min(0).max(1000) }),
  z.strictObject({ kind: z.literal("integer"), bits: z.union([z.literal(8), z.literal(16), z.literal(32), z.literal(64)]), signed: z.boolean() }),
  z.strictObject({ kind: z.literal("decimal_string"), precision: z.number().int().min(1).max(1000), scale: z.number().int().min(0).max(1000) }),
]);
export type ScalarType = z.infer<typeof ScalarTypeSchema>;
export const LogicalTypeSchema = z.union([
  ScalarTypeSchema,
  z.strictObject({ kind: z.literal("list"), element: ScalarTypeSchema }),
]);
export type LogicalType = z.infer<typeof LogicalTypeSchema>;

const OutcomeSchema = z.strictObject({
  action: z.enum(["REJECT", "ESCALATE", "ACCEPT_ABSENT", "ACCEPT_NULL"]),
  /** Observable error identifier for REJECT/ESCALATE (what a test asserts). */
  error_code: z.string().min(1).max(200).nullable(),
  /** REJECT/ESCALATE: no side effect may occur. ACCEPT_*: null (processing continues). */
  side_effect: z.literal("NONE").nullable(),
});

export const DeclarationSchema = z.strictObject({
  schema: z.literal(ENVELOPE_DECLARATION_SCHEMA),
  declaration_id: Id,
  /** Version of this declaration's content; independent of schema and CDAS policy versions. */
  declaration_version: z.number().int().positive(),
  selector: SelectorSchema,
  category: z.string().min(1),
  logical_type: LogicalTypeSchema,
  type_mappings: z.strictObject({
    csharp: z.string().min(1), cpp: z.string().min(1), typescript: z.string().min(1), javascript: z.string().min(1),
  }).partial(),
  nullable: z.boolean(),
  required: z.boolean(),
  collection: z.strictObject({
    max_items: z.number().int().positive(), max_depth: z.number().int().positive(),
    max_length: z.number().int().positive(), max_payload_bytes: z.number().int().positive(),
  }).partial().nullable(),
  invalid_input: z.strictObject({
    missing: OutcomeSchema, null: OutcomeSchema, malformed: OutcomeSchema, out_of_range: OutcomeSchema, wrong_type: OutcomeSchema,
  }),
  references: z.array(z.strictObject({
    kind: z.enum(["requirement", "acceptance_criterion", "api_schema", "test"]),
    id: z.string().min(1).max(200),
    path: RelPath,
    pointer: z.string().regex(/^(\/[^/]+)+$/).nullable(),
  })).min(1),
  /** Checked separately and strictly against the unchanged cdas.value_envelope.v1. */
  envelope: z.unknown(),
});
export type Declaration = Omit<z.infer<typeof DeclarationSchema>, "envelope"> & { envelope: ValueEnvelope };

export const EnvelopeFileSchema = z.strictObject({
  schema: z.literal(ENVELOPE_FILE_SCHEMA),
  declarations: z.array(z.unknown()),
});

export type DeclarationErrorCode =
  | "MALFORMED_JSON" | "UNKNOWN_FILE_SCHEMA" | "FILE_INVALID" | "UNKNOWN_DECLARATION_SCHEMA" | "DECLARATION_INVALID"
  | "DUPLICATE_DECLARATION_ID" | "ENVELOPE_INVALID" | "UNKNOWN_CATEGORY" | "UNSUPPORTED_TYPE" | "UNSUPPORTED_TYPE_MAPPING"
  | "BINARY_FLOAT_MAPPING" | "TYPE_MAPPING_CONFLICT" | "CONTRADICTORY_NULLABILITY" | "CONTRADICTORY_REQUIREDNESS"
  | "MISSING_COLLECTION_LIMITS" | "INVALID_COLLECTION_LIMITS" | "BOUNDS_CONFLICT" | "INVALID_INPUT_BEHAVIOR"
  | "REFERENCE_UNRESOLVED" | "SELECTOR_ENVELOPE_MISMATCH" | "SELECTOR_UNRESOLVED" | "SELECTOR_AMBIGUOUS"
  | "SELECTOR_UNRESOLVED_ANALYSIS_DEFERRED" | "CATEGORY_UNIT_MISMATCH" | "CDAS_CONSTRAINT_OVERRIDE_ATTEMPT";

export interface DeclarationError { code: DeclarationErrorCode; declaration_id: string | null; message: string }

export interface PolicyConflict {
  declaration_id: string;
  ceiling_id: string;
  reasons: string[];
  /** Both sides are preserved with provenance; neither is chosen. */
  repository: { provenance: string; declaration_version: number; hard: { min: string; max: string }; scale: string; unit: string };
  cdas: { provenance: string; policy_version: number; ceiling: Ceiling };
  request: SpecRequest;
}

export interface EnvelopeLoad {
  path: string;
  status: "ABSENT" | "VALID" | "BLOCKED";
  file_sha256: string | null;
  errors: DeclarationError[];
  /** Validated declarations (empty when BLOCKED: nothing is used from an invalid file). */
  declarations: Declaration[];
  conflicts: PolicyConflict[];
  /** Validated, non-conflicting declarations: the only ones that can cover a candidate. */
  effective: Declaration[];
  /** Canonical hash of the effective declaration set + CDAS policy version/hash + type table. */
  declaration_set_hash: string;
  /** 1-based line of each declaration_id in the file (for locations). */
  lines: Record<string, number>;
}

/** Resolve a reference/selector target against the bound subject. Returns null if resolved, else why not. */
export type ReferenceResolver = (path: string, pointer: string | null) => string | null;

const OVERRIDE_KEYS = /(override|bypass|disable|ignore|waive|unlock|skip)/i;

function overrideKeys(v: unknown, path: string, out: string[]): void {
  if (Array.isArray(v)) v.forEach((x, i) => overrideKeys(x, `${path}[${i}]`, out));
  else if (v !== null && typeof v === "object") {
    for (const k of Object.keys(v).sort()) {
      if (OVERRIDE_KEYS.test(k)) out.push(`${path}.${k}`);
      overrideKeys((v as Record<string, unknown>)[k], `${path}.${k}`, out);
    }
  }
}

/* ---------- exact decimal helpers (BigInt; no floats) ---------- */

function split(d: string): { neg: boolean; int: string; frac: string } {
  const neg = d.startsWith("-");
  const [i, f = ""] = (neg ? d.slice(1) : d).split(".") as [string, string?];
  return { neg, int: i, frac: f.replace(/0+$/, "") };
}
const isIntegral = (d: string): boolean => split(d).frac === "";
function mulInt(d: string, n: number): string {
  const { neg, int, frac } = split(d);
  const scaled = BigInt(int + frac) * BigInt(n);
  const s = scaled.toString().padStart(frac.length + 1, "0");
  const out = frac.length ? `${s.slice(0, -frac.length)}.${s.slice(-frac.length)}` : s;
  return neg && scaled !== 0n ? `-${out}` : out;
}

function envelopeValues(e: ValueEnvelope): { label: string; value: string }[] {
  return [
    { label: "hard.min", value: e.hard.min }, { label: "hard.max", value: e.hard.max },
    ...e.plausible.flatMap((p, i) => [{ label: `plausible[${i}].min`, value: p.min }, { label: `plausible[${i}].max`, value: p.max }]),
    ...(e.escalation ? [{ label: "escalation.above", value: e.escalation.above }] : []),
  ];
}

/* ---------- type mapping ---------- */

interface ParsedMapping { base: string; nullable: boolean; list: boolean }

function parseMapping(lang: TypeLanguage, raw: string): ParsedMapping {
  let t = raw.trim();
  let nullable = false, list = false;
  if (lang === "csharp" && t.endsWith("?")) { nullable = true; t = t.slice(0, -1).trim(); }
  if (lang === "typescript" || lang === "javascript") {
    const parts = t.split("|").map((p) => p.trim());
    if (parts.some((p) => p === "null" || p === "undefined")) nullable = true;
    t = parts.filter((p) => p !== "null" && p !== "undefined").join(" | ");
  }
  if (lang === "cpp") { const m = /^std::optional<(.+)>$/.exec(t); if (m) { nullable = true; t = m[1]!.trim(); } }
  const lm = /^(?:Array<(.+)>|(.+)\[\]|(?:System\.Collections\.Generic\.)?(?:List|IList|IReadOnlyList|IEnumerable|ICollection)<(.+)>|std::vector<(.+)>)$/.exec(t);
  if (lm) { list = true; t = (lm[1] ?? lm[2] ?? lm[3] ?? lm[4])!.trim(); }
  return { base: t, nullable, list };
}

function scalarOf(t: LogicalType): ScalarType {
  return t.kind === "list" ? t.element : t;
}

function checkMapping(d: z.infer<typeof DeclarationSchema>, lang: TypeLanguage, raw: string, err: (c: DeclarationErrorCode, m: string) => void): void {
  const m = parseMapping(lang, raw);
  const scalar = scalarOf(d.logical_type);
  if (m.list !== (d.logical_type.kind === "list"))
    err("TYPE_MAPPING_CONFLICT", `${lang} mapping '${raw}' ${m.list ? "is" : "is not"} a list but logical type is ${d.logical_type.kind}`);
  if (m.nullable !== d.nullable)
    err("CONTRADICTORY_NULLABILITY", `${lang} mapping '${raw}' ${m.nullable ? "admits" : "cannot represent"} null but nullable is ${d.nullable}`);
  const c: ConcreteType | undefined = TYPE_TABLE[lang][m.base];
  const floatLike = BINARY_FLOAT_TYPES.has(m.base) || ((lang === "typescript" || lang === "javascript") && m.base === "number" && scalar.kind !== "integer");
  if (floatLike) { err("BINARY_FLOAT_MAPPING", `${lang} type '${m.base}' is binary floating point; it cannot hold ${scalar.kind} values exactly`); return; }
  if (!c) { err("UNSUPPORTED_TYPE_MAPPING", `${lang} type '${m.base}' is not in CDAS type table v${1}`); return; }
  if (c.kind !== scalar.kind) { err("TYPE_MAPPING_CONFLICT", `${lang} type '${m.base}' is ${c.kind}, logical type is ${scalar.kind}`); return; }
  if (c.kind === "integer" && scalar.kind === "integer" && c.bits !== "arbitrary" && (c.signed !== scalar.signed || c.bits < scalar.bits))
    err("TYPE_MAPPING_CONFLICT", `${lang} type '${m.base}' (${c.signed ? "signed" : "unsigned"} ${c.bits}-bit) cannot hold ${scalar.signed ? "signed" : "unsigned"} ${scalar.bits}-bit values`);
  if (c.kind === "decimal" && scalar.kind === "decimal" && lang === "csharp" && scalar.precision > 28)
    err("TYPE_MAPPING_CONFLICT", `C# decimal holds at most 28 significant digits; logical precision is ${scalar.precision}`);
}

/* ---------- per-declaration semantic checks ---------- */

function checkDeclaration(
  d: z.infer<typeof DeclarationSchema>, env: ValueEnvelope, policy: LoadedPolicy, resolve: ReferenceResolver,
  err: (c: DeclarationErrorCode, m: string) => void,
): void {
  const cat = policy.policy.categories.find((c) => c.category === d.category);
  if (!cat) err("UNKNOWN_CATEGORY", `category '${d.category}' is not registered in CDAS policy v${policy.policy.policy_version}`);
  const scalar = scalarOf(d.logical_type);
  if (cat && (!cat.logical_kinds.includes(scalar.kind) || (d.logical_type.kind === "list" && !cat.logical_kinds.includes("list"))))
    err("UNSUPPORTED_TYPE", `logical type ${d.logical_type.kind}${d.logical_type.kind === "list" ? `<${scalar.kind}>` : ""} is not permitted for category '${d.category}'`);
  if (d.category === "money" && !/^[A-Z]{3}$/.test(env.quantity.unit))
    err("CATEGORY_UNIT_MISMATCH", `money envelope unit '${env.quantity.unit}' is not an ISO 4217 code shape (AAA)`);
  if ((scalar.kind === "decimal" || scalar.kind === "decimal_string") && scalar.scale > scalar.precision)
    err("UNSUPPORTED_TYPE", `scale ${scalar.scale} exceeds precision ${scalar.precision}`);

  // Type mappings (language-neutral logical type; each language checked against the CDAS table).
  for (const lang of TYPE_LANGUAGES) { const raw = d.type_mappings[lang]; if (raw !== undefined) checkMapping(d, lang, raw, err); }

  // Collection limits: required where the value has a length/count, absent where it has none. Never invented.
  const col = d.collection;
  const allowed = new Set<string>(
    d.logical_type.kind === "list" ? ["max_items", "max_depth", "max_payload_bytes", ...(scalar.kind === "decimal_string" ? ["max_length"] : [])]
      : scalar.kind === "decimal_string" ? ["max_length", "max_payload_bytes"] : [],
  );
  const needed = d.logical_type.kind === "list" ? ["max_items", ...(scalar.kind === "decimal_string" ? ["max_length"] : [])]
    : scalar.kind === "decimal_string" ? ["max_length"] : [];
  for (const k of Object.keys(col ?? {}).sort())
    if (!allowed.has(k)) err("INVALID_COLLECTION_LIMITS", `collection.${k} does not apply to logical type ${d.logical_type.kind}`);
  for (const k of needed) if (col?.[k as keyof typeof col] === undefined) err("MISSING_COLLECTION_LIMITS", `collection.${k} is required for logical type ${d.logical_type.kind}${d.logical_type.kind === "list" ? `<${scalar.kind}>` : ""}`);
  if (col?.max_length !== undefined && col.max_payload_bytes !== undefined && col.max_payload_bytes < col.max_length)
    err("INVALID_COLLECTION_LIMITS", "collection.max_payload_bytes is smaller than collection.max_length");

  // Wrapper vs inner envelope bounds.
  for (const { label, value } of envelopeValues(env)) {
    if (scalar.kind === "integer") {
      if (!isIntegral(value)) { err("BOUNDS_CONFLICT", `envelope ${label} ${value} is not an integer but logical type is integer`); continue; }
      const v = BigInt(split(value).int) * (split(value).neg ? -1n : 1n);
      const lo = scalar.signed ? -(2n ** BigInt(scalar.bits - 1)) : 0n;
      const hi = scalar.signed ? 2n ** BigInt(scalar.bits - 1) - 1n : 2n ** BigInt(scalar.bits) - 1n;
      if (v < lo || v > hi) err("BOUNDS_CONFLICT", `envelope ${label} ${value} is outside ${scalar.signed ? "signed" : "unsigned"} ${scalar.bits}-bit range`);
    } else {
      const { int, frac } = split(value);
      const intDigits = int.replace(/^0+/, "").length;
      if (frac.length > scalar.scale) err("BOUNDS_CONFLICT", `envelope ${label} ${value} has ${frac.length} fractional digits; logical scale is ${scalar.scale}`);
      if (intDigits > scalar.precision - scalar.scale) err("BOUNDS_CONFLICT", `envelope ${label} ${value} needs ${intDigits} integer digits; logical precision-scale allows ${scalar.precision - scalar.scale}`);
      if (scalar.kind === "decimal_string" && col?.max_length !== undefined && value.length > col.max_length)
        err("BOUNDS_CONFLICT", `envelope ${label} ${value} is ${value.length} characters; collection.max_length is ${col.max_length}`);
    }
  }

  // Invalid-input behavior: defined and testable; requiredness and nullability independent but consistent.
  const ii = d.invalid_input;
  if (d.required ? ii.missing.action !== "REJECT" : ii.missing.action !== "ACCEPT_ABSENT")
    err("CONTRADICTORY_REQUIREDNESS", `required=${d.required} but invalid_input.missing is ${ii.missing.action}`);
  if (d.nullable ? ii.null.action !== "ACCEPT_NULL" : ii.null.action !== "REJECT")
    err("CONTRADICTORY_NULLABILITY", `nullable=${d.nullable} but invalid_input.null is ${ii.null.action}`);
  for (const k of ["malformed", "wrong_type"] as const)
    if (ii[k].action !== "REJECT") err("INVALID_INPUT_BEHAVIOR", `invalid_input.${k} must be REJECT, got ${ii[k].action}`);
  if (ii.out_of_range.action !== "REJECT" && ii.out_of_range.action !== "ESCALATE")
    err("INVALID_INPUT_BEHAVIOR", `invalid_input.out_of_range must be REJECT or ESCALATE, got ${ii.out_of_range.action}`);
  if (ii.out_of_range.action === "ESCALATE" && env.escalation === null)
    err("INVALID_INPUT_BEHAVIOR", "invalid_input.out_of_range is ESCALATE but the envelope declares no escalation band (and the hard ceiling is never escalable)");
  for (const k of ["missing", "null", "malformed", "out_of_range", "wrong_type"] as const) {
    const o = ii[k];
    const rejecting = o.action === "REJECT" || o.action === "ESCALATE";
    if (rejecting && (o.error_code === null || o.side_effect !== "NONE"))
      err("INVALID_INPUT_BEHAVIOR", `invalid_input.${k} (${o.action}) is not testable: it needs an error_code and side_effect "NONE"`);
    if (!rejecting && (o.error_code !== null || o.side_effect !== null))
      err("INVALID_INPUT_BEHAVIOR", `invalid_input.${k} (${o.action}) must have error_code null and side_effect null`);
  }

  // References must resolve to bound files (and pointers into them).
  for (const r of d.references) {
    const why = resolve(r.path, r.pointer);
    if (why !== null) err("REFERENCE_UNRESOLVED", `${r.kind} '${r.id}': ${why}`);
  }
  if (d.selector.kind === "openapi") {
    const why = resolve(d.selector.path, d.selector.pointer);
    if (why !== null) err("SELECTOR_UNRESOLVED", `openapi selector: ${why}`);
  }

  // The inner envelope must name the selected target.
  const target = d.selector.kind === "symbol" ? d.selector.symbol : d.selector.pointer;
  if (!env.applies_to.some((a) => a.field === target))
    err("SELECTOR_ENVELOPE_MISMATCH", `envelope.applies_to does not name the selector target '${target}'`);
}

/* ---------- CDAS ceilings ---------- */

function ceilingConflict(d: Declaration, c: Ceiling): string[] {
  const env = d.envelope;
  const reasons: string[] = [];
  let toCommon: (v: string, side: "env" | "ceil") => string;
  if (env.quantity.scale === c.scale) {
    if (env.quantity.scale === "minor" && env.quantity.minor_per_major !== c.minor_per_major)
      return [`minor_per_major differs (repository ${env.quantity.minor_per_major}, CDAS ${c.minor_per_major}): magnitudes cannot be compared`];
    toCommon = (v) => v;
  } else {
    const mpm = env.quantity.scale === "minor" ? env.quantity.minor_per_major : c.minor_per_major;
    if (mpm === null) return ["scales differ and no minor_per_major is declared: magnitudes cannot be compared"];
    // Compare in minor units.
    toCommon = (v, side) => ((side === "env" ? env.quantity.scale : c.scale) === "major" ? mulInt(v, mpm) : v);
  }
  const cmax = toCommon(c.max, "ceil"), cmin = toCommon(c.min, "ceil");
  for (const { label, value } of envelopeValues(env)) {
    const v = toCommon(value, "env");
    if (compareDecimal(v, cmax) > 0) reasons.push(`${label} ${value} ${env.quantity.scale} exceeds CDAS ceiling max ${c.max} ${c.scale}`);
    if (compareDecimal(v, cmin) < 0) reasons.push(`${label} ${value} ${env.quantity.scale} is below CDAS ceiling min ${c.min} ${c.scale}`);
  }
  return reasons;
}

function conflictRequest(d: Declaration, c: Ceiling, reasons: string[], line: number | null, policy: LoadedPolicy): SpecRequest {
  const target = d.selector.kind === "symbol" ? d.selector.symbol : d.selector.pointer;
  return SpecRequestSchema.parse({
    schema: SPEC_REQUEST_SCHEMA,
    request_id: `SR-${hashJson({ kind: "POLICY", declaration: d.declaration_id, version: d.declaration_version, ceiling: c.ceiling_id, policy: policy.hash }).slice(0, 16)}`,
    kind: "POLICY", status: "OPEN", raised_at: "CODE_INSPECTION",
    subject: { field: target, sink: null, locations: [{ path: ENVELOPE_FILE_PATH, line, column: null, symbol: d.declaration_id }] },
    question: `Repository declaration '${d.declaration_id}' v${d.declaration_version} conflicts with non-overridable CDAS ceiling '${c.ceiling_id}' `
      + `(CDAS policy v${policy.policy.policy_version}): ${reasons.join("; ")}. CDAS will not pick either value; the review cannot PASS until this is resolved.`,
    required: [
      `tighten '${d.declaration_id}' to lie within CDAS ceiling '${c.ceiling_id}' [${c.min}, ${c.max}] ${c.unit} (${c.scale}), or`,
      "have the CDAS policy owner publish a new CDAS policy version (a repository cannot lift a CDAS ceiling; no approval can either)",
    ],
    answer: null,
  });
}

/* ---------- loader ---------- */

export function loadEnvelopes(text: string | null, policy: LoadedPolicy, resolve: ReferenceResolver): EnvelopeLoad {
  const base = { path: ENVELOPE_FILE_PATH, file_sha256: text === null ? null : sha256Hex(text) };
  // Canonical: a VALID file hashes by its validated content (formatting-independent); a BLOCKED one also by its bytes.
  const setHash = (status: EnvelopeLoad["status"], effective: Declaration[], errors: DeclarationError[], conflicted: string[] = []): string => hashJson({
    file_schema: ENVELOPE_FILE_SCHEMA, declaration_schema: ENVELOPE_DECLARATION_SCHEMA, status,
    file_sha256: status === "BLOCKED" ? base.file_sha256 : null, errors,
    effective: [...effective].sort((a, b) => (a.declaration_id < b.declaration_id ? -1 : 1)),
    conflicted: [...conflicted].sort(),
    cdas_policy: { version: policy.policy.policy_version, hash: policy.hash }, type_table: typeTableHash(),
  });
  const blocked = (errors: DeclarationError[], lines: Record<string, number> = {}): EnvelopeLoad => ({
    ...base, status: "BLOCKED", errors, declarations: [], conflicts: [], effective: [], declaration_set_hash: setHash("BLOCKED", [], errors), lines,
  });
  if (text === null) return { ...base, status: "ABSENT", errors: [], declarations: [], conflicts: [], effective: [], declaration_set_hash: setHash("ABSENT", [], []), lines: {} };

  let raw: unknown;
  try { raw = JSON.parse(text); } catch (e) { logSwallowed("envelopes.blocked_failed", e, {}, "INFO");  return blocked([{ code: "MALFORMED_JSON", declaration_id: null, message: (e as Error).message }]); }
  const fileSchema = (raw as { schema?: unknown } | null)?.schema;
  if (fileSchema !== ENVELOPE_FILE_SCHEMA)
    return blocked([{ code: "UNKNOWN_FILE_SCHEMA", declaration_id: null, message: `expected '${ENVELOPE_FILE_SCHEMA}', got ${JSON.stringify(fileSchema ?? null)}` }]);
  const file = strictParse(EnvelopeFileSchema, raw);
  if (!file.ok) return blocked([{ code: "FILE_INVALID", declaration_id: null, message: file.issues.join("; ") }]);

  const errors: DeclarationError[] = [];
  const declarations: Declaration[] = [];
  const lines: Record<string, number> = {};
  const seen = new Set<string>();
  file.value.declarations.forEach((rawDecl, i) => {
    const where = `$.declarations[${i}]`;
    const id = typeof (rawDecl as { declaration_id?: unknown } | null)?.declaration_id === "string" ? (rawDecl as { declaration_id: string }).declaration_id : null;
    const err = (code: DeclarationErrorCode, message: string): void => { errors.push({ code, declaration_id: id, message: `${where}: ${message}` }); };
    if (id !== null) {
      const at = text.indexOf(`"${id}"`);
      if (at >= 0 && lines[id] === undefined) lines[id] = lineCol(text, at).line;
      if (seen.has(id)) err("DUPLICATE_DECLARATION_ID", `declaration_id '${id}' is declared more than once`);
      seen.add(id);
    }
    const ds = (rawDecl as { schema?: unknown } | null)?.schema;
    if (ds !== ENVELOPE_DECLARATION_SCHEMA) { err("UNKNOWN_DECLARATION_SCHEMA", `expected '${ENVELOPE_DECLARATION_SCHEMA}', got ${JSON.stringify(ds ?? null)}`); return; }
    const over: string[] = [];
    overrideKeys(rawDecl, where, over);
    if (over.length) { err("CDAS_CONSTRAINT_OVERRIDE_ATTEMPT", `a repository declaration cannot override, bypass or disable CDAS constraints: ${over.join(", ")}`); return; }
    const w = strictParse(DeclarationSchema, rawDecl, where);
    if (!w.ok) { for (const m of w.issues) errors.push({ code: "DECLARATION_INVALID", declaration_id: id, message: m }); return; }
    const e = strictParse(ValueEnvelopeSchema, w.value.envelope, `${where}.envelope`);
    if (!e.ok) { for (const m of e.issues) errors.push({ code: "ENVELOPE_INVALID", declaration_id: id, message: m }); return; }
    let env: ValueEnvelope;
    try { env = validateEnvelope(e.value); } catch (x) {
      if (x instanceof EnvelopeError) { err("ENVELOPE_INVALID", x.message); return; }
      throw x;
    }
    const before = errors.length;
    checkDeclaration(w.value, env, policy, resolve, err);
    if (errors.length === before) declarations.push({ ...w.value, envelope: env });
  });
  if (errors.length) return blocked(errors, lines);

  const conflicts: PolicyConflict[] = [];
  for (const d of declarations) {
    for (const c of policy.policy.ceilings) {
      if (c.category !== d.category || c.unit !== d.envelope.quantity.unit) continue;
      const reasons = ceilingConflict(d, c);
      if (reasons.length === 0) continue;
      conflicts.push({
        declaration_id: d.declaration_id, ceiling_id: c.ceiling_id, reasons,
        repository: { provenance: `${ENVELOPE_FILE_PATH}#${d.declaration_id}`, declaration_version: d.declaration_version, hard: d.envelope.hard, scale: d.envelope.quantity.scale, unit: d.envelope.quantity.unit },
        cdas: { provenance: policy.source, policy_version: policy.policy.policy_version, ceiling: c },
        request: conflictRequest(d, c, reasons, lines[d.declaration_id] ?? null, policy),
      });
    }
  }
  const conflicted = new Set(conflicts.map((c) => c.declaration_id));
  const effective = declarations.filter((d) => !conflicted.has(d.declaration_id));
  return {
    ...base, status: "VALID", errors: [], declarations, conflicts, effective,
    declaration_set_hash: setHash("VALID", effective, [], [...conflicted]), lines,
  };
}

/** Selector resolution happens against the candidate inventory; any failure blocks the whole file. */
export function blockForSelectors(load: EnvelopeLoad, errors: DeclarationError[], policy: LoadedPolicy): EnvelopeLoad {
  if (errors.length === 0 || load.status !== "VALID") return load;
  const all = [...errors].sort((a, b) => (`${a.declaration_id}|${a.message}` < `${b.declaration_id}|${b.message}` ? -1 : 1));
  return {
    ...load, status: "BLOCKED", errors: all, declarations: [], conflicts: [], effective: [],
    declaration_set_hash: hashJson({ blocked_by_selectors: all, prior: load.declaration_set_hash, policy: policy.hash }),
  };
}
