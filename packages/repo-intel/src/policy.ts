import { z } from "zod";
import { hashJson } from "@cdas/core";
import { compareDecimal, DECIMAL_RE } from "@cdas/findings";
import { strictParse } from "./strict.js";

/**
 * CDAS-owned policy (user decision 2026-10-09). Centrally enforced defaults, mandatory policy and
 * non-overridable hard ceilings stay under CDAS control. A repository declaration may tighten limits but never
 * weaken or disable these. CDAS ships NO numeric ceilings: it never invents a range; an operator declares them
 * in the CDAS-side policy file, and that file is versioned and hashed like everything else.
 */

export const CDAS_POLICY_SCHEMA = "cdas.policy.v1";
export const LOGICAL_KINDS = ["decimal", "integer", "decimal_string", "list"] as const;
export type LogicalKind = (typeof LOGICAL_KINDS)[number];

const Decimal = z.string().regex(DECIMAL_RE);

export const CeilingSchema = z.strictObject({
  ceiling_id: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/),
  category: z.string().min(1),
  unit: z.string().min(1),
  scale: z.enum(["major", "minor"]),
  minor_per_major: z.number().int().positive().nullable(),
  min: Decimal,
  max: Decimal,
  /** Always true: a CDAS ceiling is absolute; no approval or repository declaration can lift it. */
  non_overridable: z.literal(true),
  reason: z.string().min(1),
});
export type Ceiling = z.infer<typeof CeilingSchema>;

export const CdasPolicySchema = z.strictObject({
  schema: z.literal(CDAS_POLICY_SCHEMA),
  policy_version: z.number().int().positive(),
  /** Registered semantic categories and the logical kinds each may use (scalar kinds; `list` wraps them). */
  categories: z.array(z.strictObject({ category: z.string().regex(/^[a-z][a-z_]*$/), logical_kinds: z.array(z.enum(LOGICAL_KINDS)).min(1) })).min(1),
  ceilings: z.array(CeilingSchema),
  value_inventory: z.strictObject({
    /** Test sources are inventoried but their candidates are NOT_APPLICABLE (reason recorded), not silently dropped. */
    test_files_not_applicable: z.boolean(),
    /** When true, deterministically derive standard default value envelopes for candidates without an explicit .cdas/envelopes.json entry. */
    infer_default_envelopes: z.boolean().optional(),
  }),
});
export type CdasPolicy = z.infer<typeof CdasPolicySchema>;

export const DEFAULT_CDAS_POLICY: CdasPolicy = CdasPolicySchema.parse({
  schema: CDAS_POLICY_SCHEMA,
  policy_version: 1,
  categories: [
    { category: "money", logical_kinds: ["decimal", "decimal_string", "integer", "list"] },
    { category: "quantity", logical_kinds: ["decimal", "decimal_string", "integer", "list"] },
    { category: "count", logical_kinds: ["integer", "list"] },
    { category: "rate", logical_kinds: ["decimal", "decimal_string", "list"] },
  ],
  ceilings: [],
  value_inventory: { test_files_not_applicable: true },
});

export interface LoadedPolicy { policy: CdasPolicy; hash: string; source: string }

export class PolicyError extends Error {
  constructor(message: string) { super(`CDAS_POLICY_INVALID: ${message}`); this.name = "PolicyError"; }
}

/** Parse an operator policy document strictly. An invalid CDAS policy is fatal (never a fallback to defaults). */
export function loadPolicy(input: unknown, source: string): LoadedPolicy {
  const r = strictParse(CdasPolicySchema, input);
  if (!r.ok) throw new PolicyError(`${source}: ${r.issues.join("; ")}`);
  const p = r.value;
  const ids = p.ceilings.map((c) => c.ceiling_id);
  if (new Set(ids).size !== ids.length) throw new PolicyError(`${source}: duplicate ceiling_id`);
  const cats = p.categories.map((c) => c.category);
  if (new Set(cats).size !== cats.length) throw new PolicyError(`${source}: duplicate category`);
  for (const c of p.ceilings) {
    if (!cats.includes(c.category)) throw new PolicyError(`${source}: ceiling ${c.ceiling_id} names unregistered category '${c.category}'`);
    if (c.scale === "minor" && c.minor_per_major === null) throw new PolicyError(`${source}: ceiling ${c.ceiling_id} is minor-unit without minor_per_major`);
    if (compareDecimal(c.min, c.max) > 0) throw new PolicyError(`${source}: ceiling ${c.ceiling_id} min > max`);
  }
  const keys = p.ceilings.map((c) => `${c.category}|${c.unit}`);
  if (new Set(keys).size !== keys.length) throw new PolicyError(`${source}: more than one ceiling for the same category and unit (ambiguous)`);
  return { policy: p, hash: hashJson(p), source };
}

export const defaultPolicy = (): LoadedPolicy => ({ policy: DEFAULT_CDAS_POLICY, hash: hashJson(DEFAULT_CDAS_POLICY), source: "builtin:cdas.policy.v1" });

/* ---------- language type table (versioned) ---------- */

/**
 * Language-specific type names a declaration may map a logical type to. No language's type system is
 * authoritative for the others; each mapping is checked against this table. Unknown names are UNSUPPORTED
 * (extend the table in a new version, never guess). Binary floating point is refused for every kind:
 * envelope bounds are exact decimals.
 */
export const TYPE_TABLE_VERSION = 1;
export const TYPE_LANGUAGES = ["csharp", "cpp", "typescript", "javascript"] as const;
export type TypeLanguage = (typeof TYPE_LANGUAGES)[number];

export type ConcreteType =
  | { kind: "decimal"; note: string }
  | { kind: "integer"; bits: number | "arbitrary"; signed: boolean }
  | { kind: "decimal_string" };

const ints = (prefixes: string[], bits: number, signed: boolean): [string, ConcreteType][] =>
  prefixes.map((p) => [p, { kind: "integer", bits, signed }]);

export const TYPE_TABLE: Record<TypeLanguage, Record<string, ConcreteType>> = {
  csharp: Object.fromEntries<ConcreteType>([
    ["decimal", { kind: "decimal", note: "System.Decimal (28-29 significant digits)" }],
    ["System.Decimal", { kind: "decimal", note: "System.Decimal (28-29 significant digits)" }],
    ["string", { kind: "decimal_string" }], ["System.String", { kind: "decimal_string" }],
    ...ints(["sbyte", "System.SByte"], 8, true), ...ints(["byte", "System.Byte"], 8, false),
    ...ints(["short", "System.Int16"], 16, true), ...ints(["ushort", "System.UInt16"], 16, false),
    ...ints(["int", "System.Int32"], 32, true), ...ints(["uint", "System.UInt32"], 32, false),
    ...ints(["long", "System.Int64"], 64, true), ...ints(["ulong", "System.UInt64"], 64, false),
  ]),
  cpp: Object.fromEntries<ConcreteType>([
    ["std::string", { kind: "decimal_string" }],
    ...ints(["int8_t", "std::int8_t"], 8, true), ...ints(["uint8_t", "std::uint8_t"], 8, false),
    ...ints(["int16_t", "std::int16_t"], 16, true), ...ints(["uint16_t", "std::uint16_t"], 16, false),
    ...ints(["int32_t", "std::int32_t"], 32, true), ...ints(["uint32_t", "std::uint32_t"], 32, false),
    ...ints(["int64_t", "std::int64_t"], 64, true), ...ints(["uint64_t", "std::uint64_t"], 64, false),
  ]),
  typescript: {
    // `number` is an IEEE double: exact only for integers within 2^53, so it maps to integers of at most 32 bits.
    number: { kind: "integer", bits: 32, signed: true },
    bigint: { kind: "integer", bits: "arbitrary", signed: true },
    string: { kind: "decimal_string" },
    Decimal: { kind: "decimal", note: "library decimal type (decimal.js / Prisma.Decimal)" },
    Big: { kind: "decimal", note: "big.js" },
    BigNumber: { kind: "decimal", note: "bignumber.js" },
  },
  javascript: {
    number: { kind: "integer", bits: 32, signed: true },
    bigint: { kind: "integer", bits: "arbitrary", signed: true },
    string: { kind: "decimal_string" },
    Decimal: { kind: "decimal", note: "library decimal type" },
    Big: { kind: "decimal", note: "big.js" },
    BigNumber: { kind: "decimal", note: "bignumber.js" },
  },
};

export const BINARY_FLOAT_TYPES = new Set([
  "double", "float", "Double", "Single", "System.Double", "System.Single", "long double", "float32", "float64", "Float",
]);

export const typeTableHash = (): string => hashJson({ version: TYPE_TABLE_VERSION, table: TYPE_TABLE, float: [...BINARY_FLOAT_TYPES].sort() });
