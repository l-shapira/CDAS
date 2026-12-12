import { z } from "zod";
import { hashJson, logSwallowed } from "@cdas/core";
import { strictParse } from "./strict.js";

/**
 * §34.9 candidate lexicon (user decision 2026-10-09: CDAS default lexicon + repository extensions).
 * A name match is NOT proof that a value is money or a quantity: matches are *candidates* carrying evidence
 * (location, symbol, matched word, declared type, context, sink/path). The lists are initial candidates,
 * not an exhaustive vocabulary. Repositories may add terms, aliases and sinks; they can never remove,
 * disable or redefine a CDAS default (every default is mandatory).
 */

export const LEXICON_SCHEMA = "cdas.lexicon.v1";
export const LEXICON_EXTENSION_SCHEMA = "cdas.lexicon_extension.v1";
export const FAMILIES = ["money", "quantity"] as const;
export type Family = (typeof FAMILIES)[number];

export const SINK_CATEGORIES = [
  "payment", "transfer", "refund", "settlement", "payout", "ledger", "balance", "order_total", "db_write",
] as const;
export type SinkCategory = (typeof SINK_CATEGORIES)[number];

const Word = z.string().regex(/^[a-z][a-z0-9]*$/, "lowercase identifier word");
const SinkDefSchema = z.strictObject({
  sink_id: z.string().regex(/^[A-Z][A-Z0-9-]*$/),
  category: z.enum(SINK_CATEGORIES),
  /** Matches when the callee's word set contains every word of any one group. */
  any_of: z.array(z.array(Word).min(1)).min(1),
  /** db_write sinks only count when an argument carries a money/quantity candidate (money-bearing write). */
  requires_candidate_argument: z.boolean(),
});
export type SinkDef = z.infer<typeof SinkDefSchema>;

/**
 * Explicit sink signature (adapter): which arguments of a callee carry a value and which do not (a logger, a
 * request context, a description). `callee` matches the call's identifier chain exactly or as a dotted suffix.
 * Positions are 0-based argument indexes; properties name keys of object/options arguments (top-level key or
 * full dotted key). A name that matches the lexicon stays a candidate whatever a signature says; a signature
 * only resolves arguments the lexicon cannot.
 */
const SignatureSchema = z.strictObject({
  signature_id: z.string().regex(/^[A-Z][A-Z0-9-]*$/),
  callee: z.string().regex(/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/),
  value_positions: z.array(z.number().int().nonnegative()),
  value_properties: z.array(z.string().min(1)),
  non_value_positions: z.array(z.number().int().nonnegative()),
  non_value_properties: z.array(z.string().min(1)),
});
export type SinkSignature = z.infer<typeof SignatureSchema>;

export const LexiconSchema = z.strictObject({
  schema: z.literal(LEXICON_SCHEMA),
  lexicon_version: z.number().int().positive(),
  matching: z.strictObject({
    tokenizer: z.literal("identifier-words-v1"),
    plurals: z.array(z.enum(["s", "es", "ies->y"])),
  }),
  terms: z.strictObject({ money: z.array(Word).min(1), quantity: z.array(Word).min(1) }),
  /** Abbreviation → canonical term (must be a term of some family). */
  aliases: z.record(Word, Word),
  sinks: z.array(SinkDefSchema).min(1),
  /** CDAS ships none: argument roles of third-party SDKs are not assumed. Repositories may add their own. */
  signatures: z.array(SignatureSchema),
});
export type Lexicon = z.infer<typeof LexiconSchema>;

export const DEFAULT_LEXICON: Lexicon = LexiconSchema.parse({
  schema: LEXICON_SCHEMA,
  lexicon_version: 1,
  matching: { tokenizer: "identifier-words-v1", plurals: ["s", "es", "ies->y"] },
  terms: {
    money: [
      "amount", "price", "cost", "total", "subtotal", "balance", "payment", "charge", "fee", "tax", "credit", "debit",
      "transfer", "refund", "payout", "deposit", "withdrawal",
      // recognized equivalents
      "fare", "salary", "wage", "premium", "principal", "interest", "discount", "tip", "commission", "revenue",
      "budget", "cash", "money", "fund", "cents", "penny", "pennies", "currency",
    ],
    quantity: [
      "quantity", "count", "unit", "item", "length", "size", "volume", "rate", "duration", "limit", "maximum", "minimum",
      // recognized equivalents
      "weight", "capacity", "threshold", "percent", "percentage", "ratio", "multiplier",
    ],
  },
  aliases: {
    amt: "amount", subtot: "subtotal", bal: "balance", pmt: "payment", qty: "quantity", cnt: "count", len: "length",
    max: "maximum", min: "minimum", dur: "duration", pct: "percent",
  },
  sinks: [
    { sink_id: "PAY-CHARGE", category: "payment", any_of: [["charge"], ["pay"], ["payment", "create"], ["payment", "intent"], ["capture"], ["purchase"]], requires_candidate_argument: false },
    { sink_id: "PAY-TRANSFER", category: "transfer", any_of: [["transfer"], ["wire"], ["remit"]], requires_candidate_argument: false },
    { sink_id: "PAY-REFUND", category: "refund", any_of: [["refund"], ["chargeback"], ["reverse", "payment"]], requires_candidate_argument: false },
    { sink_id: "PAY-SETTLE", category: "settlement", any_of: [["settle"], ["settlement"]], requires_candidate_argument: false },
    { sink_id: "PAY-PAYOUT", category: "payout", any_of: [["payout"], ["disburse"], ["withdraw"]], requires_candidate_argument: false },
    { sink_id: "LEDGER-WRITE", category: "ledger", any_of: [["ledger", "post"], ["ledger", "write"], ["ledger", "append"], ["ledger", "insert"], ["ledger", "record"], ["ledger", "add"], ["journal", "post"], ["debit"], ["credit"]], requires_candidate_argument: false },
    { sink_id: "BALANCE-UPDATE", category: "balance", any_of: [["balance", "update"], ["balance", "set"], ["balance", "adjust"], ["balance", "increment"], ["balance", "decrement"]], requires_candidate_argument: false },
    { sink_id: "ORDER-TOTAL", category: "order_total", any_of: [["order", "create"], ["order", "place"], ["order", "update"], ["order", "save"], ["checkout"], ["price", "update"], ["price", "set"]], requires_candidate_argument: false },
    { sink_id: "DB-WRITE", category: "db_write", any_of: [["insert"], ["update"], ["upsert"], ["save"], ["create"], ["increment"], ["decrement"], ["put"]], requires_candidate_argument: true },
  ],
  signatures: [],
});

/* ---------- repository extension (.cdas/lexicon.json) ---------- */

export const LexiconExtensionSchema = z.strictObject({
  schema: z.literal(LEXICON_EXTENSION_SCHEMA),
  extension_version: z.number().int().positive(),
  add: z.strictObject({
    terms: z.strictObject({ money: z.array(Word), quantity: z.array(Word) }).partial(),
    aliases: z.record(Word, Word),
    sinks: z.array(SinkDefSchema),
    signatures: z.array(SignatureSchema),
  }).partial(),
});
export type LexiconExtension = z.infer<typeof LexiconExtensionSchema>;

export interface LexiconIssue { code: LexiconIssueCode; message: string }
export type LexiconIssueCode =
  | "MALFORMED_JSON" | "UNKNOWN_SCHEMA" | "INVALID" | "MANDATORY_DEFAULT_DISABLE_ATTEMPT" | "MANDATORY_DEFAULT_REDEFINE_ATTEMPT";

export interface EffectiveLexicon {
  lexicon: Lexicon;
  /** Hash of the effective (default ∪ extension) lexicon. */
  hash: string;
  default_hash: string;
  extension: { path: string; status: "ABSENT" | "VALID" | "BLOCKED"; issues: LexiconIssue[]; extension_version: number | null };
  /** term → family set, and term → origin, for evidence. */
  family: Map<string, Set<Family>>;
  origin: Map<string, "cdas" | "repository">;
}

const DISABLE_KEYS = /^(disable|disabled|remove|removed|exclude|excluded|suppress|suppressed|deny|ignore|ignored|off|override)$/i;

function findDisableKeys(v: unknown, path: string, out: string[]): void {
  if (Array.isArray(v)) v.forEach((x, i) => findDisableKeys(x, `${path}[${i}]`, out));
  else if (v !== null && typeof v === "object") {
    for (const k of Object.keys(v).sort()) {
      if (DISABLE_KEYS.test(k)) out.push(`${path}.${k}`);
      findDisableKeys((v as Record<string, unknown>)[k], `${path}.${k}`, out);
    }
  }
}

export const LEXICON_EXTENSION_PATH = ".cdas/lexicon.json";

/**
 * Build the effective lexicon. `extensionText` is the raw file content or null when the file is absent.
 * A malformed or disallowed extension BLOCKS: the effective lexicon is then the CDAS default and the
 * issue is reported (it never silently reverts to "no extension" without saying so).
 */
export function effectiveLexicon(extensionText: string | null, base: Lexicon = DEFAULT_LEXICON): EffectiveLexicon {
  const lexicon = LexiconSchema.parse(base);
  const default_hash = hashJson(lexicon);
  const issues: LexiconIssue[] = [];
  let ext: LexiconExtension | null = null;
  if (extensionText !== null) {
    let raw: unknown;
    try { raw = JSON.parse(extensionText); } catch (e) { logSwallowed("lexicon.effective_lexicon_failed", e, {}, "INFO");  issues.push({ code: "MALFORMED_JSON", message: (e as Error).message }); }
    if (issues.length === 0) {
      const disable: string[] = [];
      findDisableKeys(raw, "$", disable);
      if (disable.length) issues.push({ code: "MANDATORY_DEFAULT_DISABLE_ATTEMPT", message: `CDAS defaults cannot be removed or disabled by a repository: ${disable.join(", ")}` });
      const schema = (raw as { schema?: unknown } | null)?.schema;
      if (schema !== LEXICON_EXTENSION_SCHEMA) issues.push({ code: "UNKNOWN_SCHEMA", message: `expected schema '${LEXICON_EXTENSION_SCHEMA}', got ${JSON.stringify(schema ?? null)}` });
      else if (disable.length === 0) {
        const r = strictParse(LexiconExtensionSchema, raw);
        if (!r.ok) issues.push({ code: "INVALID", message: r.issues.join("; ") });
        else ext = r.value;
      }
    }
  }
  const allTerms = new Set([...lexicon.terms.money, ...lexicon.terms.quantity]);
  if (ext) {
    for (const [alias, target] of Object.entries(ext.add.aliases ?? {})) {
      if (allTerms.has(alias) || (alias in lexicon.aliases && lexicon.aliases[alias] !== target))
        issues.push({ code: "MANDATORY_DEFAULT_REDEFINE_ATTEMPT", message: `alias '${alias}' would redefine a CDAS default term or alias` });
    }
    for (const s of ext.add.sinks ?? [])
      if (lexicon.sinks.some((d) => d.sink_id === s.sink_id)) issues.push({ code: "MANDATORY_DEFAULT_REDEFINE_ATTEMPT", message: `sink '${s.sink_id}' would redefine a CDAS default sink` });
    const sigIds = new Set(lexicon.signatures.map((s) => s.signature_id));
    for (const s of ext.add.signatures ?? []) {
      if (sigIds.has(s.signature_id)) issues.push({ code: "INVALID", message: `signature '${s.signature_id}' is declared more than once` });
      sigIds.add(s.signature_id);
      const both = [...s.value_positions.filter((p) => s.non_value_positions.includes(p)).map(String), ...s.value_properties.filter((p) => s.non_value_properties.includes(p))];
      if (both.length) issues.push({ code: "INVALID", message: `signature '${s.signature_id}' marks ${both.join(", ")} as both value and non-value` });
    }
  }
  const blocked = issues.length > 0;
  const merged: Lexicon = blocked || !ext ? lexicon : LexiconSchema.parse({
    ...lexicon,
    terms: {
      money: [...new Set([...lexicon.terms.money, ...(ext.add.terms?.money ?? [])])],
      quantity: [...new Set([...lexicon.terms.quantity, ...(ext.add.terms?.quantity ?? [])])],
    },
    aliases: { ...lexicon.aliases, ...(ext.add.aliases ?? {}) },
    sinks: [...lexicon.sinks, ...(ext.add.sinks ?? [])],
    signatures: [...lexicon.signatures, ...(ext.add.signatures ?? [])],
  });
  const terms = new Set([...merged.terms.money, ...merged.terms.quantity]);
  for (const [a, t] of Object.entries(merged.aliases))
    if (!terms.has(t)) issues.push({ code: "INVALID", message: `alias '${a}' targets unknown term '${t}'` });
  const family = new Map<string, Set<Family>>();
  const origin = new Map<string, "cdas" | "repository">();
  for (const f of FAMILIES) for (const t of merged.terms[f]) {
    (family.get(t) ?? family.set(t, new Set()).get(t)!).add(f);
    origin.set(t, lexicon.terms[f].includes(t) ? "cdas" : "repository");
  }
  return {
    lexicon: merged, hash: hashJson(merged), default_hash, family, origin,
    extension: {
      path: LEXICON_EXTENSION_PATH,
      status: extensionText === null ? "ABSENT" : issues.length ? "BLOCKED" : "VALID",
      issues, extension_version: ext?.extension_version ?? null,
    },
  };
}

/* ---------- matching ---------- */

/** identifier-words-v1: split on non-alphanumerics, camelCase and acronym boundaries and digits; lowercase. */
export function identifierWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/([A-Za-z])([0-9])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter((w) => w.length > 0)
    .map((w) => w.toLowerCase());
}

export interface TermMatch {
  word: string;
  term: string;
  families: Family[];
  /** How the word matched: exact, alias, plural. */
  rule: "exact" | "alias" | "plural";
  origin: "cdas" | "repository";
}

export function matchWord(lex: EffectiveLexicon, word: string): TermMatch | null {
  const hit = (term: string, rule: TermMatch["rule"]): TermMatch | null => {
    const fam = lex.family.get(term);
    return fam ? { word, term, families: [...fam].sort(), rule, origin: lex.origin.get(term)! } : null;
  };
  const exact = hit(word, "exact");
  if (exact) return exact;
  const alias = lex.lexicon.aliases[word];
  if (alias !== undefined) return hit(alias, "alias");
  for (const p of lex.lexicon.matching.plurals) {
    if (p === "ies->y" && word.endsWith("ies")) { const m = hit(`${word.slice(0, -3)}y`, "plural"); if (m) return m; }
    if (p === "es" && word.endsWith("es")) { const m = hit(word.slice(0, -2), "plural"); if (m) return m; }
    if (p === "s" && word.endsWith("s")) { const m = hit(word.slice(0, -1), "plural"); if (m) return m; }
  }
  return null;
}

/** All term matches of an identifier, in word order. */
export function matchIdentifier(lex: EffectiveLexicon, name: string): TermMatch[] {
  return identifierWords(name).map((w) => matchWord(lex, w)).filter((m): m is TermMatch => m !== null);
}

export function matchSink(lex: EffectiveLexicon, calleeChain: string): SinkDef[] {
  // Words and their singular forms (same plural rules as term matching): `charges.create` matches ["charge"].
  const words = new Set(identifierWords(calleeChain).flatMap((w) => [w,
    ...(w.endsWith("ies") ? [`${w.slice(0, -3)}y`] : []), ...(w.endsWith("es") ? [w.slice(0, -2)] : []), ...(w.endsWith("s") ? [w.slice(0, -1)] : [])]));
  return lex.lexicon.sinks.filter((s) => s.any_of.some((g) => g.every((w) => words.has(w))));
}
