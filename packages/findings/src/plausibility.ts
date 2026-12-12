import { hashJson } from "@cdas/core";
import { compareDecimal, isDecimal, ratioDecimal } from "./decimal.js";
import { createFinding } from "./lifecycle.js";
import {
  SPEC_REQUEST_SCHEMA, SpecRequestSchema, ValueEnvelopeSchema,
  type EvidenceItem, type Finding, type Location, type SpecRequest, type ValueEnvelope,
} from "./schemas.js";

/**
 * §34.9 Domain plausibility & magnitude integrity (user-added requirement).
 * A value can be type-valid and still absurd ($25M costume necklace; Citi's $81T credit, approved by two people).
 * - The hard ceiling is absolute: evaluation takes no approval input, so no approver count can unlock it.
 * - No declared envelope ⇒ CDAS ASKS via a blocking specification request; it never invents a range.
 */

export class EnvelopeError extends Error {
  constructor(readonly envelope_id: string, message: string) {
    super(`ENVELOPE_INVALID ${envelope_id}: ${message}`);
    this.name = "EnvelopeError";
  }
}

export function validateEnvelope(input: ValueEnvelope): ValueEnvelope {
  const e = ValueEnvelopeSchema.parse(input);
  const id = e.envelope_id;
  const le = (a: string, b: string) => compareDecimal(a, b) <= 0;
  if (!le(e.hard.min, e.hard.max)) throw new EnvelopeError(id, `hard.min ${e.hard.min} > hard.max ${e.hard.max}`);
  if (e.quantity.scale === "minor" && e.quantity.minor_per_major === null)
    throw new EnvelopeError(id, "minor-unit quantity must declare minor_per_major (unit confusion guard)");
  const ctx = new Set<string>();
  for (const p of e.plausible) {
    if (!le(p.min, p.max)) throw new EnvelopeError(id, `plausible ${JSON.stringify(p.when)} min > max`);
    if (!le(e.hard.min, p.min) || !le(p.max, e.hard.max)) throw new EnvelopeError(id, `plausible ${JSON.stringify(p.when)} exceeds hard bounds`);
    const k = hashJson(p.when);
    if (ctx.has(k)) throw new EnvelopeError(id, `duplicate plausible context ${JSON.stringify(p.when)}`);
    ctx.add(k);
  }
  for (const r of e.relative) if (compareDecimal(r.max_ratio, "0") <= 0) throw new EnvelopeError(id, `relative ${r.baseline} max_ratio must be > 0`);
  if (e.escalation && !le(e.escalation.above, e.hard.max)) throw new EnvelopeError(id, "escalation.above exceeds hard.max");
  return e;
}

export type Verdict =
  | "WITHIN"              // inside every declared bound
  | "ESCALATE"            // outside plausible/relative bounds but inside hard; only via a magnitude-displaying gate
  | "REJECT"              // outside plausible/relative bounds and no escalation declared
  | "REJECT_HARD"         // outside the absolute ceiling/floor; no approval can override
  | "NEEDS_SPECIFICATION" // the envelope does not say what is plausible in this context: ask
  | "INCONCLUSIVE";       // a declared baseline value was not available

export interface Evaluation { verdict: Verdict; reasons: string[]; ratios: Record<string, string> }

/**
 * Evaluate a value. Deliberately has no approval/approver parameter.
 * `context` selects the plausible range (e.g. { category: "costume-jewelry" }); `baselines` feed relative bounds.
 */
export function evaluateValue(
  envelope: ValueEnvelope, value: string, context: Record<string, string>, baselines: Record<string, string> = {},
): Evaluation {
  const e = validateEnvelope(envelope);
  if (!isDecimal(value)) return { verdict: "REJECT_HARD", reasons: [`'${value}' is not an exact decimal`], ratios: {} };
  if (compareDecimal(value, e.hard.min) < 0 || compareDecimal(value, e.hard.max) > 0)
    return { verdict: "REJECT_HARD", reasons: [`${value} outside hard bounds [${e.hard.min}, ${e.hard.max}] ${e.quantity.unit}`], ratios: {} };

  const reasons: string[] = [];
  const ratios: Record<string, string> = {};
  let outside = false;
  if (e.plausible.length > 0) {
    const hits = e.plausible.filter((p) => Object.entries(p.when).every(([k, v]) => context[k] === v));
    if (hits.length === 0)
      return { verdict: "NEEDS_SPECIFICATION", reasons: [`no plausible range declared for context ${JSON.stringify(context)}`], ratios };
    if (hits.length > 1)
      return { verdict: "NEEDS_SPECIFICATION", reasons: [`${hits.length} plausible ranges match context ${JSON.stringify(context)}; declaration is ambiguous`], ratios };
    const p = hits[0]!;
    if (compareDecimal(value, p.min) < 0 || compareDecimal(value, p.max) > 0) {
      outside = true;
      reasons.push(`${value} outside plausible [${p.min}, ${p.max}] for ${JSON.stringify(p.when)}`);
    }
  }
  for (const r of e.relative) {
    const b = baselines[r.baseline];
    if (b === undefined || !isDecimal(b)) return { verdict: "INCONCLUSIVE", reasons: [`baseline '${r.baseline}' unavailable`], ratios };
    if (compareDecimal(b, "0") <= 0) {
      outside = true;
      reasons.push(`baseline '${r.baseline}' is ${b}; any positive amount exceeds a ratio bound`);
      continue;
    }
    const ratio = ratioDecimal(value, b);
    ratios[r.baseline] = ratio;
    if (compareDecimal(ratio, r.max_ratio) > 0) {
      outside = true;
      reasons.push(`${value} is ${ratio}× ${r.baseline} (${b}); max ${r.max_ratio}×`);
    }
  }
  const aboveEscalation = e.escalation !== null && compareDecimal(value, e.escalation.above) > 0;
  if (aboveEscalation) reasons.push(`${value} above escalation threshold ${e.escalation!.above}`);
  if (outside) return { verdict: e.escalation ? "ESCALATE" : "REJECT", reasons, ratios };
  if (aboveEscalation) return { verdict: "ESCALATE", reasons, ratios };
  return { verdict: "WITHIN", reasons, ratios };
}

/* ---------- asking for missing envelopes ---------- */

export interface ValueSite { field: string; sink: string | null; locations: Location[] }

export function findEnvelope(envelopes: readonly ValueEnvelope[], site: Pick<ValueSite, "field" | "sink">): ValueEnvelope[] {
  return envelopes.filter((e) => e.applies_to.some((a) => a.field === site.field && (a.sink === null || a.sink === site.sink)));
}

export const ENVELOPE_REQUIRED = [
  "quantity.unit (currency/unit) and scale (major/minor; minor_per_major if minor)",
  "hard.min and hard.max: absolute bounds no approval can override",
  "plausible ranges per business context (e.g. product category, account/transaction type)",
  "relative bounds against baselines (balance, amount due, order subtotal) where applicable",
  "escalation threshold and the approval gate that must display normalized amount, baseline ratio and verdict",
];

export function envelopeRequest(site: ValueSite, raised_at: SpecRequest["raised_at"]): SpecRequest {
  const where = site.locations.map((l) => `${l.path}${l.line ? `:${l.line}` : ""}`).join(", ");
  return SpecRequestSchema.parse({
    schema: SPEC_REQUEST_SCHEMA,
    request_id: `SR-${hashJson({ kind: "VALUE_ENVELOPE", field: site.field, sink: site.sink }).slice(0, 16)}`,
    kind: "VALUE_ENVELOPE", status: "OPEN", raised_at,
    subject: { field: site.field, sink: site.sink, locations: site.locations },
    question: `What values of '${site.field}' are plausible${site.sink ? ` when it reaches '${site.sink}'` : ""}? `
      + `No value envelope is declared (${where}). CDAS will not assume a range; until this is answered the review cannot PASS.`,
    required: ENVELOPE_REQUIRED,
    answer: null,
  });
}

export interface EnvelopeCoverage {
  covered: { site: ValueSite; envelope_id: string }[];
  requests: SpecRequest[];
  /** Sites matched by more than one envelope: ambiguous declarations are asked about too. */
  ambiguous: { site: ValueSite; envelope_ids: string[] }[];
}

/** Every value-moving site must have exactly one envelope; otherwise a specification request is raised. */
export function envelopeCoverage(sites: readonly ValueSite[], envelopes: readonly ValueEnvelope[], raised_at: SpecRequest["raised_at"]): EnvelopeCoverage {
  const valid = envelopes.map(validateEnvelope);
  const out: EnvelopeCoverage = { covered: [], requests: [], ambiguous: [] };
  const sorted = [...sites].sort((a, b) => (`${a.field}|${a.sink}` < `${b.field}|${b.sink}` ? -1 : 1));
  for (const site of sorted) {
    const hits = findEnvelope(valid, site);
    if (hits.length === 1) out.covered.push({ site, envelope_id: hits[0]!.envelope_id });
    else {
      if (hits.length > 1) out.ambiguous.push({ site, envelope_ids: hits.map((h) => h.envelope_id).sort() });
      out.requests.push(envelopeRequest(site, raised_at));
    }
  }
  return out;
}

/** The open finding that keeps an unanswered request visible and blocking (counts as open; inconclusive). */
export function specRequestFinding(req: SpecRequest, subject_hash: string, provider: EvidenceItem["provider"]): Finding {
  const loc = req.subject.locations[0]!;
  return createFinding({
    finding_id: `CDAS-SPEC-${req.request_id.slice(3)}`,
    rule_id: "CDAS-PLAUS-000",
    category: "domain-plausibility",
    class: "correctness",
    severity: { value: "high", origin: "rule", reason: null },
    subject_hash, commit: null,
    locations: req.subject.locations,
    source: { kind: "field", name: req.subject.field, location: loc },
    sink: req.subject.sink ? { kind: "value-sink", name: req.subject.sink, location: null } : null,
    path: null,
    expected: "a declared value envelope (hard ceiling, plausible ranges, relative bounds, escalation)",
    observed: "no envelope declared",
    delta: null, reproduction: null,
    evidence: [{
      evidence_id: `${req.request_id}-site`, kind: "static", level: "E1", polarity: "supports",
      description: `value site '${req.subject.field}' has no declared envelope`, artifact: null, location: loc, provider,
    }],
    providers: [provider], spec_request_id: req.request_id,
  }, "inconclusive", `NEEDS_SPECIFICATION: ${req.question}`);
}

/** Record the human's answer; the envelope file must be referenced by hash. DECLINED leaves the finding open. */
export function answerSpecRequest(req: SpecRequest, outcome: "ANSWERED" | "DECLINED", answer: NonNullable<SpecRequest["answer"]>): SpecRequest {
  if (req.status !== "OPEN") throw new Error(`${req.request_id} is already ${req.status}`);
  return SpecRequestSchema.parse({ ...req, status: outcome, answer });
}
