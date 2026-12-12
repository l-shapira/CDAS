import { sha256Hex } from "@cdas/core";
import type { AdversaryConfig, DeclaredRequest, Field } from "./config.js";
import { getAt, withValue, wireFor, type Expectation, type PushInput, type SkippedMutation, type WireRequest } from "./mutate.js";
import { CRASH_NUMERALS, CRASH_POLLUTION_REF_MEMBER, CRASH_REPEAT_LIMIT, type MutationFamily } from "./vocab.js";

/**
 * Stage 9d step 4: CRASH family generation (Node targets, declared JSON bodies only; CDAS never invents fields).
 * - prototype_pollution: a per-case sentinel nested under `__proto__` / `constructor.prototype`, preceded in the same target lifetime by a
 *   reference step carrying the same nested sentinel under an ordinary member, each followed by the same follow-ups (the unmodified
 *   declared request and every declared state probe). Persistence is judged by the follow-ups, attributed only against the reference.
 * - numeric: raw out-of-range JSON numerals in declared integer/number body fields.
 * Every judged step re-checks readiness afterwards (verdict input, as BUFFER), polls readiness while in flight (bounded, evidence; an
 * unanswered poll blocks a PASS) and, if the target exited not by CDAS, is re-sent after a restart at most CRASH_REPEAT_LIMIT times.
 * Opt-in: nothing is generated unless CRASH is named in the requested families, so an unrestricted run is unchanged.
 * Deferred (not generated, recorded): ReDoS corpora, connection exhaustion, huge arrays, event-loop starvation.
 */

type Only = { request_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined } | undefined;
type Push = (c: PushInput) => void;

export const CRASH_DEFERRED = "NOT_PERFORMED: DEFERRED (Stage 9d step 4 scope): ReDoS inputs, connection exhaustion, huge arrays and event-loop starvation are not generated until a controlled resource budget is specified";

/** The per-case pollution sentinel: an object key and an ASCII value (both unique per case). */
export function pollutionSentinel(caseKey: string): { key: string; value: string } {
  const h = sha256Hex(`CRASH:pp:${caseKey}`);
  return { key: `cdas_pp_${h.slice(0, 10)}`, value: `DASPP${h.slice(10, 20).toUpperCase()}` };
}

const insertFirst = (objText: string, member: string): string => (objText === "{}" ? `{${member}}` : `{${member},${objText.slice(1)}`);
const LITERAL = "@@CDAS_CRASH_NUMERAL@@";

/** Expectation for a numeral against the field's declared bounds: outside a declared bound must be rejected. */
function numeralExpectation(f: Field, id: string, text: string): { expectation: Expectation; out: boolean } {
  const v = Number(text);
  const out = id === "overflow_pos" ? f.max !== undefined
    : id === "overflow_neg" ? f.min !== undefined
      : id === "underflow" ? (f.min !== undefined && f.min > 0) || (f.max !== undefined && f.max <= 0)
        : (f.max !== undefined && v > f.max) || (f.min !== undefined && v < f.min);
  return { expectation: out ? "MUST_REJECT" : "MAY_ACCEPT", out };
}

export function generateCrash(cfg: AdversaryConfig, only: Only, push: Push, skipped: SkippedMutation[]): void {
  if (only?.families?.includes("CRASH") !== true) return;
  const skip = (request_id: string, pointer: string | null, reason: string): void => { skipped.push({ request_id, pointer, family: "CRASH", reason }); };
  skip("crash", null, CRASH_DEFERRED);
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const judged = (cfg2: AdversaryConfig, r: DeclaredRequest, text: string): WireRequest =>
    ({ ...wireFor(cfg2, r, { raw: { text }, liveness: true }), probe_during: true, repeat_on_exit: CRASH_REPEAT_LIMIT });

  for (const r of cfg.requests) {
    if (only?.request_ids && !only.request_ids.includes(r.id)) continue;
    const body = r.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      skip(r.id, null, "NOT_APPLICABLE: the declared request has no JSON object body, so no prototype member or numeral can be placed");
      continue;
    }
    if (cfg.binary_formats.some((b) => b.request === r.id)) {
      skip(r.id, null, "NOT_APPLICABLE: the request's body is a declared binary layout, not JSON");
      continue;
    }
    const base = JSON.stringify(body);
    const common = { family: "CRASH" as const, request_id: r.id, principal: r.principal, effect: r.effect, test_class: "RESOURCE_LIMIT" as const };

    /* ---------- prototype pollution ---------- */
    // Follow-ups: the unmodified declared request, then every declared state probe (as declared, without a body), deduplicated.
    const followReqs: DeclaredRequest[] = [r];
    for (const p of cfg.state_probes) { const pr = byId.get(p.request); if (pr !== undefined && !followReqs.includes(pr)) followReqs.push(pr); }
    const follows = (): WireRequest[] => followReqs.map((x) => (x === r ? wireFor(cfg, r) : wireFor(cfg, x, { body: null })));
    for (const v of [{ id: "__proto__", wrap: (m: string) => m }, { id: "constructor", wrap: (m: string) => `{"prototype":${m}}` }]) {
      const key = `crash:proto:${v.id}`;
      const s = pollutionSentinel(`${r.id}:${key}`);
      const nested = v.wrap(JSON.stringify({ [s.key]: s.value }));
      const ref = wireFor(cfg, r, { raw: { text: insertFirst(base, `${JSON.stringify(CRASH_POLLUTION_REF_MEMBER)}:${nested}`) } });
      const n = followReqs.length;
      const steps = [ref, ...follows(), judged(cfg, r, insertFirst(base, `${JSON.stringify(v.id)}:${nested}`)), ...follows()];
      push({ ...common, key, strategy_id: "ADV-CRASH-PROTO", expectation: "MAY_ACCEPT",
        description: `a ${v.id === "__proto__" ? "__proto__" : "constructor.prototype"} member carrying a per-case sentinel; the follow-ups (the unmodified request and ${n - 1} declared state probe(s)) must not show it unless they also show it after the ordinary-member reference`,
        mutation: { pointer: null, in: "body", variant: `pollution:${v.id}`, from: "(as declared)", to: `${v.id} member (sentinel)` },
        steps, judged: n + 1, crash_generator: "prototype_pollution",
        pollution: { sentinel: s.value, ref: 0, ref_follow: Array.from({ length: n }, (_x, i) => 1 + i), follow: Array.from({ length: n }, (_x, i) => n + 2 + i) } });
    }

    /* ---------- out-of-range numerals ---------- */
    for (const f of r.fields) {
      if (f.type !== "integer" && f.type !== "number") continue;
      if (f.in !== "body") { skip(r.id, f.pointer, `NOT_APPLICABLE: out-of-range JSON numerals apply to body fields; ${f.pointer} is in the ${f.in}`); continue; }
      if (!getAt(body, f.pointer).found) { skip(r.id, f.pointer, `NOT_PERFORMED: ${f.pointer} is not present in the declared request; a numeral needs a declared position`); continue; }
      const t = withValue(body, f.pointer, LITERAL);
      if (t === null) { skip(r.id, f.pointer, `NOT_PERFORMED: parent of ${f.pointer} is not an object in the declared request`); continue; }
      const template = JSON.stringify(t);
      for (const x of CRASH_NUMERALS) {
        if (f.type === "integer" && x.id === "underflow") continue;
        const e = numeralExpectation(f, x.id, x.text);
        push({ ...common, key: `crash:numeric:${f.pointer}:${x.id}`, strategy_id: "ADV-CRASH-NUMERIC", expectation: e.expectation,
          ...(e.out ? { fail_code: "NUMBER_OUT_OF_RANGE_ACCEPTED" } : {}),
          description: `${f.pointer} (${f.type}): ${x.why}${e.out ? `, outside the declared range${f.min !== undefined ? ` min ${f.min}` : ""}${f.max !== undefined ? ` max ${f.max}` : ""}` : " (no declared bound excludes it: acceptance allowed, a crash or 5xx is not)"}`,
          mutation: { pointer: f.pointer, in: "body", variant: `numeral:${x.id}`, from: JSON.stringify(getAt(body, f.pointer).value), to: x.text },
          steps: [judged(cfg, r, template.replace(JSON.stringify(LITERAL), x.text))], crash_generator: "numeric" });
      }
    }
  }
}
