import { canonicalJson, hashJson } from "@cdas/core";
import {
  ConflictSchema, ExecutionReceiptSchema,
  type Conflict, type Delta, type ExecutionReceipt, type Finding, type RuleStatus,
} from "./schemas.js";

/* ---------- §48.8 expected vs observed ---------- */

/** Marks a key/element present on one side only, so "missing" never compares equal to null. */
export const ABSENT = Object.freeze({ $absent: true });

/** Structural diff with JSON-pointer paths, sorted. Empty differences ⇔ canonical equality. */
export function computeDelta(expected: unknown, observed: unknown): Delta {
  const differences: Delta["differences"] = [];
  const esc = (k: string) => k.replace(/~/g, "~0").replace(/\//g, "~1");
  const walk = (e: unknown, o: unknown, ptr: string): void => {
    const isObj = (v: unknown) => v !== null && typeof v === "object" && !Array.isArray(v);
    if (e === ABSENT || o === ABSENT) {
      if (e !== o) differences.push({ pointer: ptr || "/", expected: e, observed: o });
    } else if (Array.isArray(e) && Array.isArray(o)) {
      for (let i = 0; i < Math.max(e.length, o.length); i++)
        walk(i < e.length ? e[i] : ABSENT, i < o.length ? o[i] : ABSENT, `${ptr}/${i}`);
      if (e.length !== o.length) differences.push({ pointer: `${ptr}/length`, expected: e.length, observed: o.length });
    } else if (isObj(e) && isObj(o)) {
      const er = e as Record<string, unknown>, or = o as Record<string, unknown>;
      for (const k of [...new Set([...Object.keys(er), ...Object.keys(or)])].sort())
        walk(k in er ? er[k] : ABSENT, k in or ? or[k] : ABSENT, `${ptr}/${esc(k)}`);
    } else if (canonicalJson(e) !== canonicalJson(o)) differences.push({ pointer: ptr || "/", expected: e, observed: o });
  };
  walk(expected, observed, "");
  differences.sort((a, b) => (a.pointer < b.pointer ? -1 : a.pointer > b.pointer ? 1 : 0));
  return { expected, observed, differences };
}

export const deltaStatus = (d: Delta): RuleStatus => (d.differences.length === 0 ? "PASS" : "FAIL");

/* ---------- §48.18 completeness gate ---------- */

export interface CompletenessReport {
  complete: boolean;
  required: number;
  actual: number;
  missing: string[];
  extra: string[];
  duplicate_required: string[];
  duplicate_actual: string[];
}

/** extract → normalize → sort → diff. "All X are covered by Y" is a computed fact, never a claim. */
export function completeness(
  required: readonly string[], actual: readonly string[], normalize: (s: string) => string = (s) => s,
): CompletenessReport {
  const norm = (xs: readonly string[]) => xs.map(normalize).sort();
  const dups = (xs: string[]) => [...new Set(xs.filter((x, i) => i > 0 && xs[i - 1] === x))];
  const r = norm(required), a = norm(actual);
  const rs = new Set(r), as = new Set(a);
  const missing = [...rs].filter((x) => !as.has(x)).sort();
  const extra = [...as].filter((x) => !rs.has(x)).sort();
  const duplicate_required = dups(r), duplicate_actual = dups(a);
  return {
    complete: missing.length === 0 && extra.length === 0 && duplicate_required.length === 0 && duplicate_actual.length === 0,
    required: r.length, actual: a.length, missing, extra, duplicate_required, duplicate_actual,
  };
}

/* ---------- §48.18 / GR-022 reconciliation ---------- */

export interface Claim { provider: string; status: RuleStatus; finding_id: string | null; root_cause_key: string }

/**
 * Group claims by root cause. Where providers disagree (e.g. FAIL vs PASS), emit an OPEN conflict:
 * the finding stays (it cannot disappear because another layer did not report it) until a probe resolves it.
 */
export function detectConflicts(claims: readonly Claim[]): Conflict[] {
  const byKey = new Map<string, Claim[]>();
  for (const c of claims) byKey.set(c.root_cause_key, [...(byKey.get(c.root_cause_key) ?? []), c]);
  const out: Conflict[] = [];
  for (const key of [...byKey.keys()].sort()) {
    const cs = byKey.get(key)!.sort((a, b) => (a.provider < b.provider ? -1 : a.provider > b.provider ? 1 : 0));
    if (new Set(cs.map((c) => c.status)).size < 2) continue;
    out.push(ConflictSchema.parse({
      conflict_id: `CONFLICT-${key.slice(0, 16)}`, root_cause_key: key,
      claims: cs.map((c) => ({ provider: c.provider, status: c.status, finding_id: c.finding_id })),
      status: "OPEN", probe_action_id: null, resolution: null,
    }));
  }
  return out;
}

/** Resolve a conflict only with a probe receipt bound to the same subject and backed by evidence. */
export function resolveConflict(c: Conflict, probe: ExecutionReceipt, subject_hash: string): Conflict {
  const p = ExecutionReceiptSchema.parse(probe);
  if (c.status !== "OPEN") throw new Error(`conflict ${c.conflict_id} is already ${c.status}`);
  if (p.subject_hash !== subject_hash) throw new Error(`probe ${p.action_id} is bound to a different subject`);
  if (p.evidence_refs.length === 0) throw new Error(`probe ${p.action_id} carries no evidence`);
  return ConflictSchema.parse({ ...c, status: "RESOLVED", probe_action_id: p.action_id, resolution: p.result });
}

/* ---------- waiver ---------- */

/** WAIVED keeps the finding, its state and evidence untouched (doc §54.4); it is never PASS. */
export function waiveFinding(f: Finding): Finding {
  if (f.disposition !== "OPEN") throw new Error(`${f.finding_id} is ${f.disposition}`);
  return { ...f, disposition: "WAIVED" };
}

export const findingSetHash = (fs: readonly Finding[]): string =>
  hashJson([...fs].sort((a, b) => (a.finding_id < b.finding_id ? -1 : 1)));
