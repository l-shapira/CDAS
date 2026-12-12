import { hashJson } from "@cdas/core";
import type { SourceBinding } from "./schemas.js";

/**
 * Evidence freshness (doc §48.1 hard freshness invariant, §48.14).
 * Each evidence item records the hashes of what it depended on; any change makes it STALE,
 * and staleness propagates to items that depend on it. Nothing stale attaches to a new subject.
 */

export type ItemFreshness = "VALID" | "STALE";
export type ReviewFreshness = "VALID" | "PARTIALLY_STALE" | "STALE";

/** Dependency keys a check may declare. `file:<path>` for sources; `component:*` for everything else. */
export function dependencyKeys(b: SourceBinding): Record<string, string> {
  const keys: Record<string, string> = {
    subject: b.subject_hash,
    "component:rule_set": b.components.rule_set,
    "component:policy": b.components.policy,
    "component:context": b.components.context,
    "component:config": b.components.config,
    "component:tools": hashJson(b.tools),
    "component:env": hashJson(b.env),
    "component:scope": hashJson(b.scope),
    "component:limits": hashJson(b.limits),
  };
  for (const f of b.files) keys[`file:${f.path}`] = f.sha256;
  return keys;
}

/** Snapshot the current hashes of the chosen keys; unknown keys are an error, never silently dropped. */
export function snapshotDeps(b: SourceBinding, keys: readonly string[]): Record<string, string> {
  const all = dependencyKeys(b);
  const out: Record<string, string> = {};
  for (const k of keys) {
    const v = all[k];
    if (v === undefined) throw new Error(`snapshotDeps: unknown dependency key '${k}'`);
    out[k] = v;
  }
  return out;
}

export interface FreshnessItem {
  id: string;
  deps: Record<string, string>;
  /** Ids of other items this one was derived from. */
  depends_on?: readonly string[];
}

export interface FreshnessReport {
  status: ReviewFreshness;
  items: { id: string; status: ItemFreshness; reasons: string[] }[];
  /** Ids that must be rerun, sorted. */
  stale: string[];
}

export function evaluateFreshness(items: readonly FreshnessItem[], current: SourceBinding): FreshnessReport {
  const now = dependencyKeys(current);
  const byId = new Map(items.map((i) => [i.id, i]));
  if (byId.size !== items.length) throw new Error("evaluateFreshness: duplicate item id");
  const reasons = new Map<string, string[]>();
  for (const i of items) {
    const r: string[] = [];
    for (const k of Object.keys(i.deps).sort()) {
      if (!(k in now)) r.push(`${k} removed`);
      else if (now[k] !== i.deps[k]) r.push(`${k} changed`);
    }
    for (const d of i.depends_on ?? []) if (!byId.has(d)) throw new Error(`evaluateFreshness: ${i.id} depends on unknown ${d}`);
    reasons.set(i.id, r);
  }
  // Propagate through depends_on to a fixpoint (bounded by item count; cycles terminate since sets only grow).
  const ids = [...byId.keys()].sort();
  for (let changed = true, guard = 0; changed; guard++) {
    if (guard > ids.length + 1) throw new Error("evaluateFreshness: propagation did not converge");
    changed = false;
    for (const id of ids) {
      const mine = reasons.get(id)!;
      for (const d of byId.get(id)!.depends_on ?? []) {
        const tag = `upstream ${d} stale`;
        if (reasons.get(d)!.length > 0 && !mine.includes(tag)) { mine.push(tag); changed = true; }
      }
    }
  }
  const out = ids.map((id) => {
    const r = reasons.get(id)!;
    return { id, status: (r.length ? "STALE" : "VALID") as ItemFreshness, reasons: r };
  });
  const stale = out.filter((o) => o.status === "STALE").map((o) => o.id);
  // No evidence is not fresh evidence.
  const status: ReviewFreshness =
    stale.length === out.length ? "STALE" : stale.length === 0 ? "VALID" : "PARTIALLY_STALE";
  return { status, items: out, stale };
}
