import { hashJson } from "@cdas/core";
import type { Endpoint } from "./schemas.js";
import { byCodeUnit } from "./source.js";

/**
 * Pattern catalog and drift detection (doc §48.6), deterministic and structural only.
 * A pattern is a structural attribute set shared by at least `MIN_EXAMPLES` production endpoints within one sibling
 * group (same registration file). Drift is the exact attribute difference of a sibling from the group's dominant
 * pattern; a dominant pattern needs a strict majority. No prose, no similarity score, no judgement of correctness:
 * a drift is an observation with evidence, not a finding.
 */

export const PATTERN_CATALOG_VERSION = 1;
export const PATTERN_EXTRACTOR = { name: "cdas.repo-intel.patterns", version: String(PATTERN_CATALOG_VERSION) } as const;
export const MIN_EXAMPLES = 2;

export interface PatternAttributes { framework: string; kind: string; handler_kind: string; middlewares: string[] }

export interface PatternExample { endpoint_id: string; path: string; line: number | null; symbol: string | null }

export interface CatalogPattern {
  pattern_id: string;
  group: string;
  attributes: PatternAttributes;
  examples: PatternExample[];
  group_size: number;
  dominant: boolean;
}

export interface Drift {
  drift_id: string;
  pattern_id: string;
  group: string;
  endpoint_id: string;
  path: string;
  line: number | null;
  differences: { attribute: "framework" | "kind" | "handler_kind" | "middlewares"; expected: string; observed: string; missing: string[]; extra: string[] }[];
  status: "OBSERVED";
  note: string;
}

export interface PatternCatalog {
  version: number;
  basis: "structural attribute equality over production endpoints; strict-majority dominance; no semantic judgement";
  patterns: CatalogPattern[];
  drifts: Drift[];
  groups_without_dominant_pattern: { group: string; size: number; distinct_patterns: number }[];
  limitations: string[];
}

const attrs = (e: Endpoint): PatternAttributes => ({
  framework: e.framework, kind: e.kind, handler_kind: e.handler.kind,
  middlewares: [...e.middlewares].sort(byCodeUnit),
});

export function buildPatternCatalog(endpoints: readonly Endpoint[]): PatternCatalog {
  const prod = endpoints.filter((e) => e.origin === "production" && e.language === "node" && e.status === "CLASSIFIED");
  const groups = new Map<string, Endpoint[]>();
  for (const e of prod) {
    const g = e.registration.path;
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g)!.push(e);
  }
  const patterns: CatalogPattern[] = [], drifts: Drift[] = [], none: PatternCatalog["groups_without_dominant_pattern"] = [];
  for (const group of [...groups.keys()].sort(byCodeUnit)) {
    const members = groups.get(group)!;
    if (members.length < MIN_EXAMPLES) continue;
    const bySig = new Map<string, { a: PatternAttributes; eps: Endpoint[] }>();
    for (const e of members) {
      const a = attrs(e), k = hashJson(a);
      if (!bySig.has(k)) bySig.set(k, { a, eps: [] });
      bySig.get(k)!.eps.push(e);
    }
    const sigs = [...bySig.entries()].sort((x, y) => y[1].eps.length - x[1].eps.length || byCodeUnit(x[0], y[0]));
    const top = sigs[0]!;
    const dominant = top[1].eps.length >= MIN_EXAMPLES && top[1].eps.length * 2 > members.length;
    for (const [k, v] of sigs) {
      if (v.eps.length < MIN_EXAMPLES) continue;
      patterns.push({
        pattern_id: `PAT-${hashJson({ group, k }).slice(0, 16)}`, group, attributes: v.a, group_size: members.length,
        dominant: dominant && k === top[0],
        examples: v.eps.map((e) => ({ endpoint_id: e.endpoint_id, path: e.registration.path, line: e.registration.line, symbol: e.registration.symbol })).sort((a, b) => (a.line ?? 0) - (b.line ?? 0)),
      });
    }
    if (!dominant) { none.push({ group, size: members.length, distinct_patterns: bySig.size }); continue; }
    const patternId = `PAT-${hashJson({ group, k: top[0] }).slice(0, 16)}`;
    for (const [k, v] of sigs) {
      if (k === top[0]) continue;
      for (const e of v.eps) {
        const d: Drift["differences"] = [];
        const a = v.a, t = top[1].a;
        for (const attr of ["framework", "kind", "handler_kind"] as const) if (a[attr] !== t[attr]) d.push({ attribute: attr, expected: t[attr], observed: a[attr], missing: [], extra: [] });
        const missing = t.middlewares.filter((m) => !a.middlewares.includes(m)), extra = a.middlewares.filter((m) => !t.middlewares.includes(m));
        if (missing.length || extra.length) d.push({ attribute: "middlewares", expected: t.middlewares.join(","), observed: a.middlewares.join(","), missing, extra });
        drifts.push({
          drift_id: `DRIFT-${hashJson({ patternId, ep: e.endpoint_id }).slice(0, 16)}`, pattern_id: patternId, group, endpoint_id: e.endpoint_id,
          path: e.registration.path, line: e.registration.line, differences: d, status: "OBSERVED",
          note: "structural difference from the group's dominant pattern; not a finding. The difference may be intentional: intent is not inferred",
        });
      }
    }
  }
  return {
    version: PATTERN_CATALOG_VERSION,
    basis: "structural attribute equality over production endpoints; strict-majority dominance; no semantic judgement",
    patterns: patterns.sort((a, b) => byCodeUnit(a.group, b.group) || byCodeUnit(a.pattern_id, b.pattern_id)),
    drifts: drifts.sort((a, b) => byCodeUnit(a.path, b.path) || (a.line ?? 0) - (b.line ?? 0) || byCodeUnit(a.drift_id, b.drift_id)),
    groups_without_dominant_pattern: none,
    limitations: [
      "Only Node/JS/TS endpoints registered in the same file form a sibling group; C# and C++ patterns need Stage 5 / Stage 5B semantic analysis (NOT_PERFORMED).",
      "Middleware names are compared as written; a renamed or wrapped equivalent appears as a difference.",
      "Groups smaller than 2 produce no pattern; a group without a strict-majority pattern produces no drift.",
    ],
  };
}
