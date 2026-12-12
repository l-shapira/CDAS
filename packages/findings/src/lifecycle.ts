import { hashJson } from "@cdas/core";
import {
  EVIDENCE_KIND_LEVEL, EVIDENCE_LEVELS, FINDING_SCHEMA, FindingSchema,
  type EvidenceItem, type EvidenceLevel, type Finding, type FindingClass, type FindingState, type Severity,
} from "./schemas.js";

/**
 * Finding lifecycle with promotion guards (doc §0A.1): a finding reaches a state only when the
 * evidence it carries satisfies that state's guard. Evidence level is computed from evidence kinds,
 * never asserted, so an E0/E1 finding cannot masquerade as E3–E5 (doc §0A.13).
 */

export class PromotionError extends Error {
  constructor(readonly finding_id: string, readonly to: FindingState, message: string) {
    super(`PROMOTION_DENIED ${finding_id} → ${to}: ${message}`);
    this.name = "PromotionError";
  }
}

const rank = (l: EvidenceLevel): number => EVIDENCE_LEVELS.indexOf(l);

/** Minimum supporting evidence to call a finding VALIDATED (user decision 2026-10-09). */
export const VALIDATION_THRESHOLD: Record<FindingClass, EvidenceLevel> = { correctness: "E3", security: "E4" };

export function checkEvidenceItem(e: EvidenceItem): void {
  const expected = EVIDENCE_KIND_LEVEL[e.kind];
  if (e.level !== expected) throw new TypeError(`evidence ${e.evidence_id}: kind '${e.kind}' is ${expected}, not ${e.level}`);
}

/** Highest level among supporting evidence; null if there is none. */
export function supportLevel(evidence: readonly EvidenceItem[]): EvidenceLevel | null {
  let best: EvidenceLevel | null = null;
  for (const e of evidence) {
    checkEvidenceItem(e);
    if (e.polarity === "supports" && (best === null || rank(e.level) > rank(best))) best = e.level;
  }
  return best;
}

/** Why `f` may not be in state `to`, or null if the guard holds. */
export function guardFailure(f: Pick<Finding, "class" | "evidence" | "path" | "reproduction">, to: FindingState): string | null {
  const lvl = supportLevel(f.evidence);
  const atLeast = (min: EvidenceLevel) => lvl !== null && rank(lvl) >= rank(min);
  switch (to) {
    case "observed":
      return lvl === null ? "needs at least one supporting evidence item" : null;
    case "suspected":
      return atLeast("E1") ? null : `needs supporting evidence >= E1 (have ${lvl ?? "none"})`;
    case "reachable":
      if (!atLeast("E2")) return `needs semantic/dataflow evidence >= E2 (have ${lvl ?? "none"})`;
      return f.path ? null : "needs a source→sink path object";
    case "exploitable":
      return atLeast("E3") ? null : `needs a deterministic test failure >= E3 (have ${lvl ?? "none"})`;
    case "validated": {
      const min = VALIDATION_THRESHOLD[f.class];
      if (!atLeast(min)) return `${f.class} finding needs >= ${min} to validate (have ${lvl ?? "none"})`;
      return f.reproduction ? null : "needs a recorded reproduction";
    }
    case "disproven":
      return f.evidence.some((e) => e.polarity === "refutes" && rank(e.level) >= rank("E2"))
        ? null : "needs refuting evidence >= E2 (infeasible-path proof or passing deterministic test)";
    case "inconclusive":
      return null;
  }
}

export type NewFinding = Omit<Finding, "schema" | "state" | "disposition" | "evidence_level" | "root_cause_key" | "history" | "severity"> & {
  severity: Finding["severity"];
};

/** Root cause = what is wrong where, independent of which rule/tool reported it (used for dedupe). */
export function rootCauseKey(f: Pick<Finding, "category" | "source" | "sink" | "locations">): string {
  const ep = (e: Finding["source"]) => (e ? { kind: e.kind, name: e.name, at: e.location } : null);
  return hashJson({
    category: f.category, source: ep(f.source), sink: ep(f.sink),
    primary: f.sink || f.source ? null : f.locations[0] ?? null,
  });
}

export function createFinding(n: NewFinding, state: FindingState, reason: string): Finding {
  const level = supportLevel(n.evidence);
  const draft: Finding = {
    ...n, schema: FINDING_SCHEMA, state, disposition: "OPEN",
    evidence_level: level ?? "E0", root_cause_key: rootCauseKey(n),
    history: [{ from: null, to: state, evidence_ids: n.evidence.map((e) => e.evidence_id).sort(), reason }],
  };
  const why = guardFailure(draft, state);
  if (why) throw new PromotionError(n.finding_id, state, why);
  return FindingSchema.parse(draft);
}

/** Move a finding to `to`, optionally adding evidence. Any state may be entered if its guard holds. */
export function transition(f: Finding, to: FindingState, reason: string, add: readonly EvidenceItem[] = []): Finding {
  if (f.disposition !== "OPEN") throw new PromotionError(f.finding_id, to, `finding is ${f.disposition}`);
  if (to === f.state && add.length === 0) throw new PromotionError(f.finding_id, to, "no state change and no new evidence");
  const ids = new Set(f.evidence.map((e) => e.evidence_id));
  for (const e of add) if (ids.has(e.evidence_id)) throw new PromotionError(f.finding_id, to, `duplicate evidence ${e.evidence_id}`);
  const evidence = [...f.evidence, ...add];
  const next: Finding = {
    ...f, evidence, state: to, evidence_level: supportLevel(evidence) ?? "E0",
    history: [...f.history, { from: f.state, to, evidence_ids: add.map((e) => e.evidence_id).sort(), reason }],
  };
  const why = guardFailure(next, to);
  if (why) throw new PromotionError(f.finding_id, to, why);
  return FindingSchema.parse(next);
}

/**
 * Open = blocks PASS. Disproven findings are not open; WAIVED stays visible but is not open.
 * INCONCLUSIVE is open: unresolved is never treated as safe.
 */
export function isOpen(f: Finding): boolean {
  return f.disposition === "OPEN" && f.state !== "disproven";
}

export function openFindingIds(fs: readonly Finding[]): string[] {
  return fs.filter(isOpen).map((f) => f.finding_id).sort();
}

export interface SeverityOverride { rule_id: string; severity: Severity; reason: string }

/** Rule-declared severity, optionally overridden by repo policy with a recorded reason (user decision). */
export function resolveSeverity(rule_id: string, declared: Severity, policy: readonly SeverityOverride[]): Finding["severity"] {
  const hits = policy.filter((o) => o.rule_id === rule_id);
  if (hits.length > 1) throw new Error(`severity policy has ${hits.length} overrides for ${rule_id}`);
  const o = hits[0];
  if (!o) return { value: declared, origin: "rule", reason: null };
  if (!o.reason.trim()) throw new Error(`severity override for ${rule_id} has no reason`);
  return { value: o.severity, origin: "policy", reason: o.reason };
}
