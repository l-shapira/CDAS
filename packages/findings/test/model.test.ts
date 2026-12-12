import { describe, expect, it } from "vitest";
import {
  createFinding, transition, guardFailure, supportLevel, isOpen, openFindingIds, resolveSeverity, PromotionError,
  computeDelta, deltaStatus, completeness, detectConflicts, resolveConflict, waiveFinding,
  buildGraph, normalizeGraph, dedupe, GraphError, ABSENT,
} from "../src/index.js";
import { base, ev, loc, SUBJ, PROVIDER } from "./fixture.js";

const denied = (f: () => unknown): string => {
  try { f(); } catch (e) { if (e instanceof PromotionError) return e.message; throw e; }
  throw new Error("expected PROMOTION_DENIED");
};

describe("promotion guards (doc §0A.1, §0A.13)", () => {
  it("evidence level is computed from kind; a mismatched level is rejected (no masquerading)", () => {
    expect(supportLevel([ev("a", "static"), ev("b", "runtime"), ev("c", "poc", "refutes")])).toBe("E4");
    expect(() => supportLevel([{ ...ev("x", "static"), level: "E5" }])).toThrow(/kind 'static' is E1, not E5/);
  });

  it("each state requires its evidence", () => {
    const f = createFinding(base("F1"), "suspected", "obs");
    expect(f.evidence_level).toBe("E1");
    expect(denied(() => transition(f, "reachable", "x", [ev("d", "dataflow")]))).toMatch(/path object/);
    expect(denied(() => transition(f, "exploitable", "x"))).toMatch(/>= E3/);
    const path = { path_id: "P1", steps: [
      { role: "source" as const, location: loc("a.cs", 1), note: "" }, { role: "sink" as const, location: loc("b.cs", 2), note: "" }] };
    const r = transition({ ...f, path }, "reachable", "dataflow proven", [ev("d", "dataflow")]);
    expect([r.state, r.evidence_level]).toEqual(["reachable", "E2"]);
    expect(r.history.map((h) => `${h.from}->${h.to}`)).toEqual(["null->suspected", "suspected->reachable"]);
  });

  it("validation thresholds: correctness E3, security E4; reproduction required", () => {
    const repro = { input: {}, actual: "500", receipt_id: null };
    const c = createFinding(base("C1", { reproduction: repro }), "suspected", "x");
    expect(transition(c, "validated", "test fails", [ev("t", "test")]).state).toBe("validated");
    const s = createFinding(base("S1", { class: "security", reproduction: repro }), "suspected", "x");
    expect(denied(() => transition(s, "validated", "test only", [ev("t", "test")]))).toMatch(/security finding needs >= E4 to validate \(have E3\)/);
    expect(transition(s, "validated", "runtime repro", [ev("rt", "runtime")]).evidence_level).toBe("E4");
    const noRepro = createFinding(base("C2"), "suspected", "x");
    expect(denied(() => transition(noRepro, "validated", "x", [ev("t", "test")]))).toMatch(/reproduction/);
  });

  it("disproven needs refuting evidence >= E2; inconclusive stays open", () => {
    const f = createFinding(base("F2"), "suspected", "x");
    expect(denied(() => transition(f, "disproven", "x", [ev("r", "static", "refutes")]))).toMatch(/refuting evidence >= E2/);
    const d = transition(f, "disproven", "infeasible", [ev("r", "dataflow", "refutes")]);
    expect(isOpen(d)).toBe(false);
    expect(isOpen(transition(f, "inconclusive", "CodeQL timed out"))).toBe(true);
    expect(guardFailure({ class: "correctness", evidence: [], path: null, reproduction: null }, "observed")).toMatch(/at least one/);
  });

  it("closed/waived dispositions; waived stays a finding and is not PASS", () => {
    const f = createFinding(base("F3"), "suspected", "x");
    const w = waiveFinding(f);
    expect([w.disposition, w.state, isOpen(w)]).toEqual(["WAIVED", "suspected", false]);
    expect(denied(() => transition(w, "validated", "x"))).toMatch(/WAIVED/);
    expect(openFindingIds([f, w])).toEqual(["F3"]);
  });

  it("severity: rule-declared, or policy override with a reason", () => {
    expect(resolveSeverity("R1", "high", [])).toEqual({ value: "high", origin: "rule", reason: null });
    expect(resolveSeverity("R1", "high", [{ rule_id: "R1", severity: "low", reason: "test-only code" }]).origin).toBe("policy");
    expect(() => resolveSeverity("R1", "high", [{ rule_id: "R1", severity: "low", reason: " " }])).toThrow(/no reason/);
    expect(() => resolveSeverity("R1", "high", [{ rule_id: "R1", severity: "low", reason: "a" }, { rule_id: "R1", severity: "info", reason: "b" }])).toThrow(/2 overrides/);
  });
});

describe("delta, completeness, reconciliation", () => {
  it("delta distinguishes missing from null and reports pointers", () => {
    const d = computeDelta({ status: 400, body: { error: "amount" } }, { status: 500, body: { error: null }, extra: 1 });
    expect(d.differences.map((x) => x.pointer)).toEqual(["/body/error", "/extra", "/status"]);
    expect(d.differences[1]!.expected).toEqual(ABSENT);
    expect(deltaStatus(computeDelta({ a: null }, {}))).toBe("FAIL");
    expect(deltaStatus(computeDelta([1, { b: 2 }], [1, { b: 2 }]))).toBe("PASS");
  });

  it("completeness gate: missing / extra / duplicates", () => {
    const r = completeness(["GET /a", "POST /b", "post /c"], ["get /a", "GET /A", "DELETE /d"], (s) => s.toUpperCase());
    expect(r).toEqual({ complete: false, required: 3, actual: 3, missing: ["POST /B", "POST /C"], extra: ["DELETE /D"], duplicate_required: [], duplicate_actual: ["GET /A"] });
    expect(completeness(["x"], ["x"]).complete).toBe(true);
  });

  it("conflicts need a probe bound to the subject with evidence", () => {
    const key = "9".repeat(64);
    const [c] = detectConflicts([
      { provider: "b-tool", status: "PASS", finding_id: null, root_cause_key: key },
      { provider: "a-tool", status: "FAIL", finding_id: "F1", root_cause_key: key },
      { provider: "x", status: "FAIL", finding_id: "F9", root_cause_key: "8".repeat(64) },
    ]);
    expect(c!.claims.map((x) => x.provider)).toEqual(["a-tool", "b-tool"]);
    const probe = { action_id: "P-1", goal: "g", tool: "t", tool_version: "1", parameters: {}, expected_outcome: "4xx",
      validation_strategy: ["status"], result: "FAIL" as const, delta: null, evidence_refs: ["E-1"], subject_hash: SUBJ };
    expect(() => resolveConflict(c!, { ...probe, evidence_refs: [] }, SUBJ)).toThrow(/no evidence/);
    expect(() => resolveConflict(c!, probe, "7".repeat(64))).toThrow(/different subject/);
    expect(resolveConflict(c!, probe, SUBJ)).toMatchObject({ status: "RESOLVED", resolution: "FAIL", probe_action_id: "P-1" });
  });
});

describe("evidence graph + dedupe", () => {
  it("dedupes by root cause regardless of rule/provider; canonical = lowest id; nothing deleted", () => {
    const a = createFinding(base("F-B", { rule_id: "R1" }), "suspected", "x");
    const b = createFinding(base("F-A", { rule_id: "R2", providers: [{ tool: "semgrep", version: "1" }] }), "suspected", "x");
    const c = createFinding(base("F-C", { category: "other" }), "suspected", "x");
    const d = dedupe([a, b, c]);
    expect(d.edges).toEqual([{ from: "F-B", to: "F-A", type: "dedupes" }]);
    const g = buildGraph([a, b, c]);
    expect(g.nodes.filter((n) => n.type === "finding").map((n) => n.id)).toEqual(["F-A", "F-B", "F-C"]);
  });

  it("rejects dangling edges, duplicates and cycles", () => {
    const n = (id: string) => ({ id, type: "finding" as const });
    expect(() => normalizeGraph({ nodes: [n("a")], edges: [{ from: "a", to: "b", type: "enables" }] })).toThrow(GraphError);
    expect(() => normalizeGraph({ nodes: [n("a"), n("a")], edges: [] })).toThrow(/duplicate node/);
    expect(() => normalizeGraph({ nodes: [n("a"), n("b")], edges: [{ from: "a", to: "b", type: "enables" }, { from: "b", to: "a", type: "enables" }] })).toThrow(/cycle/);
    void PROVIDER;
  });
});
