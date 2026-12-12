import { describe, expect, it } from "vitest";
import {
  applyHumanDecision, applyPhaseResult, checkDecisionLegality, initialState, nextDirective, TransitionError,
  DECISION_SCHEMA, type HumanDecision, type Phase, type PhaseResult, type RunState,
} from "../src/index.js";

const SUBJ = "a".repeat(64);
const RCPT = "b".repeat(64);
const start = (max = 3): RunState =>
  initialState({ run_id: "R-000001", mode: "SOURCE_ONLY", subject_hash: SUBJ, binding_hash: "c".repeat(64), max_iterations: max });
const res = (s: RunState, over: Partial<PhaseResult> = {}): PhaseResult => ({
  phase: s.phase as Phase, iteration: s.iteration, status: "COMPLETED", open_findings: 0,
  subject_hash: SUBJ, receipt_hash: RCPT, reason: "ok", ...over,
});
const decision = (s: RunState, d: HumanDecision["decision"], findings: string[] = []): HumanDecision => ({
  schema: DECISION_SCHEMA, review_id: s.run_id, subject_hash: SUBJ, findings_considered: findings,
  policy_hash: "p", time: "2026-01-01T00:00:00.000Z", identity: "reviewer@example", decision: d, reason: "r",
});
const code = (f: () => unknown): string => {
  try { f(); } catch (e) { return (e as TransitionError).code; }
  return "NO_ERROR";
};
/** Advance through phases with the given open-findings counts until reaching `until`. */
function runTo(s: RunState, until: Phase, findings: Partial<Record<Phase, number>> = {}): RunState {
  while (s.phase !== until) s = applyPhaseResult(s, res(s, { open_findings: findings[s.phase!] ?? 0 }));
  return s;
}

describe("state machine (doc §2.1)", () => {
  it("visits every mandatory phase in order, then stays blocked at the human gate", () => {
    let s = start();
    const seen: string[] = [];
    while (s.phase !== "HUMAN_GATE") { seen.push(s.phase!); s = applyPhaseResult(s, res(s)); }
    expect(seen).toEqual(["DISCOVER", "BASELINE", "DETERMINISTIC", "ADVERSARIAL", "REPAIR", "RETEST", "COVERAGE"]);
    expect(nextDirective(s)).toEqual({ kind: "AWAIT_HUMAN_DECISION", run_id: "R-000001", open_findings: 0, escalations: [], human_authorization: "NOT_IMPLEMENTED" });
    expect(code(() => checkDecisionLegality(s, decision(s, "APPROVE")))).toBe("NO_ERROR");
    expect(code(() => applyHumanDecision(s, decision(s, "APPROVE")))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");
  });

  it("rejects skipping, wrong iteration, stale subject, bad receipt, and HUMAN_GATE via phase result", () => {
    const s = start();
    expect(code(() => applyPhaseResult(s, res(s, { phase: "DETERMINISTIC" })))).toBe("WRONG_PHASE");
    expect(code(() => applyPhaseResult(s, res(s, { iteration: 2 })))).toBe("WRONG_ITERATION");
    expect(code(() => applyPhaseResult(s, res(s, { subject_hash: "d".repeat(64) })))).toBe("STALE_SUBJECT");
    expect(code(() => applyPhaseResult(s, res(s, { receipt_hash: "claimed-performed" })))).toBe("INVALID_INPUT");
    const gate = runTo(start(), "HUMAN_GATE");
    expect(code(() => applyPhaseResult(gate, res(gate, { phase: "HUMAN_GATE" })))).toBe("HUMAN_GATE_REQUIRED");
    expect(code(() => checkDecisionLegality(s, decision(s, "APPROVE")))).toBe("NOT_AT_HUMAN_GATE");
  });

  it("terminal states are final", () => {
    const s = applyPhaseResult(start(), res(start(), { status: "ERROR", reason: "boom" }));
    expect(s.terminal).toBe("INCOMPLETE");
    expect(s.terminal_reason).toContain("boom");
    expect(code(() => applyPhaseResult(s, res(s, { phase: "BASELINE" })))).toBe("TERMINAL");
  });

  it("loops REPAIR→RETEST while findings remain, bounded by max_iterations", () => {
    let s = runTo(start(3), "RETEST", { DETERMINISTIC: 2 });
    s = applyPhaseResult(s, res(s, { open_findings: 2 }));
    expect([s.phase, s.iteration]).toEqual(["REPAIR", 2]);
    s = runTo(s, "RETEST");
    s = applyPhaseResult(s, res(s, { open_findings: 0 }));
    expect([s.phase, s.iteration]).toEqual(["COVERAGE", 2]);
  });

  it("budget exhaustion escalates loudly to the human gate; APPROVE illegal; decisions refused", () => {
    let s = start(2);
    s = runTo(s, "RETEST");
    s = applyPhaseResult(s, res(s, { open_findings: 1 }));
    s = runTo(s, "RETEST");
    s = applyPhaseResult(s, res(s, { open_findings: 1 }));
    expect(s.phase).toBe("COVERAGE");
    expect(s.escalations).toEqual(["REPAIR_BUDGET_EXHAUSTED: 1 open finding(s) after 2 iteration(s)"]);
    s = applyPhaseResult(s, res(s, { open_findings: 1 }));
    const d = nextDirective(s);
    expect(d.kind === "AWAIT_HUMAN_DECISION" && d.escalations.length).toBe(1);
    expect(code(() => checkDecisionLegality(s, decision(s, "APPROVE", ["F1"])))).toBe("ILLEGAL_DECISION");
    expect(code(() => checkDecisionLegality(s, decision(s, "REMEDIATE", ["F1"])))).toBe("ILLEGAL_DECISION");
    expect(code(() => checkDecisionLegality(s, decision(s, "WAIVE", [])))).toBe("ILLEGAL_DECISION");
    expect(code(() => checkDecisionLegality(s, decision(s, "WAIVE", ["F1"])))).toBe("NO_ERROR");
    expect(code(() => applyHumanDecision(s, decision(s, "WAIVE", ["F1"])))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");
  });

  it("REMEDIATE and REJECT are legal at the gate but refused without human authorization", () => {
    const g = runTo(start(3), "HUMAN_GATE");
    for (const d of ["REMEDIATE", "REJECT"] as const) {
      expect(code(() => checkDecisionLegality(g, decision(g, d)))).toBe("NO_ERROR");
      expect(code(() => applyHumanDecision(g, decision(g, d)))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");
    }
  });

  it("INSUFFICIENT coverage ends INCOMPLETE with a reason", () => {
    const c = runTo(start(), "COVERAGE");
    const s = applyPhaseResult(c, res(c, { status: "INSUFFICIENT", reason: "endpoints untested" }));
    expect([s.terminal, s.terminal_reason]).toEqual(["INCOMPLETE", "COVERAGE insufficient: endpoints untested"]);
  });
});
