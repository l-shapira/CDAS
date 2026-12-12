import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import { RunStore, DECISION_SCHEMA, TransitionError, checkDecisionLegality } from "@cdas/store";
import { gateItemIds, prepare } from "../src/index.js";
import { binding, reviewInput } from "./fixture.js";
import { mkdirSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { testTempRoot } from "../../store/test/helpers.js";

const TEMP = testTempRoot(import.meta.url);
const T = "2026-01-01T00:00:00.000Z";

describe("findings drive the control-plane gate", () => {
  it("open items reach the human gate, which stays blocked: every decision is refused (Stage 14)", () => {
    mkdirSync(TEMP, { recursive: true });
    const store = new RunStore(mkdtempSync(join(TEMP, "gate-")), fixedClock(T));
    const items = gateItemIds(prepare(reviewInput()));
    expect(items).toHaveLength(7);
    const { run_id: id } = store.createRun({ binding, reviewRoot: ".", mode: "SOURCE_ONLY", maxIterations: 1 });
    let d = store.directive(id);
    while (d.kind === "RUN_PHASE")
      d = store.completePhase(id, { phase: d.phase, iteration: d.iteration, status: "COMPLETED", open_findings: items.length,
        reason: "fixture", started: T, evidence: [], current: binding }).directive;
    expect(d).toMatchObject({ kind: "AWAIT_HUMAN_DECISION", open_findings: 7 });
    expect(d.kind === "AWAIT_HUMAN_DECISION" && d.escalations[0]).toMatch(/REPAIR_BUDGET_EXHAUSTED: 7 open/);
    const decision = { schema: DECISION_SCHEMA, review_id: id, subject_hash: binding.subject_hash, policy_hash: "pol-1",
      time: T, identity: "lead@example.invalid", reason: "fixture" } as const;
    const state = store.state(id);
    // Legality is still computed (for Stage 14), but no decision can be applied.
    expect(() => checkDecisionLegality(state, { ...decision, decision: "APPROVE", findings_considered: items })).toThrow(/cannot APPROVE with open findings/);
    expect(() => checkDecisionLegality(state, { ...decision, decision: "WAIVE", findings_considered: items.slice(1) })).toThrow(/considers 6/);
    expect(() => checkDecisionLegality(state, { ...decision, decision: "WAIVE", findings_considered: items })).not.toThrow();
    for (const d of ["APPROVE", "WAIVE", "REJECT", "REMEDIATE"] as const)
      expect(() => store.decide(id, { ...decision, decision: d, findings_considered: items })).toThrow(TransitionError);
    expect(store.directive(id)).toMatchObject({ kind: "AWAIT_HUMAN_DECISION", open_findings: 7, human_authorization: "NOT_IMPLEMENTED" });
    expect(store.state(id)).toEqual(state);
  });
});
