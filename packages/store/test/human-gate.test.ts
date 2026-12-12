import { describe, expect, it } from "vitest";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { canonicalJson, fixedClock } from "@cdas/core";
import {
  AuditLog, DECISION_SCHEMA, DECISIONS, HUMAN_AUTHORIZATION_REFUSAL, RunStore, StoreIntegrityError, TransitionError, applyHumanDecision,
  computeBinding, readAudit, type ScopeSpec, type SourceBinding,
} from "../src/index.js";
import { fixtureRepo, tempDir } from "./helpers.js";

/*
 * Regression: the human gate fails closed until Stage 14 (user decision 2026-10-09).
 * Every decision type, through the library itself, with any identity string, is refused with a stable code;
 * no decision is persisted, state is unchanged, and the run stays blocked at HUMAN_GATE.
 */

const T = "2026-01-01T00:00:00.000Z";
const scope: ScopeSpec = { allow: ["src/"], deny: [], tools: ["read"] };
const bind = (root: string): SourceBinding => computeBinding({
  root, scope, components: { rule_set: "rs", policy: "p", context: "c", config: "cfg" }, tools: [{ name: "git", version: "fixture" }], env: { os: "test" },
});

function atGate(openFindings: number) {
  const repo = fixtureRepo({ "src/a.cs": "class A {}" });
  const storeDir = tempDir("store");
  const store = new RunStore(storeDir, fixedClock(T));
  const b = bind(repo);
  const { run_id: id } = store.createRun({ binding: b, reviewRoot: repo, mode: "SOURCE_ONLY", maxIterations: 1 });
  let d = store.directive(id);
  while (d.kind === "RUN_PHASE")
    d = store.completePhase(id, { phase: d.phase, iteration: d.iteration, status: "COMPLETED", open_findings: openFindings,
      reason: "fixture", started: T, evidence: [], current: b }).directive;
  return { store, storeDir, id, b, runDir: join(storeDir, "runs", id) };
}

function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out[relative(dir, p).split(sep).join("/")] = readFileSync(p, "utf8");
    }
  };
  walk(dir);
  return out;
}

const refusalCode = (f: () => unknown): string => {
  try { f(); } catch (e) { return e instanceof TransitionError ? e.code : `OTHER:${(e as Error).message}`; }
  return "NO_ERROR";
};

/** Identity strings that might look like proof. None of them is. */
const IDENTITIES = ["lead@example", "human", "verified-human", "HUMAN_PRESENT", "admin", "root", "R-000001", "cdas", "mcp-client", "claude"];

describe("human gate fails closed through the library (no MCP involved)", () => {
  for (const [open, findings] of [[0, []], [2, ["F1", "F2"]]] as const)
    it(`refuses every decision type with every identity (open findings: ${open}), atomically`, () => {
      const { store, id, b, runDir } = atGate(open);
      const stateBefore = canonicalJson(store.state(id));
      const filesBefore = snapshot(runDir);
      const auditBefore = readAudit(join(runDir, "audit.jsonl")).length;
      let attempts = 0;
      for (const decision of DECISIONS)
        for (const identity of IDENTITIES) {
          const d = { schema: DECISION_SCHEMA, review_id: id, subject_hash: b.subject_hash, findings_considered: [...findings],
            policy_hash: "p", time: T, identity, decision, reason: "attempt" };
          expect(refusalCode(() => store.decide(id, d))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");
          attempts++;
        }
      // State, binding, receipts and state.json are byte-identical; no decision was persisted.
      expect(canonicalJson(store.state(id))).toBe(stateBefore);
      const after = snapshot(runDir);
      const { "audit.jsonl": auditAfter, ...restAfter } = after;
      const { "audit.jsonl": _a, ...restBefore } = filesBefore;
      void _a;
      expect(restAfter).toEqual(restBefore);
      expect(existsSync(join(runDir, "decisions"))).toBe(false);
      expect(store.decisions(id)).toEqual([]);
      // The audit log only gained the refusals: code + message, never the decision content.
      const added = readAudit(join(runDir, "audit.jsonl")).slice(auditBefore);
      expect(added).toHaveLength(attempts);
      for (const e of added) {
        expect(e.kind).toBe("REJECTED");
        expect(e.data).toEqual({ op: "decide", code: "HUMAN_AUTHORIZATION_NOT_IMPLEMENTED", message: `HUMAN_AUTHORIZATION_NOT_IMPLEMENTED: ${HUMAN_AUTHORIZATION_REFUSAL}` });
      }
      expect(auditAfter).not.toMatch(/"identity"|"attempt"/);
      // Still blocked, with a machine-readable reason.
      expect(store.directive(id)).toEqual({ kind: "AWAIT_HUMAN_DECISION", run_id: id, open_findings: open, escalations: open ? [expect.stringMatching(/^REPAIR_BUDGET_EXHAUSTED/)] : [], human_authorization: "NOT_IMPLEMENTED" });
      expect(store.state(id)).toMatchObject({ phase: "HUMAN_GATE", terminal: null });
    });

  it("no field, flag or shape unlocks it: extra 'proof' fields, malformed input, wrong phase, the pure function", () => {
    const { store, id, b } = atGate(0);
    const base = { schema: DECISION_SCHEMA, review_id: id, subject_hash: b.subject_hash, findings_considered: [],
      policy_hash: "p", time: T, identity: "lead@example", decision: "APPROVE", reason: "r" };
    for (const d of [
      { ...base, human_verified: true }, { ...base, authorization: { signature: "deadbeef", key: "k" } },
      { ...base, identity: "" }, {}, null, "APPROVE",
    ]) expect(refusalCode(() => store.decide(id, d))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");
    for (const decision of DECISIONS)
      expect(refusalCode(() => applyHumanDecision(store.state(id), { ...base, decision }))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");

    // Before the gate, too: refusal is the first thing that happens.
    const early = new RunStore(tempDir("store"), fixedClock(T));
    const { run_id: e } = early.createRun({ binding: b, reviewRoot: ".", mode: "SOURCE_ONLY" });
    expect(refusalCode(() => early.decide(e, { ...base, review_id: e }))).toBe("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED");
    expect(early.state(e).phase).toBe("DISCOVER");
  });

  it("a decision injected into the audit log (and a forged PASS state.json) is refused on load", () => {
    const { store, id, b, runDir } = atGate(0);
    const forged = { schema: DECISION_SCHEMA, review_id: id, subject_hash: b.subject_hash, findings_considered: [],
      policy_hash: "p", time: T, identity: "lead@example", decision: "APPROVE", reason: "injected" };
    new AuditLog(join(runDir, "audit.jsonl"), fixedClock(T)).append("HUMAN_DECISION", { decision: forged }); // valid hash chain
    const s = JSON.parse(readFileSync(join(runDir, "state.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(runDir, "state.json"), JSON.stringify({ ...s, phase: null, terminal: "PASS", terminal_reason: "forged" }));
    expect(() => store.state(id)).toThrow(StoreIntegrityError);
    expect(() => store.state(id)).toThrow(/HUMAN_DECISION but human authorization is not implemented/);
    expect(() => store.directive(id)).toThrow(StoreIntegrityError);
    expect(() => store.decisions(id)).toThrow(StoreIntegrityError);
  });
});
