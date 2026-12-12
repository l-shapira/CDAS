import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync, writeFileSync, mkdirSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fixedClock, sha256Hex } from "@cdas/core";
import {
  RunStore, computeBinding, snapshotDeps, readAudit, TransitionError, StoreIntegrityError, DECISION_SCHEMA,
  type CompletePhaseInput, type Directive, type ScopeSpec, type SourceBinding,
} from "../src/index.js";
import { fixtureRepo, git, tempDir, write } from "./helpers.js";

const scope: ScopeSpec = { allow: ["src/"], deny: [], tools: ["read"] };
const bind = (root: string): SourceBinding => computeBinding({
  root, scope, components: { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" },
  tools: [{ name: "git", version: "fixture" }], env: { os: "test" },
});
const T = "2026-01-01T00:00:00.000Z";

function phase(d: Directive, current: SourceBinding, over: Partial<CompletePhaseInput> = {}): CompletePhaseInput {
  if (d.kind !== "RUN_PHASE") throw new Error(`expected RUN_PHASE, got ${d.kind}`);
  return { phase: d.phase, iteration: d.iteration, status: "COMPLETED", open_findings: 0, reason: "ok", started: T, evidence: [], current, ...over };
}

function addEvidence(store: RunStore, id: string, name: string, content: string, deps: Record<string, string>) {
  const p = join(store.evidenceDir(id), name);
  mkdirSync(join(p, ".."), { recursive: true });
  writeFileSync(p, content);
  return { path: name, sha256: sha256Hex(content), deps };
}

const errCode = (f: () => unknown): string => {
  try { f(); } catch (e) { return e instanceof TransitionError ? e.code : (e as Error).name; }
  return "NO_ERROR";
};

/** The scripted lifecycle. Returns the store dir so two runs can be compared byte-for-byte. */
function scripted(repo: string): { storeDir: string; log: string[] } {
  const storeDir = tempDir("store");
  const store = new RunStore(storeDir, fixedClock(T));
  const log: string[] = [];
  const b0 = bind(repo);
  const { run_id: id } = store.createRun({ binding: b0, reviewRoot: repo, mode: "SOURCE_ONLY" });
  let d = store.directive(id);

  // Illegal: skip ahead to DETERMINISTIC.
  log.push(errCode(() => store.completePhase(id, { ...phase(d, b0), phase: "DETERMINISTIC" })));
  // Scope: allowed read and a denied escape, both audited.
  log.push(store.checkAccess(id, "src/a.cs", "read").decision, store.checkAccess(id, "../x", "read").decision);

  d = store.completePhase(id, phase(d, b0)).directive; // DISCOVER
  d = store.completePhase(id, phase(d, b0)).directive; // BASELINE
  const ev = addEvidence(store, id, "static/a.json", '{"rule":"R1","result":"FAIL"}', snapshotDeps(b0, ["file:src/a.cs", "component:rule_set"]));
  d = store.completePhase(id, phase(d, b0, { open_findings: 1, evidence: [ev] })).directive; // DETERMINISTIC
  d = store.completePhase(id, phase(d, b0, { open_findings: 1 })).directive; // ADVERSARIAL
  d = store.completePhase(id, phase(d, b0, { open_findings: 1, reason: "nothing repaired in this run" })).directive; // REPAIR

  // Developer edits the source mid-run: evidence and run binding are now stale → rejected, audited.
  write(repo, { "src/a.cs": "class A { /* fixed */ }" });
  const b1 = bind(repo);
  log.push(errCode(() => store.completePhase(id, phase(d, b1, { open_findings: 0 }))));
  // Tampered evidence is rejected too.
  writeFileSync(join(store.evidenceDir(id), "static/a.json"), "tampered");
  log.push(errCode(() => store.completePhase(id, phase(d, b0, { evidence: [ev] }))));
  // Freshness of this run's receipts against the edited source.
  const fr = store.freshness(id, b1);
  log.push(fr.status, ...fr.stale);

  // Re-review on the new subject: a fresh run that walks the whole lifecycle.
  const { run_id: id2 } = store.createRun({ binding: b1, reviewRoot: repo, mode: "SOURCE_ONLY" });
  d = store.directive(id2);
  while (d.kind === "RUN_PHASE") d = store.completePhase(id2, phase(d, b1)).directive;
  log.push(d.kind);
  log.push(errCode(() => store.decide(id2, {
    schema: DECISION_SCHEMA, review_id: id2, subject_hash: b0.subject_hash, findings_considered: [],
    policy_hash: "p1", time: T, identity: "lead@example", decision: "APPROVE", reason: "stale approval attempt",
  })));
  log.push(errCode(() => store.decide(id2, {
    schema: DECISION_SCHEMA, review_id: id2, subject_hash: b1.subject_hash, findings_considered: [],
    policy_hash: "p1", time: T, identity: "lead@example", decision: "APPROVE", reason: "all gates green",
  })));
  d = store.directive(id2);
  log.push(d.kind);
  log.push(errCode(() => store.completePhase(id2, { ...phase({ kind: "RUN_PHASE", run_id: id2, phase: "DISCOVER", iteration: 1, mode: "SOURCE_ONLY" }, b1) })));
  return { storeDir, log };
}

function snapshotDir(dir: string): Record<string, string> {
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

describe("Stage 1 exit: scripted lifecycle", () => {
  it("enforces order, staleness, scope, human gate; every refusal is audited", () => {
    const repo = fixtureRepo({ "src/a.cs": "class A {}", "src/b.cs": "class B {}" });
    const { storeDir, log } = scripted(repo);
    expect(log).toEqual([
      "WRONG_PHASE",
      "ALLOW", "DENY",
      "STALE_SUBJECT",
      "INVALID_INPUT",
      "STALE", // every receipt of run 1 depended on the whole subject or on src/a.cs
      "R-000001-001-DISCOVER-i1", "R-000001-002-BASELINE-i1", "R-000001-003-DETERMINISTIC-i1",
      "R-000001-004-ADVERSARIAL-i1", "R-000001-005-REPAIR-i1",
      "AWAIT_HUMAN_DECISION",
      "HUMAN_AUTHORIZATION_NOT_IMPLEMENTED", // refused before the (stale) content is even read
      "HUMAN_AUTHORIZATION_NOT_IMPLEMENTED", // a well-formed approval with an identity string is refused too
      "AWAIT_HUMAN_DECISION",
      "HUMAN_GATE_REQUIRED", // nor can a phase result move the run past the gate
    ]);
    const store = new RunStore(storeDir, fixedClock(T));
    const kinds = readAudit(join(storeDir, "runs", "R-000001", "audit.jsonl")).map((e) => e.kind);
    expect(kinds.filter((k) => k === "REJECTED")).toHaveLength(3);
    expect(kinds.filter((k) => k === "SCOPE_DECISION")).toHaveLength(2);
    expect(store.state("R-000001").phase).toBe("RETEST");
    expect(store.state("R-000002")).toMatchObject({ phase: "HUMAN_GATE", terminal: null });
    expect(store.listRuns().map((r) => r.run_id)).toEqual(["R-000001", "R-000002"]);
  });

  it("PARTIALLY_STALE when only some evidence dependencies change", () => {
    const repo = fixtureRepo({ "src/a.cs": "a", "src/b.cs": "b" });
    const store = new RunStore(tempDir("store"), fixedClock(T));
    const b0 = bind(repo);
    const { run_id: id } = store.createRun({ binding: b0, reviewRoot: repo, mode: "SOURCE_ONLY" });
    let d = store.directive(id);
    d = store.completePhase(id, phase(d, b0, { deps: ["file:src/a.cs"] })).directive;
    store.completePhase(id, phase(d, b0, { deps: ["file:src/b.cs"] }));
    write(repo, { "src/b.cs": "b2" });
    const fr = store.freshness(id, bind(repo));
    expect([fr.status, fr.stale]).toEqual(["PARTIALLY_STALE", ["R-000001-002-BASELINE-i1"]]);
  });

  it("detects a hand-edited state projection", () => {
    const repo = fixtureRepo({ "src/a.cs": "a" });
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T));
    const { run_id: id } = store.createRun({ binding: bind(repo), reviewRoot: repo, mode: "SOURCE_ONLY" });
    const p = join(storeDir, "runs", id, "state.json");
    writeFileSync(p, readFileSync(p, "utf8").replace('"phase":"DISCOVER"', '"phase":"COVERAGE"'));
    expect(() => store.state(id)).toThrow(StoreIntegrityError);
  });

  it("is deterministic: two scripted runs produce byte-identical stores", () => {
    const repo = fixtureRepo({ "src/a.cs": "class A {}", "src/b.cs": "class B {}" });
    const a = scripted(repo);
    git(repo, "checkout", "--", "."); // restore the subject so run 2 reviews identical bytes at the same root
    const b = scripted(repo);
    expect(a.log).toEqual(b.log);
    expect(snapshotDir(b.storeDir)).toEqual(snapshotDir(a.storeDir));
  });
});
