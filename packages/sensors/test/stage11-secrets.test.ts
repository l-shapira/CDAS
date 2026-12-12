/**
 * Gate B secret findings (user directive 2026-10-22, "Gate B Secret Findings, Review Semantics, and Reference Evidence", section 2.6).
 * Gitleaks reports candidates: a completed, source-bound scan with findings FAILs Gate B (a finding outcome) and the review stays
 * READY_FOR_REVIEW; only blockOnSecretFindings makes findings block (CALLER_POLICY). A scan that did not complete or is not bound to the
 * reviewed source is NOT_PERFORMED, never PASS. A raw secret value in CDAS's own output is an evidence-handling failure (EVIDENCE_INTEGRITY),
 * and the value never appears in findings, receipts, summaries or diagnostics.
 */
import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import type { Stage11Review } from "../src/stage11-review.js";
import { stage11ReceiptFor } from "../src/stage11-receipt.js";
import { evaluateGateB, evaluateStage11Gates, normalizePolicyConfig, type Stage11EvaluationContext } from "../src/stage11-gates.js";
import { parseGitleaksOutput } from "../src/supply-gitleaks.js";
import { NPM, T0, TRIVY_OK, harness, review, tree } from "./stage11-harness.js";
import { completedInventory } from "./stage11-inventory-fixture.js";
import { syntheticCleanAdvisory } from "./advisory-helpers.js";

const RAW = "ghp_rawLeakedTokenValue0123456789abcdef";
const candidate = (file: string, line: number, rule = "github-pat") => ({ ruleId: rule, description: "GitHub PAT", file, startLine: line, endLine: line,
  redactedSecret: "[REDACTED:0a1b2c3d]", redactedMatch: "PAT=[REDACTED:0a1b2c3d]", isConfirmed: false, secret: "[REDACTED:0a1b2c3d]", status: "CANDIDATE_SECRET" as const, candidate: true });
const gitleaksReport = (findings: Array<{ file: string; line: number; secret: string }>) =>
  JSON.stringify(findings.map((f) => ({ RuleID: "github-pat", Description: "GitHub PAT", File: `/work/${f.file}`, StartLine: f.line, EndLine: f.line, Secret: f.secret, Match: `GITHUB_PAT=${f.secret}` })));

const ctx = async (extra: Partial<Stage11EvaluationContext> = {}): Promise<Stage11EvaluationContext> => ({ declaredManifests: [], inventoriedManifests: [], nativeConfigFiles: [],
  gitleaksFindings: [], isGitleaksCompleted: true, isSecretScanScoped: true, dependencyRecords: [], isVulnerabilityScanCompleted: true, isEvidenceCurrent: true,
  advisoryCheckResult: await syntheticCleanAdvisory(), analysisInventory: completedInventory(), ...extra });
const withFindings = (n: number) => completedInventory({ "cdas.secrets.gitleaks": { status: "FAIL", findings_total: n } });
const gateOf = (r: { gateResults: { gate: string }[] }, g: string) => r.gateResults.find((x) => x.gate === g)! as ReturnType<typeof evaluateGateB>;
const reviewGate = (r: Stage11Review, g: string) => r.evaluation.gateResults.find((x) => x.gate === g)!;
const run = (r: Stage11Review, t: string) => r.runs.find((x) => x.tool === t)!;
const entry = (r: Stage11Review, id: string) => r.analyses.find((e) => e.analysis_id === id)!;
const receipt = (r: Stage11Review) => stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));

describe("Gate B: candidate findings are review findings, not readiness decisions", () => {
  it("one candidate: Gate B FAIL with the finding as CANDIDATE_SECRET (rule, location, status; no value); the review READY_FOR_REVIEW; Gate F not failed", async () => {
    const r = evaluateStage11Gates(await ctx({ gitleaksFindings: [candidate("config/app.env", 3)], analysisInventory: withFindings(1) }));
    expect(gateOf(r, "GateB_Secrets")).toEqual({ gate: "GateB_Secrets", status: "FAIL", isReady: true, blockers: [], gaps: [],
      limitations: ["CANDIDATE_SECRET finding in config/app.env:3 [Rule: github-pat], reported for review (not blocking: blockOnSecretFindings is not set; value redacted)"],
      summary: "Secret scan completed: 1 secret finding(s) reported for review (1 candidate, 0 confirmed; values redacted; not blocking: blockOnSecretFindings is not set)" });
    expect(r).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
    // A finding-driven gate FAIL is not an integrity failure: Gate F passes with no readiness failures.
    expect(gateOf(r, "GateF_FinalReadiness")).toMatchObject({ status: "PASS", isReady: true, blockers: [], readinessFailures: [] });
  });

  it("several candidates: the same gate and readiness semantics, each finding listed", async () => {
    const r = evaluateStage11Gates(await ctx({ gitleaksFindings: [candidate("a.env", 1), candidate("b/c.ts", 7, "generic-api-key")], analysisInventory: withFindings(2) }));
    expect(gateOf(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true, blockers: [],
      summary: "Secret scan completed: 2 secret finding(s) reported for review (2 candidate, 0 confirmed; values redacted; not blocking: blockOnSecretFindings is not set)" });
    expect(gateOf(r, "GateB_Secrets").limitations).toEqual([
      "CANDIDATE_SECRET finding in a.env:1 [Rule: github-pat], reported for review (not blocking: blockOnSecretFindings is not set; value redacted)",
      "CANDIDATE_SECRET finding in b/c.ts:7 [Rule: generic-api-key], reported for review (not blocking: blockOnSecretFindings is not set; value redacted)"]);
    expect(r).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
  });

  it("blockOnSecretFindings: candidates make the review NOT_READY through CALLER_POLICY only; the gitleaks analysis outcome is not rewritten", async () => {
    const inv = withFindings(1);
    const r = evaluateStage11Gates(await ctx({ gitleaksFindings: [candidate("config/app.env", 3)], analysisInventory: inv, policy: { blockOnSecretFindings: true } }));
    expect(gateOf(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED",
      blockers: ["CANDIDATE_SECRET finding in config/app.env:3 [Rule: github-pat] blocks readiness (blockOnSecretFindings; scan completed; value redacted)"] });
    expect(r).toMatchObject({ isReady: false, status: "NOT_READY", reason: "POLICY_BLOCKER_ENFORCED", readiness: { determined_by: ["CALLER_POLICY"] } });
    expect(inv.find((e) => e.analysis_id === "cdas.secrets.gitleaks")).toMatchObject({ status: "FAIL", completed: true });
  });

  it("a candidate is never represented as confirmed: the parser marks every Gitleaks result a candidate, and inconsistent flags stay a candidate", () => {
    const p = parseGitleaksOutput(gitleaksReport([{ file: "x.env", line: 1, secret: RAW }]));
    expect(p.findings.map((f) => [f.status, f.isConfirmed, f.candidate])).toEqual([["CANDIDATE_SECRET", false, true]]);
    const mixed = { ...candidate("x.env", 1), isConfirmed: true };
    expect(evaluateGateB({ declaredManifests: [], inventoriedManifests: [], gitleaksFindings: [mixed] }).limitations).toEqual([
      "CANDIDATE_SECRET finding in x.env:1 [Rule: github-pat], reported for review (not blocking: blockOnSecretFindings is not set; value redacted)"]);
    const confirmed = { ...candidate("x.env", 1), isConfirmed: true, status: "CONFIRMED_SECRET" as const, candidate: false };
    expect(evaluateGateB({ declaredManifests: [], inventoriedManifests: [], gitleaksFindings: [confirmed] }).summary).toMatch(/\(0 candidate, 1 confirmed;/);
  });

  it("a validated, source-bound scan with zero findings is PASS, and PASS claims only the validated scope", async () => {
    const r = evaluateStage11Gates(await ctx());
    expect(gateOf(r, "GateB_Secrets")).toEqual({ gate: "GateB_Secrets", status: "PASS", isReady: true, blockers: [], gaps: [], limitations: [],
      summary: "Secret scan completed: no candidate secrets detected within the validated scan scope (not proof that the repository contains no secrets)" });
  });

  it("a failed, incomplete or source-mismatched scan is NOT_PERFORMED (never PASS, findings or not) and does not block the review", async () => {
    const base = { declaredManifests: [], inventoriedManifests: [], expectedTargetRevision: "rev-reviewed" };
    const cases: [Partial<Stage11EvaluationContext>, string][] = [
      [{ isGitleaksCompleted: false, secretScanReason: "ERROR NONZERO_EXIT: gitleaks exited 1" }, "Secret scan was not performed or its scope was incomplete (ERROR NONZERO_EXIT: gitleaks exited 1)"],
      [{ isSecretScanScoped: false }, "Secret scan was not performed or its scope was incomplete"],
      [{ isEvidenceCurrent: false }, "The source changed after the secret scan (SOURCE_BINDING_MISMATCH)"],
      [{ executionRecords: [{ toolId: "cdas.supply_chain.gitleaks", targetRevision: "rev-other" }] as never }, "The secret scan execution record is bound to source rev-other, not the reviewed source (SOURCE_BINDING_MISMATCH)"],
    ];
    for (const [over, gap] of cases)
      for (const findings of [[], [candidate("a.env", 1)]]) {
        const res = evaluateGateB({ ...base, ...over, gitleaksFindings: findings });
        expect(res).toEqual({ gate: "GateB_Secrets", status: "NOT_PERFORMED", isReady: true, blockers: [], limitations: [],
          gaps: [`${gap}: no secret conclusion is drawn for the reviewed tree`],
          summary: "Secret detection NOT_PERFORMED: secret conclusions are unavailable (not clean); independent analyses continue" });
      }
  });

  it("an unredacted value in the review evidence is an evidence-handling failure (EVIDENCE_INTEGRITY), even with a policy block beside it", async () => {
    const leaked = { ...candidate("config/app.env", 3), secret: RAW, redactedSecret: RAW };
    let r = evaluateStage11Gates(await ctx({ gitleaksFindings: [leaked], analysisInventory: withFindings(1) }));
    expect(gateOf(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: false, blockerCriteria: ["EVIDENCE_INTEGRITY"] });
    expect(r).toMatchObject({ isReady: false, status: "NOT_READY", readiness: { determined_by: ["EVIDENCE_INTEGRITY"] } });
    r = evaluateStage11Gates(await ctx({ gitleaksFindings: [leaked], analysisInventory: withFindings(1), policy: { blockOnSecretFindings: true } }));
    expect(r.readiness.determined_by).toEqual(["EVIDENCE_INTEGRITY", "CALLER_POLICY"]);
    expect(JSON.stringify(r)).not.toContain(RAW);
    r = evaluateStage11Gates(await ctx({ secretEvidenceExposures: ["review.runs[1].reasons[0]"] }));
    expect(gateOf(r, "GateB_Secrets").blockers).toEqual(["Unredacted secret value in the review evidence at review.runs[1].reasons[0]: an evidence-handling failure (the review output would disclose it), not a source finding; the value was withheld from the output"]);
    expect(r.readiness.determined_by).toEqual(["EVIDENCE_INTEGRITY"]);
    expect(normalizePolicyConfig({ blockOnSecretFindings: false }).config!.blockOnSecretFindings).toBe(false);
  });
});

// The files the injected gitleaks reports name: a finding must name a bound file of the reviewed tree (else OUTPUT_SOURCE_MISMATCH).
const SCANNED = { ...NPM, "config/app.env": "PAT=placeholder\n", "src/k.ts": "export const k = 1;\n", "a.env": "A=placeholder\n" };

describe("Gate B in the production review (no Docker daemon: injected sandbox results)", () => {
  it("raw Gitleaks values never reach the review, receipt, summaries or diagnostics; findings keep rule, location and CANDIDATE_SECRET", async () => {
    const r = await review(tree(SCANNED), harness({ outputs: { gitleaks: { stdout: gitleaksReport([{ file: "config/app.env", line: 2, secret: RAW }, { file: "src/k.ts", line: 9, secret: RAW.slice(0, 30) }]), exit: 3 } } }));
    expect(run(r, "gitleaks")).toMatchObject({ outcome: "FINDINGS", reasonCode: null });
    expect(r.findings.secrets).toEqual([{ rule_id: "github-pat", file: "config/app.env", line: 2, status: "CANDIDATE_SECRET" }, { rule_id: "github-pat", file: "src/k.ts", line: 9, status: "CANDIDATE_SECRET" }]);
    expect(reviewGate(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true });
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    const rc = receipt(r);
    expect(rc.status).toBe("READY_FOR_REVIEW");
    for (const text of [JSON.stringify(r), JSON.stringify(rc)]) {
      expect(text).not.toContain(RAW);
      expect(text).not.toContain(RAW.slice(0, 30));
    }
  });

  it("a raw value echoed in a scanner diagnostic is withheld from the output and makes the review NOT_READY (EVIDENCE_INTEGRITY)", async () => {
    const r = await review(tree(SCANNED), harness({ outputs: {
      gitleaks: { stdout: gitleaksReport([{ file: "config/app.env", line: 2, secret: RAW }]), exit: 3 },
      trivy: { stdout: TRIVY_OK, exit: 1, stderr: `fatal: registry rejected token ${RAW}` } } }));
    expect(run(r, "trivy")).toMatchObject({ outcome: "ERROR", reasonCode: "NONZERO_EXIT" });
    expect(run(r, "trivy").reasons[0]).toMatch(/^trivy exited 1: fatal: registry rejected token \[REDACTED:[0-9a-f]{8}\]$/);
    expect(reviewGate(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: false });
    expect(reviewGate(r, "GateB_Secrets").blockers.every((b) => /^Unredacted secret value in the review evidence at review\./.test(b))).toBe(true);
    expect(reviewGate(r, "GateB_Secrets").blockers).toContain("Unredacted secret value in the review evidence at review.runs[1].reasons[0]: an evidence-handling failure (the review output would disclose it), not a source finding; the value was withheld from the output");
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY", readiness: { determined_by: ["EVIDENCE_INTEGRITY"] } });
    // The finding and the independent analyses are kept.
    expect(r.findings.secrets).toEqual([{ rule_id: "github-pat", file: "config/app.env", line: 2, status: "CANDIDATE_SECRET" }]);
    expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "PASS", completed: true });
    const rc = receipt(r);
    expect(rc.status).toBe("NOT_READY");
    expect(JSON.stringify(r) + JSON.stringify(rc)).not.toContain(RAW);
  });

  it("independent analyses continue after a Gate B finding or a gitleaks failure", async () => {
    for (const gl of [{ stdout: gitleaksReport([{ file: "a.env", line: 1, secret: "REDACTED" }]), exit: 3 }, { stdout: "", exit: 2 }, { stdout: "[]", outcome: "TIMEOUT" as const }]) {
      const r = await review(tree(SCANNED), harness({ outputs: { gitleaks: gl } }));
      expect(["trivy", "osv_scanner", "dependency_check"].map((t) => run(r, t).outcome)).toEqual(["PASS", "PASS", "PASS"]);
      expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "PASS", completed: true });
      expect(reviewGate(r, "GateB_Secrets").status).toBe(gl.exit === 3 ? "FAIL" : "NOT_PERFORMED");
      expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    }
  });

  it("a scan of a source that changed during the review is never PASS", async () => {
    const r = await review(tree(NPM), harness(), { digestAfter: "0".repeat(64) });
    expect(reviewGate(r, "GateB_Secrets").status).toBe("NOT_PERFORMED");
    expect(reviewGate(r, "GateB_Secrets").gaps).toContain("The source changed after the secret scan (SOURCE_BINDING_MISMATCH): no secret conclusion is drawn for the reviewed tree");
    expect(r.evaluation.readiness.determined_by).toContain("SOURCE_IDENTIFIED");
  });
});
