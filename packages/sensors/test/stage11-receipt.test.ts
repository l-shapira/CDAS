import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import {
  STAGE11_RECEIPT_SCHEMA_V1,
  STAGE11_REGISTRAR_TOKEN,
  Stage11ReceiptRegistry,
  computeStage11ReceiptDigest,
  stage11ReceiptConsistencyProblems,
  stage11ReceiptFor,
} from "../src/stage11-receipt.js";
import { STAGE11_ANALYSIS_REGISTRY } from "../src/stage11-analyses.js";
import type { Stage11Review } from "../src/stage11-review.js";
import { NPM, T0, harness, review, tree } from "./stage11-harness.js";

const later = (h: number) => fixedClock(new Date(Date.parse(T0) + h * 3_600_000).toISOString());
const SRC = "f".repeat(64);

async function registered(ready = true) {
  // NOT_READY needs an integrity failure (the source changed during the review); a scanner that did not run only limits the review.
  const r = await review(tree(NPM), harness(), ready ? {} : { digestAfter: "0".repeat(64) });
  const reg = new Stage11ReceiptRegistry();
  const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
  const digest = reg.register(receipt, r, STAGE11_REGISTRAR_TOKEN, fixedClock(T0));
  return { r, reg, receipt, digest };
}

describe("Stage 11 receipt registry (in-memory, capability-token registration)", () => {
  it("a READY_FOR_REVIEW receipt for the same source, within 24h, validates", async () => {
    const { reg, receipt, digest } = await registered();
    expect(receipt.status).toBe("READY_FOR_REVIEW");
    expect(digest).toBe(computeStage11ReceiptDigest(receipt));
    const v = reg.validate(receipt.receipt_id, { expectedSourceDigest: SRC, clock: later(23.9), expectedReceiptDigest: digest });
    expect(v.ok).toBe(true);
  });

  it("carries the dependency evidence per project, the accepted gap kinds and the manifests that declare nothing", async () => {
    const r = await review(tree({ ...NPM, "tools/package.json": JSON.stringify({ name: "t" }) }), harness());
    const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
    expect(receipt.status).toBe("READY_FOR_REVIEW");
    expect(receipt.dependency_evidence).toEqual([{ manifest: "package.json", ecosystem: "npm", declaration: "BOUND", lockfile: "package-lock.json", status: "COVERED", lock_parsed: "PARSED", graph: "RESOLVED" }]);
    expect(receipt).toMatchObject({ dependency_evidence_complete: true, dependency_gaps: [], require_complete_dependency_evidence: false,
      vulnerability_coverage_complete: true, vulnerability_coverage_gaps: [], require_complete_vulnerability_coverage: false });
    expect(receipt.no_dependency_declarations).toEqual([{ manifest: "tools/package.json", ecosystem: "npm" }]);
    // What was examined, per gate, per registered analysis and per scanner, and the toolchain's advisory status.
    expect(receipt.schema).toBe("cdas.stage11_receipt.v2");
    expect(receipt.gates.map((a) => `${a.gate}:${a.status}:${a.limited}`)).toEqual(["GateA_Inventory:PASS:false", "GateB_Secrets:PASS:false",
      "GateC_Vulnerabilities:PASS:false", "GateD_NativeCoverage:NOT_APPLICABLE:false", "GateE_CIPosture:NOT_APPLICABLE:false",
      "GateS_SourceAnalysis:INCONCLUSIVE:true", "GateF_FinalReadiness:PASS:false"]);
    expect(receipt.analysis_inventory.map((e) => `${e.analysis_id}:${e.status}`)).toEqual(STAGE11_ANALYSIS_REGISTRY.map((x) => x.analysis_id).map((id) => `${id}:${{
      "cdas.discovery.stage11": "PASS", "cdas.source.node-dataflow": "PASS", "cdas.support.eslint": "NOT_PERFORMED", "cdas.secrets.gitleaks": "PASS", "cdas.vuln.trivy": "PASS",
      "cdas.vuln.osv-scanner": "PASS", "cdas.vuln.dependency-check": "PASS", "cdas.ci.scorecard": "NOT_PERFORMED" }[id] ?? "NOT_APPLICABLE"}`));
    expect(receipt.analysis_inventory.find((e) => e.analysis_id === "cdas.source.node-dataflow")).toMatchObject({ source_level: "A", completed: true,
      binding: { bound_to_review: true }, result_sha256: expect.stringMatching(/^[0-9a-f]{64}$/), scope: { examined: 1, examined_units: ["src/index.js"] } });
    expect(receipt.analysis_inventory.find((e) => e.analysis_id === "cdas.support.eslint")).toMatchObject({ completed: false, reason_code: "REPOSITORY_CODE_EXECUTION_REQUIRED" });
    expect(receipt.scanners.map((s) => `${s.tool}:${s.outcome}:${s.reason_code}:${s.output_validated}:${s.target_revision === SRC}`)).toEqual(["gitleaks:PASS:null:true:true",
      "trivy:PASS:null:true:true", "osv_scanner:PASS:null:true:true", "dependency_check:PASS:null:true:true", "zizmor:NOT_APPLICABLE:NOT_APPLICABLE_TO_TARGET:false:false"]);
    expect(receipt.scanners.find((s) => s.tool === "trivy")!.database).toEqual({ name: "trivy", stale: false });
    expect(receipt.toolchain_advisories).toBe("VERIFIED");
    expect(receipt.readiness.determined_by).toEqual([]);
    expect(receipt.readiness.criteria.every((c) => c.met)).toBe(true);
    expect(receipt.policy_outcome).toMatchObject({ policy_mode: "DEFAULT_OBSERVATION", met: true, blockers: [] });
    expect(receipt.limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^Analysis cdas\.support\.eslint is NOT_PERFORMED without blocking/)]));
    expect(stage11ReceiptConsistencyProblems(receipt, r)).toEqual([]);
    expect(r.evaluation.gateResults.find((g) => g.gate === "GateA_Inventory")!.limitations).toEqual([expect.stringMatching(/^tools\/package\.json: no dependency declarations requiring resolution were found/),
      expect.stringMatching(/^\[reference evidence\] scope: references are read from \.gitmodules, .*; not read: lockfile-recorded resolutions, /)]);
    expect(receipt).toMatchObject({ reference_evidence_complete: true, reference_gaps: [] });
  });

  it("a receipt that is READY despite an enabled completeness policy with gaps, or whose coverage flag disagrees with its gaps, is inconsistent", async () => {
    const r = await review(tree(NPM), harness({ outputs: { trivy: { stdout: "{}" } } }));
    const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
    expect(receipt).toMatchObject({ status: "READY_FOR_REVIEW", vulnerability_coverage_complete: false });
    expect(stage11ReceiptConsistencyProblems(receipt, r)).toEqual([]);
    expect(stage11ReceiptConsistencyProblems({ ...receipt, require_complete_vulnerability_coverage: true }, r))
      .toContain("READY_FOR_REVIEW with incomplete vulnerability-scanner coverage although requireCompleteVulnerabilityCoverage is set");
    expect(stage11ReceiptConsistencyProblems({ ...receipt, vulnerability_coverage_complete: true }, r)).toContain("vulnerability_coverage_complete disagrees with vulnerability_coverage_gaps");
  });

  it("registration needs the registrar token and a receipt that describes the review", async () => {
    const { r, receipt } = await registered();
    const reg = new Stage11ReceiptRegistry();
    expect(() => reg.register(receipt, r, Symbol("CDAS_STAGE11_REGISTRAR_TOKEN"), fixedClock(T0))).toThrow(/UNAUTHORIZED/);
    expect(() => reg.register({ ...receipt, review_sha256: "0".repeat(64) }, r, STAGE11_REGISTRAR_TOKEN, fixedClock(T0))).toThrow(/REVIEW_MISMATCH/);
  });

  it("refuses: missing, unknown, other source, expired, future, NOT_READY, wrong digest, tampered receipt or review", async () => {
    const { reg, receipt, digest } = await registered();
    const ok = { expectedSourceDigest: SRC, clock: later(1) };
    expect(reg.validate(undefined, ok)).toMatchObject({ ok: false, code: "UNKNOWN_STAGE11_RECEIPT" });
    expect(reg.validate("NONE", ok)).toMatchObject({ ok: false, code: "UNKNOWN_STAGE11_RECEIPT" });
    expect(reg.validate("S11-000000000000000000000000", ok)).toMatchObject({ ok: false, code: "UNKNOWN_STAGE11_RECEIPT" });
    expect(reg.validate(receipt.receipt_id, { ...ok, expectedSourceDigest: "0".repeat(64) })).toMatchObject({ ok: false, code: "STAGE11_SOURCE_MISMATCH" });
    expect(reg.validate(receipt.receipt_id, { ...ok, clock: later(24.01) })).toMatchObject({ ok: false, code: "STAGE11_RECEIPT_EXPIRED" });
    expect(reg.validate(receipt.receipt_id, { ...ok, clock: later(-1) })).toMatchObject({ ok: false, code: "STAGE11_RECEIPT_EXPIRED" });
    expect(reg.validate(receipt.receipt_id, { ...ok, expectedReceiptDigest: "0".repeat(64) })).toMatchObject({ ok: false, code: "STAGE11_DIGEST_MISMATCH" });
    expect(reg.validate(receipt.receipt_id, { ...ok, expectedReceiptDigest: digest }).ok).toBe(true);

    // Simulated tampering with the registry internals (no public path reaches them): detected.
    const rec = (reg as unknown as { receipts: Map<string, { receipt: unknown; review: Stage11Review }> }).receipts.get(receipt.receipt_id)!;
    rec.review.evaluation.blockers.push("tampered");
    expect(reg.validate(receipt.receipt_id, ok)).toMatchObject({ ok: false, code: "STAGE11_INTEGRITY_COMPROMISED" });
    rec.review.evaluation.blockers.pop();
    expect(reg.validate(receipt.receipt_id, ok).ok).toBe(true);
    (rec.receipt as { status: string }).status = "READY_FOR_REVIEW";
    (rec.receipt as { reason: string }).reason = "edited";
    expect(reg.validate(receipt.receipt_id, ok)).toMatchObject({ ok: false, code: "STAGE11_INTEGRITY_COMPROMISED" });

    // The source changed during the review: untrustworthy evidence, distinguished from a missing analysis or a policy rejection.
    const notReady = await registered(false);
    expect(notReady.receipt.status).toBe("NOT_READY");
    expect(notReady.receipt.readiness.determined_by).toEqual(["SOURCE_IDENTIFIED"]);
    expect(notReady.reg.validate(notReady.receipt.receipt_id, ok)).toMatchObject({ ok: false, code: "STAGE11_EVIDENCE_INVALID" });
  });

  it("distinguishes a review without substantive source analysis, a policy rejection, and a valid review with incomplete coverage", async () => {
    const ok = { expectedSourceDigest: SRC, clock: later(1) };
    const reg = new Stage11ReceiptRegistry();
    const put = (r: Stage11Review) => { const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0)); reg.register(receipt, r, STAGE11_REGISTRAR_TOKEN, fixedClock(T0)); return receipt; };
    // Only a manifest and a lockfile: every scanner completes, but no implementation code was analysed.
    const noCode = put(await review(tree({ "package.json": NPM["package.json"], "package-lock.json": NPM["package-lock.json"] }), harness()));
    expect(noCode).toMatchObject({ status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS", readiness: { determined_by: ["SUBSTANTIVE_SOURCE_ANALYSIS"] } });
    expect(reg.validate(noCode.receipt_id, ok)).toMatchObject({ ok: false, code: "STAGE11_NO_SUBSTANTIVE_ANALYSIS" });
    // A stricter caller policy (complete dependency evidence) rejects a review whose evidence is otherwise valid.
    const strict = put(await review(tree({ ...NPM, "app/package.json": JSON.stringify({ dependencies: { a: "1.0.0" } }) }), harness(), { policy: { requireCompleteDependencyEvidence: true } }));
    expect(strict).toMatchObject({ status: "NOT_READY", readiness: { determined_by: ["CALLER_POLICY"] }, policy_outcome: { met: false } });
    expect(reg.validate(strict.receipt_id, ok)).toMatchObject({ ok: false, code: "STAGE11_POLICY_REJECTED" });
    // A valid review with incomplete coverage (no Docker: every scanner NOT_PERFORMED) is accepted, flagged INCOMPLETE.
    const limited = put(await review(tree(NPM), harness({ probe: false })));
    expect(limited.status).toBe("READY_FOR_REVIEW");
    expect(reg.validate(limited.receipt_id, ok)).toMatchObject({ ok: true, coverage: "INCOMPLETE" });
  });

  it("v1 receipts are never read as v2; a receipt whose parts disagree is refused at registration and at validation", async () => {
    const { r, reg, receipt } = await registered();
    const ok = { expectedSourceDigest: SRC, clock: later(1) };
    const rec = (reg as unknown as { receipts: Map<string, { receipt: unknown; review: Stage11Review }> }).receipts.get(receipt.receipt_id)!;
    (rec.receipt as { schema: string }).schema = STAGE11_RECEIPT_SCHEMA_V1;
    expect(reg.validate(receipt.receipt_id, ok)).toMatchObject({ ok: false, code: "UNSUPPORTED_STAGE11_RECEIPT_SCHEMA", reason: expect.stringMatching(/v1 is never read as v2/) });

    const fresh = new Stage11ReceiptRegistry();
    const dropDataflow = { ...receipt, analysis_inventory: receipt.analysis_inventory.filter((e) => e.analysis_id !== "cdas.source.node-dataflow") };
    expect(() => fresh.register(dropDataflow, r, STAGE11_REGISTRAR_TOKEN, fixedClock(T0))).toThrow(/STAGE11_RECEIPT_INCONSISTENT: .*cdas\.source\.node-dataflow is not reported exactly once.*READY_FOR_REVIEW without a completed, source-bound Level A/);
    const claimed = { ...receipt, analysis_inventory: receipt.analysis_inventory.map((e) => (e.analysis_id === "cdas.support.eslint" ? { ...e, status: "PASS" as const } : e)) };
    expect(() => fresh.register(claimed, r, STAGE11_REGISTRAR_TOKEN, fixedClock(T0))).toThrow(/cdas\.support\.eslint reports PASS without completing/);
    const unbound = { ...receipt, readiness: { ...receipt.readiness, determined_by: ["CALLER_POLICY" as const] } };
    expect(() => fresh.register(unbound, r, STAGE11_REGISTRAR_TOKEN, fixedClock(T0))).toThrow(/status READY_FOR_REVIEW disagrees with the readiness criteria/);
  });

  it("the registered review is a copy: changing the caller's object does not change the evidence", async () => {
    const { r, reg, receipt } = await registered();
    r.evaluation.blockers.push("caller-side edit");
    expect(reg.validate(receipt.receipt_id, { expectedSourceDigest: SRC, clock: later(1) }).ok).toBe(true);
  });

  it("get() and validate() hand out copies: nested edits to them never reach the registry, before or after validation", async () => {
    const { reg, receipt, digest } = await registered();
    const ok = { expectedSourceDigest: SRC, clock: later(1), expectedReceiptDigest: digest };
    const got = reg.get(receipt.receipt_id)!;
    got.review.evaluation.blockers.push("edited");
    (got.receipt as { status: string }).status = "NOT_READY";
    got.review.runs.length = 0;
    const v = reg.validate(receipt.receipt_id, ok);
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    expect(v.record.review.evaluation.blockers).toEqual([]);
    // Editing the validated snapshot after validation (before Stage 14 stores it) changes neither the registry nor its verdict.
    v.record.review.evaluation.isReady = false;
    v.record.receipt.source_digest = "0".repeat(64);
    const again = reg.validate(receipt.receipt_id, ok);
    expect(again.ok).toBe(true);
    if (again.ok) expect(again.record.receipt.source_digest).toBe(SRC);
    expect(reg.get(receipt.receipt_id)).not.toBe(reg.get(receipt.receipt_id));
  });
});
