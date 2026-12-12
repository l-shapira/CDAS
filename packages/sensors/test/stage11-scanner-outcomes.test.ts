/**
 * Scanner analysis outcomes (user directive 2026-10-22, "Normalize Scanner Analysis Outcomes"). A scanner that produced no usable,
 * validated result is NOT_PERFORMED with its detailed reason code kept; INCONCLUSIVE only where validated evidence exists but cannot
 * establish a conclusion for the full scope (zizmor inline ignores, osv-scanner partial ecosystem coverage). Neither is a completed
 * analysis, neither lets its gate PASS, and neither alone makes the review NOT_READY; findings of other analyses are kept.
 */
import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import type { Stage11Review } from "../src/stage11-review.js";
import { stage11ReceiptFor } from "../src/stage11-receipt.js";
import { STAGE11_ANALYSIS_REGISTRY } from "../src/stage11-analyses.js";
import { STAGE11_REASON_CODES } from "../src/stage11-vocab.js";
import { NPM, T0, TRIVY_OK, harness, review, sha, tree, type Outputs } from "./stage11-harness.js";

const ANALYSIS = { gitleaks: "cdas.secrets.gitleaks", trivy: "cdas.vuln.trivy", osv_scanner: "cdas.vuln.osv-scanner", dependency_check: "cdas.vuln.dependency-check", zizmor: "cdas.ci.zizmor" } as const;
const GATE = { gitleaks: "GateB_Secrets", trivy: "GateC_Vulnerabilities", osv_scanner: "GateC_Vulnerabilities", dependency_check: "GateC_Vulnerabilities", zizmor: "GateE_CIPosture" } as const;
type Tool = keyof typeof ANALYSIS;
const gate = (r: Stage11Review, g: string) => r.evaluation.gateResults.find((x) => x.gate === g)!;
const run = (r: Stage11Review, t: string) => r.runs.find((x) => x.tool === t)!;
const entry = (r: Stage11Review, id: string) => r.analyses.find((e) => e.analysis_id === id)!;
const receipt = (r: Stage11Review) => stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
const LEAK = JSON.stringify([{ RuleID: "github-pat", Description: "GitHub PAT", File: "/work/config/app.env", StartLine: 2, EndLine: 2, Secret: "REDACTED", Match: "PAT=REDACTED" }]);
const WF = { ...NPM, ".github/workflows/ci.yml": "on: push\n" };
// LEAK names config/app.env: a gitleaks finding must name a bound file of the reviewed tree.
const LEAK_TREE = { ...NPM, "config/app.env": "PAT=placeholder\n" };

/** The agreement the directive requires between run, analysis record, gate, evaluation and receipt for a scanner with no usable result. */
function expectNotPerformed(r: Stage11Review, tool: Tool, code: string): void {
  expect(run(r, tool)).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: code });
  expect(entry(r, ANALYSIS[tool])).toMatchObject({ applicability: "APPLICABLE", status: "NOT_PERFORMED", completed: false, reason_code: code, result_sha256: null });
  expect(gate(r, GATE[tool]).status).not.toBe("PASS");
  const rc = receipt(r);
  expect(rc.analysis_inventory.find((e) => e.analysis_id === ANALYSIS[tool])).toMatchObject({ status: "NOT_PERFORMED", completed: false, reason_code: code });
  expect(rc.scanners.find((s) => s.tool === tool)).toMatchObject({ outcome: "NOT_PERFORMED", reason_code: code });
  expect(rc.gates.find((g) => g.gate === GATE[tool])).toMatchObject({ status: gate(r, GATE[tool]).status, limited: true });
  expect(gate(r, "GateF_FinalReadiness").limitations).toContain(
    `Scanner ${tool} was NOT_PERFORMED: ${code}; its analysis is not part of this review's conclusions`);
  // Unusable scanner evidence is a coverage limitation, not an integrity failure: the review stays ready, and the receipt agrees.
  expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
  expect(rc.status).toBe("READY_FOR_REVIEW");
  expect(r.evaluation.summary).toMatch(new RegExp(`${GATE[tool]} (NOT_PERFORMED|INCONCLUSIVE)`));
}

describe("a scanner with no usable, validated result is NOT_PERFORMED with its reason code", () => {
  // Each case also carries a gitleaks finding (or, for gitleaks, a trivy run) so the independent findings can be checked.
  const cases: [string, Tool, Outputs, string][] = [
    ["malformed output (trivy report without SchemaVersion 2)", "trivy", { trivy: { stdout: "{\"Results\":[]}" } }, "MALFORMED_OUTPUT"],
    ["malformed output (gitleaks exit and report disagree)", "gitleaks", { gitleaks: { stdout: "[]", exit: 3 } }, "MALFORMED_OUTPUT"],
    ["output over the size limit", "osv_scanner", { osv: { stdout: "{", outcome: "OUTPUT_LIMIT" } }, "MALFORMED_OUTPUT"],
    ["container removal not verified", "trivy", { trivy: { stdout: TRIVY_OK, cleanup: false } }, "CLEANUP_UNVERIFIED"],
    ["Dependency-Check database stale (report timestamps)", "dependency_check", { depcheck: { stdout: "{\"dependencies\":[]}" } }, "DATABASE_STALE"],
  ];
  for (const [name, tool, outputs, code] of cases)
    it(name, async () => {
      const r = await review(tree(LEAK_TREE), harness({ outputs: { ...(tool === "gitleaks" ? {} : { gitleaks: { stdout: LEAK, exit: 3 } }), ...outputs } }));
      expectNotPerformed(r, tool, code);
      // Independent analyses continued and their findings are kept.
      expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "PASS", completed: true });
      if (tool === "gitleaks") expect(run(r, "trivy").outcome).toBe("PASS");
      else {
        expect(r.findings.secrets).toEqual([{ rule_id: "github-pat", file: "config/app.env", line: 2, status: "CANDIDATE_SECRET" }]);
        expect(gate(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true });
      }
    });

  it("output over the size limit is never interpreted, even when it would parse", async () => {
    const r = await review(tree(NPM), harness({ outputs: { trivy: { stdout: TRIVY_OK, outcome: "OUTPUT_LIMIT" } } }));
    expectNotPerformed(r, "trivy", "MALFORMED_OUTPUT");
    expect(run(r, "trivy").reasons[0]).toMatch(/^trivy output exceeded \d+ bytes$/);
    expect(run(r, "trivy").parsedSources).toEqual([]);
  });

  it("the scan workspace cannot be built: every pending scanner NOT_PERFORMED (REVISION_MISMATCH), the source analysis continues", async () => {
    const t = tree(NPM);
    // A bound path the workspace refuses to copy (Git metadata): the workspace build fails before any scanner runs.
    const h = harness();
    const r = await review({ root: t.root, files: [...t.files, { path: ".git/HEAD", sha256: sha("ref: refs/heads/main\n") }] }, h);
    for (const tool of ["gitleaks", "trivy", "osv_scanner", "dependency_check"] as const) {
      expectNotPerformed(r, tool, "REVISION_MISMATCH");
      expect(run(r, tool).reasons[0]).toMatch(/^the scan workspace could not be built: /);
    }
    expect(h.specs.some((s) => ["gitleaks", "trivy", "osv-scanner"].includes(s.argv[0]!))).toBe(false);
    expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "PASS", completed: true });
  });

  it("caller policy is independent of the scanner outcome: blockOnSecretFindings still blocks on findings kept from a completed gitleaks run", async () => {
    const r = await review(tree(LEAK_TREE), harness({ outputs: { gitleaks: { stdout: LEAK, exit: 3 }, trivy: { stdout: "{}" } } }), { policy: { blockOnSecretFindings: true } });
    expect(entry(r, ANALYSIS.trivy)).toMatchObject({ status: "NOT_PERFORMED", reason_code: "MALFORMED_OUTPUT" });
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY", reason: "POLICY_BLOCKER_ENFORCED", readiness: { determined_by: ["CALLER_POLICY"] } });
  });
});

describe("INCONCLUSIVE is kept where validated evidence exists but cannot cover the full scope", () => {
  it("zizmor inline ignores: INCONCLUSIVE (SCANNER_CONFIG_SUPPLIED_BY_REPOSITORY), not completed, Gate E not PASS, the review ready", async () => {
    const r = await review(tree({ ...NPM, ".github/workflows/ci.yml": "x: 1 # zizmor: ignore[artipacked]\n" }), harness());
    expect(run(r, "zizmor")).toMatchObject({ outcome: "INCONCLUSIVE", reasonCode: "SCANNER_CONFIG_SUPPLIED_BY_REPOSITORY" });
    expect(entry(r, ANALYSIS.zizmor)).toMatchObject({ status: "INCONCLUSIVE", completed: false, reason_code: "SCANNER_CONFIG_SUPPLIED_BY_REPOSITORY" });
    expect(gate(r, "GateE_CIPosture").status).not.toBe("PASS");
    expect(receipt(r).analysis_inventory.find((e) => e.analysis_id === ANALYSIS.zizmor)).toMatchObject({ status: "INCONCLUSIVE", reason_code: "SCANNER_CONFIG_SUPPLIED_BY_REPOSITORY" });
    expect(r.evaluation.isReady).toBe(true);
  });

  // Full coverage of the osv-scanner partial case (findings kept, ecosystems named, policy, rejection): stage11-osv-partial.test.ts.
  it("osv-scanner partial ecosystem coverage: INCONCLUSIVE (UNSUPPORTED_ECOSYSTEM), Gate C not PASS, the review ready", async () => {
    const partial = JSON.stringify({ results: [{ source: { path: "/work/package-lock.json", type: "lockfile" }, packages: [{ package: { name: "lodash", version: "4.17.21", ecosystem: "npm" } }] },
      { source: { path: "/work/Gemfile.lock", type: "lockfile" }, packages: [{ package: { name: "rails", version: "7.0.0", ecosystem: "UnsupportedEco" } }] }] });
    const r = await review(tree({ ...NPM, "Gemfile.lock": "GEM\n  specs:\n    rails (7.0.0)\n" }), harness({ outputs: { osv: { stdout: partial } } }));
    expect(run(r, "osv_scanner")).toMatchObject({ outcome: "INCONCLUSIVE", reasonCode: "UNSUPPORTED_ECOSYSTEM" });
    expect(entry(r, ANALYSIS.osv_scanner)).toMatchObject({ status: "INCONCLUSIVE", completed: false, reason_code: "UNSUPPORTED_ECOSYSTEM" });
    expect(gate(r, "GateC_Vulnerabilities").status).toBe("INCONCLUSIVE");
    expect(r.evaluation.isReady).toBe(true);
  });

  it("zizmor output missing a bound workflow is no usable result: NOT_PERFORMED (MALFORMED_OUTPUT), Gate E NOT_PERFORMED", async () => {
    const r = await review(tree({ ...WF, ".github/workflows/rel.yml": "on: push\n" }), harness());
    expectNotPerformed(r, "zizmor", "MALFORMED_OUTPUT");
    expect(gate(r, "GateE_CIPosture").status).toBe("NOT_PERFORMED");
  });
});

describe("output naming a source the review did not bind is a provenance violation, not malformed output", () => {
  const zizmorAt = (path: string) => JSON.stringify([{ ident: "artipacked", desc: "credential persistence", determinations: { confidence: "Low", severity: "Medium", persona: "Regular" },
    locations: [{ symbolic: { key: { Local: { path } } }, concrete: { location: { start_point: { row: 1 } } } }], ignored: false }]);
  const leakAt = (file: string) => JSON.stringify([{ RuleID: "github-pat", Description: "GitHub PAT", File: file, StartLine: 1, EndLine: 1, Secret: "REDACTED", Match: "PAT=REDACTED" }]);
  const osvAt = (path: string) => JSON.stringify({ results: [{ source: { path, type: "lockfile" }, packages: [{ package: { name: "lodash", version: "4.17.21", ecosystem: "npm" } }] }] });
  const ZSTDERR = "INFO audit: zizmor: completed /work/.github/workflows/ci.yml\n";
  // [tool, outputs, reason code, reason]
  const cases: [Tool, Outputs, string, string][] = [
    ["gitleaks", { gitleaks: { stdout: leakAt("/etc/shadow"), exit: 3 } }, "SCOPE_ESCAPE_REJECTED", "gitleaks reported a finding outside /work: /etc/shadow"],
    ["gitleaks", { gitleaks: { stdout: leakAt("/work/not-bound.env"), exit: 3 } }, "OUTPUT_SOURCE_MISMATCH", "gitleaks reported a finding that is not a file of the reviewed tree: not-bound.env"],
    ["osv_scanner", { osv: { stdout: osvAt("/opt/package-lock.json") } }, "SCOPE_ESCAPE_REJECTED", "osv-scanner reported a source outside /work: /opt/package-lock.json"],
    ["osv_scanner", { osv: { stdout: osvAt("/work/vendor/package-lock.json") } }, "OUTPUT_SOURCE_MISMATCH", "osv-scanner reported a source that is not a file of the reviewed tree: vendor/package-lock.json"],
    ["zizmor", { zizmor: { stdout: zizmorAt("/home/runner/ci.yml"), stderr: ZSTDERR } }, "SCOPE_ESCAPE_REJECTED", "zizmor reported a finding outside /work: /home/runner/ci.yml"],
    ["zizmor", { zizmor: { stdout: zizmorAt("/work/.github/workflows/other.yml"), stderr: ZSTDERR } }, "OUTPUT_SOURCE_MISMATCH",
      "zizmor reported a finding that is not a file of the reviewed tree: .github/workflows/other.yml"],
  ];
  for (const [tool, outputs, code, reason] of cases)
    it(`${tool}: ${code}`, async () => {
      const r = await review(tree(WF), harness({ outputs }));
      expectNotPerformed(r, tool, code);
      expect(run(r, tool).reasons).toEqual([reason]);
      // None of the rejected output is used.
      if (tool === "gitleaks") expect(r.findings.secrets).toEqual([]);
      if (tool === "osv_scanner") expect(r.findings.vulnerabilities.filter((v) => v.source_tool.endsWith("osv_scanner"))).toEqual([]);
      if (tool === "zizmor") expect(r.findings.workflow_alerts).toEqual([]);
    });

  it("a bound zizmor finding is accepted (the provenance check does not reject the reviewed tree)", async () => {
    const r = await review(tree(WF), harness());
    expect(run(r, "zizmor").outcome).toBe("FINDINGS");
  });

  it("the codes are in the reason-code vocabulary and in the registry entries of the scanners that check provenance", () => {
    expect(STAGE11_REASON_CODES.SCOPE_ESCAPE_REJECTED).toBe("SCOPE_ESCAPE_REJECTED");
    expect(STAGE11_REASON_CODES.OUTPUT_SOURCE_MISMATCH).toBe("OUTPUT_SOURCE_MISMATCH");
    for (const t of Object.values(ANALYSIS)) {
      const codes = STAGE11_ANALYSIS_REGISTRY.find((e) => e.analysis_id === t)!.failure_reason_codes;
      const checked = t !== ANALYSIS.trivy && t !== ANALYSIS.dependency_check;
      expect(codes.includes("SCOPE_ESCAPE_REJECTED"), t).toBe(checked);
      expect(codes.includes("OUTPUT_SOURCE_MISMATCH"), t).toBe(checked);
      expect(codes).toContain("MALFORMED_OUTPUT");
    }
  });
});
