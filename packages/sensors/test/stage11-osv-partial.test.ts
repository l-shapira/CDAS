/**
 * osv-scanner partial ecosystem coverage (user directive 2026-10-22, "OSV-Scanner Partial Ecosystem Coverage"). Valid output that
 * covers some ecosystems but not others is INCONCLUSIVE: the analyzed ecosystems' validated findings are kept, every ecosystem not
 * analyzed is named with its reason and never shown as clean, and the review stays READY_FOR_REVIEW unless the caller explicitly
 * requires complete vulnerability-scanner coverage. The unanalyzed ecosystem is a scanner-coverage record (Gate C), not repository
 * dependency evidence (Gate A), so requireCompleteDependencyEvidence does not block on it (user decision 2026-10-22, option B).
 * Output that is malformed, or names a source outside /work or outside the reviewed tree, is NOT_PERFORMED, findings and all.
 */
import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import type { Stage11Review } from "../src/stage11-review.js";
import { stage11ReceiptFor } from "../src/stage11-receipt.js";
import { scannerExecutionRecordProblems } from "../src/scanner-execution-record.js";
import { normalizePolicyConfig } from "../src/stage11-gates.js";
import { NPM, T0, harness, review, tree } from "./stage11-harness.js";

const OSV = "cdas.vuln.osv-scanner";
const PUB_REASON = "no Pub vulnerability database was supplied to the offline scan";
const gate = (r: Stage11Review, g: string) => r.evaluation.gateResults.find((x) => x.gate === g)!;
const osvRun = (r: Stage11Review) => r.runs.find((x) => x.tool === "osv_scanner")!;
const entry = (r: Stage11Review) => r.analyses.find((e) => e.analysis_id === OSV)!;
const receipt = (r: Stage11Review) => stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
const without = <T extends object>(o: T, k: keyof T): Partial<T> => { const c: Partial<T> = { ...o }; delete c[k]; return c; };

const PUBSPEC = "packages:\n  http:\n    version: \"0.13.0\"\n  path:\n    version: \"1.8.0\"\n";
const TREE = { ...NPM, "pubspec.lock": PUBSPEC };
const LODASH_VULN = { id: "GHSA-35jh-r3h4-6jhm", summary: "Command injection in lodash", database_specific: { severity: "HIGH" },
  affected: [{ ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.22" }] }] }] };
const npmResult = { source: { path: "/work/package-lock.json", type: "lockfile" },
  packages: [{ package: { name: "lodash", version: "4.17.21", ecosystem: "npm" }, vulnerabilities: [LODASH_VULN] }] };
const pubResult = { source: { path: "/work/pubspec.lock", type: "lockfile" },
  packages: [{ package: { name: "http", version: "0.13.0", ecosystem: "Pub" } }, { package: { name: "path", version: "1.8.0", ecosystem: "Pub" } }] };
const PARTIAL = JSON.stringify({ results: [npmResult, pubResult] });
const COVERAGE_GAP = `[scanner coverage] pubspec.lock: osv_scanner parsed its Pub package(s) but did not analyze them (${PUB_REASON}); their vulnerabilities were not checked`;
const FINDING = { ecosystem: "npm", package: "lodash", version: "4.17.21", id: "GHSA-35jh-r3h4-6jhm", severity: "HIGH", source_tool: "cdas.supply_chain.osv_scanner", source: "package-lock.json", fixed_version: "4.17.22" };

describe("valid output with incomplete ecosystem coverage: INCONCLUSIVE, findings kept, uncovered ecosystems named", () => {
  it("run, analysis record, gates, evaluation and receipt agree", async () => {
    const r = await review(tree(TREE), harness({ outputs: { osv: { stdout: PARTIAL, exit: 1 } } }));
    const run = osvRun(r);

    // 3. The analysis status is INCONCLUSIVE (validated partial evidence), with the analyzed and not-analyzed ecosystems recorded.
    expect(run).toMatchObject({ outcome: "INCONCLUSIVE", reasonCode: "UNSUPPORTED_ECOSYSTEM",
      reasons: ["no Pub vulnerability database was supplied, so 2 Pub package(s) were not checked (http@0.13.0, path@1.8.0)"] });
    // 2. Uncovered ecosystems named explicitly, with the reason and where their packages were declared.
    expect(run.ecosystemCoverage).toEqual({ analyzed: [{ ecosystem: "npm", packages: 1 }],
      not_analyzed: [{ ecosystem: "Pub", packages: 2, sources: ["pubspec.lock"], reason: PUB_REASON }] });
    const e = entry(r);
    expect(e).toMatchObject({ applicability: "APPLICABLE", status: "INCONCLUSIVE", completed: false, reason_code: "UNSUPPORTED_ECOSYSTEM", result_sha256: run.outputSha256 });
    expect(e.result_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(e.scope).toMatchObject({ examined_units: ["package-lock.json", "pubspec.lock"], not_examined_total: 1,
      not_examined: [{ unit: "ecosystem Pub", reason: `${PUB_REASON} (2 package(s) in pubspec.lock)` }] });
    expect(e.summary).toBe("osv_scanner INCONCLUSIVE: partial ecosystem coverage; analyzed: npm (1 package(s)); not analyzed: Pub (2 package(s)); 1 vulnerability finding(s) from the analyzed ecosystems retained");

    // 1. The covered ecosystem's validated finding is kept, with ecosystem, package, version and source file.
    expect(r.findings.vulnerabilities).toEqual([FINDING]);
    expect(run.record!.execution.outputValidated).toBe(true);
    expect(run.record!.normalizedFindingIds).toHaveLength(1);
    expect(run.record!.findingsCount.high).toBe(1);
    expect(scannerExecutionRecordProblems(run.record!)).toEqual([]);

    // 4. Gate C: never a clean result for the uncovered scope; the finding is reported.
    const c = gate(r, "GateC_Vulnerabilities");
    expect(c).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [] });
    expect(c.gaps).toEqual([`osv_scanner: vulnerability scan partial (INCONCLUSIVE UNSUPPORTED_ECOSYSTEM: ${run.reasons[0]}); its validated findings are retained, the scope it did not analyze is not checked`,
      COVERAGE_GAP]);
    // The scanner-coverage record names the unanalyzed ecosystem per source file; non-blocking by default.
    expect(c.vulnerabilityCoverage).toEqual({ complete: false, requireComplete: false,
      gaps: [{ tool: "osv_scanner", kind: "ECOSYSTEM_NOT_ANALYZED", subject: "pubspec.lock", ecosystem: "Pub" }] });
    expect(c.limitations).toContain("1 vulnerabilities observed (non-blocking under DEFAULT_OBSERVATION policy)");
    expect(c.summary).toBe("Vulnerability analysis partial: trivy, dependency_check completed, osv_scanner partial (coverage incomplete; findings retained) (1 vulnerabilities observed); vulnerability conclusions are incomplete");
    // Gate A (repository dependency evidence) does not carry the scanner-coverage limitation.
    const a = gate(r, "GateA_Inventory");
    expect(a.gaps.join("\n")).not.toContain("did not analyze them");
    expect((a.dependencyCoverage?.gaps ?? []).map((g) => g.kind)).not.toContain("ECOSYSTEM_NOT_ANALYZED");

    // 5. Gate F keeps both the findings (retained output) and the coverage limitation.
    const f = gate(r, "GateF_FinalReadiness");
    expect(f.limitations).toContain(`Analysis ${OSV} did not analyze ecosystem Pub: ${PUB_REASON} (2 package(s) in pubspec.lock); no vulnerability conclusion is drawn for it (not clean)`);
    expect(f.limitations).toContain("Scanner osv_scanner execution was INCONCLUSIVE: UNSUPPORTED_ECOSYSTEM; its validated partial output and findings are retained, the scope it did not cover is not part of this review's conclusions");

    // 6. Readiness: partial coverage alone does not make the review NOT_READY.
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
    expect(r.evaluation.summary).toMatch(/Limited analyses: [^;]*GateC_Vulnerabilities INCONCLUSIVE/);
    expect(r.evaluation.summary).toContain(`${OSV} INCONCLUSIVE [UNSUPPORTED_ECOSYSTEM] (examined 2, not examined 1, open parts 0) - ${e.summary}`);

    // 5. The receipt agrees: the record, the validated output, the findings, the gate and the dependency gap.
    const rc = receipt(r);
    expect(rc.status).toBe("READY_FOR_REVIEW");
    expect(rc.analysis_inventory.find((x) => x.analysis_id === OSV)).toEqual(e);
    expect(rc.scanners.find((s) => s.tool === "osv_scanner")).toMatchObject({ outcome: "INCONCLUSIVE", reason_code: "UNSUPPORTED_ECOSYSTEM", output_validated: true,
      record_sha256: run.record!.recordSha256 });
    expect(rc.scanner_findings.vulnerabilities).toEqual([FINDING]);
    expect(rc.gates.find((g) => g.gate === "GateC_Vulnerabilities")).toMatchObject({ status: "INCONCLUSIVE", limited: true });
    expect(rc).toMatchObject({ vulnerability_coverage_complete: false, require_complete_vulnerability_coverage: false,
      vulnerability_coverage_gaps: [{ tool: "osv_scanner", kind: "ECOSYSTEM_NOT_ANALYZED", subject: "pubspec.lock", ecosystem: "Pub" }] });
    expect(rc.dependency_gaps.map((g) => g.manifest)).not.toContain("pubspec.lock");
    expect(rc.limitations).toEqual(r.evaluation.limitations);
  });

  it("with every other vulnerability scanner not completed, Gate C stays INCONCLUSIVE on the partial evidence and keeps its finding", async () => {
    const r = await review(tree(TREE), harness({ outputs: { osv: { stdout: PARTIAL, exit: 1 }, trivy: { stdout: "{}" }, depcheck: { stdout: "not json" } } }));
    expect(osvRun(r).outcome).toBe("INCONCLUSIVE");
    expect(r.findings.vulnerabilities).toEqual([FINDING]);
    expect(gate(r, "GateC_Vulnerabilities")).toMatchObject({ status: "INCONCLUSIVE", isReady: true,
      summary: "Vulnerability analysis partial: osv_scanner partial (coverage incomplete; findings retained) (1 vulnerabilities observed), trivy, dependency_check did not; vulnerability conclusions are incomplete" });
    expect(r.evaluation.isReady).toBe(true);
  });

  it("complete coverage is unchanged: FINDINGS, completed, no ecosystem-coverage record, Gate C coverage complete", async () => {
    const r = await review(tree(NPM), harness({ outputs: { osv: { stdout: JSON.stringify({ results: [npmResult] }), exit: 1 } } }));
    expect(osvRun(r)).toMatchObject({ outcome: "FINDINGS", reasonCode: null });
    expect(osvRun(r).ecosystemCoverage).toBeUndefined();
    expect(entry(r)).toMatchObject({ status: "FAIL", completed: true });
    expect(r.findings.vulnerabilities).toEqual([FINDING]);
    expect(gate(r, "GateC_Vulnerabilities").vulnerabilityCoverage).toEqual({ complete: true, requireComplete: false, gaps: [] });
    expect(receipt(r)).toMatchObject({ vulnerability_coverage_complete: true, vulnerability_coverage_gaps: [] });
  });
});

describe("7. output that cannot be validated is rejected whole: NOT_PERFORMED, none of its findings accepted", () => {
  // Provenance violations have their own codes; MALFORMED_OUTPUT is reserved for structurally invalid output.
  const cases: [string, unknown, string, string][] = [
    ["a source outside the scanned /work tree (scope escape)", { results: [npmResult, { ...pubResult, source: { path: "/etc/pubspec.lock" } }] },
      "osv-scanner reported a source outside /work: /etc/pubspec.lock", "SCOPE_ESCAPE_REJECTED"],
    ["a source that escapes /work by traversal", { results: [npmResult, { ...pubResult, source: { path: "/work/../etc/pubspec.lock" } }] },
      "osv-scanner reported a source outside /work: /work/../etc/pubspec.lock", "SCOPE_ESCAPE_REJECTED"],
    ["a source in /work that is not a file of the reviewed tree (source mismatch)", { results: [npmResult, { ...pubResult, source: { path: "/work/other/pubspec.lock" } }] },
      "osv-scanner reported a source that is not a file of the reviewed tree: other/pubspec.lock", "OUTPUT_SOURCE_MISMATCH"],
    ["a package without a name", { results: [npmResult, { ...pubResult, packages: [{ package: { version: "1.0.0", ecosystem: "Pub" } }] }] },
      "osv-scanner result 1 (pubspec.lock) package 0: no package name and version", "MALFORMED_OUTPUT"],
    ["a vulnerability without an id", { results: [npmResult, { ...pubResult, packages: [{ package: { name: "http", version: "0.13.0", ecosystem: "Pub" }, vulnerabilities: [{ summary: "x" }] }] }] },
      "osv-scanner result 1 (pubspec.lock) package http: vulnerabilities without an id", "MALFORMED_OUTPUT"],
    ["a result without a source path", { results: [npmResult, { packages: pubResult.packages }] }, "osv-scanner result 1 names no source path", "MALFORMED_OUTPUT"],
    ["no results array", { results: { npmResult } }, "osv-scanner report has no results array", "MALFORMED_OUTPUT"],
  ];
  for (const [name, report, reason, code] of cases)
    it(name, async () => {
      const r = await review(tree(TREE), harness({ outputs: { osv: { stdout: JSON.stringify(report), exit: 1 } } }));
      expect(osvRun(r)).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: code, reasons: [reason] });
      expect(osvRun(r).ecosystemCoverage).toBeUndefined();
      expect(entry(r)).toMatchObject({ status: "NOT_PERFORMED", completed: false, reason_code: code, result_sha256: null });
      // The valid-looking lodash finding in the same report is not accepted.
      expect(r.findings.vulnerabilities).toEqual([]);
      expect(osvRun(r).record).toMatchObject({ outcome: "NOT_PERFORMED", normalizedFindingIds: [], execution: { outputValidated: false } });
      expect(receipt(r).scanners.find((s) => s.tool === "osv_scanner")).toMatchObject({ outcome: "NOT_PERFORMED", output_validated: false });
      expect(gate(r, "GateC_Vulnerabilities").status).not.toBe("PASS");
      expect(gate(r, "GateF_FinalReadiness").limitations).toContain(`Scanner osv_scanner was NOT_PERFORMED: ${code}; its analysis is not part of this review's conclusions`);
      expect(receipt(r).analysis_inventory.find((x) => x.analysis_id === OSV)).toMatchObject({ reason_code: code });
      expect(r.evaluation.isReady).toBe(true);
    });

  it("a report with both a scope escape and a structural problem is SCOPE_ESCAPE_REJECTED, with every problem kept", async () => {
    const report = { results: [{ ...npmResult, source: { path: "/etc/package-lock.json" } }, { ...pubResult, packages: [{ package: { version: "1.0.0" } }] }] };
    const r = await review(tree(TREE), harness({ outputs: { osv: { stdout: JSON.stringify(report), exit: 1 } } }));
    expect(osvRun(r)).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "SCOPE_ESCAPE_REJECTED",
      reasons: ["osv-scanner reported a source outside /work: /etc/package-lock.json", "osv-scanner result 1 (pubspec.lock) package 0: no package name and version"] });
    expect(r.findings.vulnerabilities).toEqual([]);
  });
});

describe("8. requireCompleteVulnerabilityCoverage is applied separately and never rewrites the scanner evidence", () => {
  const partialReview = (policy?: Parameters<typeof review>[2] extends infer O ? O extends { policy?: infer P } ? P : never : never) =>
    review(tree(TREE), harness({ outputs: { osv: { stdout: PARTIAL, exit: 1 } } }), policy === undefined ? {} : { policy });

  it("NOT_READY under the policy (CALLER_POLICY); the osv run, analysis record and findings are exactly those of the default review", async () => {
    const plain = await partialReview();
    const strict = await partialReview({ requireCompleteVulnerabilityCoverage: true });
    expect(strict.evaluation).toMatchObject({ isReady: false, status: "NOT_READY", reason: "POLICY_BLOCKER_ENFORCED", readiness: { determined_by: ["CALLER_POLICY"] } });
    const c = gate(strict, "GateC_Vulnerabilities");
    // The gate's observed status and gaps are those of the default review; only the policy verdict is added.
    expect(c).toMatchObject({ status: "INCONCLUSIVE", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED", gaps: gate(plain, "GateC_Vulnerabilities").gaps });
    expect(c.blockers).toContain(`${COVERAGE_GAP} (requireCompleteVulnerabilityCoverage)`);
    expect(c.vulnerabilityCoverage).toEqual({ ...gate(plain, "GateC_Vulnerabilities").vulnerabilityCoverage, requireComplete: true });
    expect(without(osvRun(strict), "record")).toEqual(without(osvRun(plain), "record"));
    expect(entry(strict)).toEqual(entry(plain));
    expect(strict.findings).toEqual(plain.findings);
    // Gate A (dependency evidence) is not involved.
    expect(gate(strict, "GateA_Inventory")).toMatchObject({ isReady: true });
    const rc = receipt(strict);
    expect(rc).toMatchObject({ status: "NOT_READY", require_complete_vulnerability_coverage: true, vulnerability_coverage_complete: false });
    expect(rc.policy_outcome).toMatchObject({ met: false });
    expect(rc.scanner_findings.vulnerabilities).toEqual([FINDING]);
  });

  it("requireCompleteDependencyEvidence does not block on scanner ecosystem coverage: repository dependency evidence only", async () => {
    const plain = await partialReview();
    const deps = await partialReview({ requireCompleteDependencyEvidence: true });
    // Same readiness as the default review: the unanalyzed Pub ecosystem is not a dependency evidence gap.
    expect(deps.evaluation.isReady).toBe(plain.evaluation.isReady);
    expect(deps.evaluation.readiness.determined_by).toEqual(plain.evaluation.readiness.determined_by);
    expect(gate(deps, "GateA_Inventory").blockers.join("\n")).not.toContain("did not analyze them");
    expect(gate(deps, "GateC_Vulnerabilities")).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [] });
    expect(receipt(deps)).toMatchObject({ require_complete_dependency_evidence: true, require_complete_vulnerability_coverage: false });
  });

  it("a vulnerability scanner that did not complete is a coverage gap too: limited by default, blocking under the policy", async () => {
    const outputs = { trivy: { stdout: "{\"Results\":[]}" } };
    const plain = await review(tree(NPM), harness({ outputs }));
    const strict = await review(tree(NPM), harness({ outputs }), { policy: { requireCompleteVulnerabilityCoverage: true } });
    expect(gate(plain, "GateC_Vulnerabilities").vulnerabilityCoverage).toEqual({ complete: false, requireComplete: false,
      gaps: [{ tool: "trivy", kind: "SCANNER_NOT_COMPLETED", subject: "trivy" }] });
    expect(plain.evaluation.isReady).toBe(true);
    expect(strict.evaluation).toMatchObject({ isReady: false, readiness: { determined_by: ["CALLER_POLICY"] } });
    expect(gate(strict, "GateC_Vulnerabilities")).toMatchObject({ status: gate(plain, "GateC_Vulnerabilities").status, reasonCode: "POLICY_BLOCKER_ENFORCED" });
    expect(strict.runs.find((x) => x.tool === "trivy")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "MALFORMED_OUTPUT" });
  });

  it("complete coverage never blocks under the policy", async () => {
    const r = await review(tree(NPM), harness(), { policy: { requireCompleteVulnerabilityCoverage: true } });
    expect(gate(r, "GateC_Vulnerabilities")).toMatchObject({ status: "PASS", isReady: true, vulnerabilityCoverage: { complete: true, requireComplete: true, gaps: [] } });
    expect(r.evaluation.readiness.determined_by).not.toContain("CALLER_POLICY");
  });

  it("the option defaults to false, is a plain boolean, and changes the policy hash", () => {
    const base = normalizePolicyConfig().config!;
    const strict = normalizePolicyConfig({ requireCompleteVulnerabilityCoverage: true }).config!;
    expect(base.requireCompleteVulnerabilityCoverage).toBe(false);
    expect(strict.requireCompleteVulnerabilityCoverage).toBe(true);
    expect(strict.policyHash).not.toBe(normalizePolicyConfig({}).config!.policyHash);
    expect(normalizePolicyConfig({ requireCompleteVulnerabilityCoverage: "yes" } as never).error).toBe("requireCompleteVulnerabilityCoverage must be a boolean");
  });
});
