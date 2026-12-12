/**
 * Stage 11 source analysis and the readiness contract (user decisions 2026-10-22): READY_FOR_REVIEW needs a completed Level A
 * (substantive implementation) source analysis bound to the reviewed source; discovery, supporting checks and supply-chain scanners
 * never substitute; incomplete coverage limits conclusions without blocking; untrustworthy evidence blocks. Findings (source rule
 * failures, confirmed secrets) are reported with the review still ready unless the caller's explicit policy says otherwise.
 * The source analyses are the real in-process analyzers (no Docker): Node dataflow, Python structure, C# Roslyn syntax, C++ structure.
 */
import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import { runReviewSourceAnalyses } from "@cdas/repo-intel";
import type { Stage11Review } from "../src/stage11-review.js";
import { stage11ReceiptFor } from "../src/stage11-receipt.js";
import { STAGE11_ANALYSIS_REGISTRY } from "../src/stage11-analyses.js";
import { evaluateStage11Gates, type Stage11EvaluationContext } from "../src/stage11-gates.js";
import { NPM, T0, harness, review, tree, type Harness } from "./stage11-harness.js";
import { BOUND, completedInventory, inventoryEntry } from "./stage11-inventory-fixture.js";
import { syntheticCleanAdvisory } from "./advisory-helpers.js";

const entry = (r: Stage11Review, id: string) => r.analyses.find((e) => e.analysis_id === id)!;
const gate = (r: Stage11Review, g: string) => r.evaluation.gateResults.find((x) => x.gate === g)!;
const receiptStatus = (r: Stage11Review) => stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0)).status;
const noDocker = (): Harness => harness({ probe: false });
const LOCK_ONLY = { "package.json": NPM["package.json"], "package-lock.json": NPM["package-lock.json"] };
const CPP_GETS = "#include <cstdio>\nint main() { char b[8]; gets(b); return 0; }\n";

describe("Level A source analysis decides the readiness minimum, without Docker", () => {
  // [name, files, Level A analysis, its status, Gate S status, summary]. Python's risky calls are observations (PASS); C++ stays
  // INCONCLUSIVE because its own ledger keeps the preprocessor-dependent parts open; JS/TS Gate S is INCONCLUSIVE for ESLint/tsc.
  const cases: [string, Record<string, string>, string, string, string, RegExp][] = [
    ["JS/TS (Stage 6 dataflow)", NPM, "cdas.source.node-dataflow", "PASS", "INCONCLUSIVE", /^Syntax-only dataflow over 1 module\(s\)/],
    ["Python (structure and call observations)", { "app/main.py": "import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n" }, "cdas.source.python-structure", "PASS", "PASS",
      /^Syntax and structure of 1 Python file\(s\): .* 1 risky-call observation\(s\) \(syntax candidates, not confirmed findings/],
    ["C# (Roslyn syntax)", { "Api/C.cs": "[ApiController]\n[Route(\"api\")]\npublic class C : ControllerBase { [HttpGet(\"x\")] public int G() => 1; }\n" }, "cdas.source.csharp-syntax", "PASS", "PASS",
      /^Roslyn syntax-only analysis of 1 C# file\(s\)/],
    ["C++ (structure)", { "src/a.cpp": CPP_GETS }, "cdas.source.cpp-structure", "FAIL", "FAIL", /^Syntax-only analysis of 1 C\+\+ file\(s\)/],
  ];
  for (const [name, files, id, status, gateS, summary] of cases)
    it(`${name}: READY_FOR_REVIEW with every scanner NOT_PERFORMED (no Docker), the scanners listed as limitations`, async () => {
      const r = await review(tree(files), noDocker());
      expect(entry(r, id)).toMatchObject({ source_level: "A", applicability: "APPLICABLE", status, completed: true, reason_code: null, binding: { bound_to_review: true },
        summary: expect.stringMatching(summary) });
      expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: gateS, isReady: true });
      expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
      expect(r.runs.filter((x) => x.outcome !== "NOT_APPLICABLE").every((x) => x.outcome === "NOT_PERFORMED" && x.reasonCode === "CONTAINMENT_UNAVAILABLE")).toBe(true);
      expect(r.analyses.filter((e) => e.analysis_class === "SECRETS" || e.analysis_class === "DEPENDENCY_VULNERABILITY").every((e) => !e.completed && e.status !== "PASS")).toBe(true);
      expect(gate(r, "GateB_Secrets").status).toBe("NOT_PERFORMED");
      expect(r.evaluation.summary).toMatch(/READY_FOR_REVIEW is not proof that the code is safe/);
      const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
      expect(receipt.status).toBe("READY_FOR_REVIEW");
      expect(receipt.analysis_inventory.map((e) => e.analysis_id)).toEqual(STAGE11_ANALYSIS_REGISTRY.map((x) => x.analysis_id));
    });

  it("the C++ risky call (gets) is retained as a finding and does not force NOT_READY", async () => {
    const r = await review(tree({ "src/a.cpp": CPP_GETS }), noDocker());
    // The analyzer cannot resolve the callee (no preprocessing or name lookup), so it reports it by name as a FAIL with the name-only caveat in the message.
    expect(entry(r, "cdas.source.cpp-structure").findings).toEqual([expect.objectContaining({ kind: "FINDING", rule_id: "CDAS-CPP-GETS-CALL", status: "FAIL",
      origin_class: "production", path: "src/a.cpp", line: 2 })]);
    expect(gate(r, "GateS_SourceAnalysis").gaps).toEqual([]); // a FAIL is a finding, not a coverage gap
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    expect(receiptStatus(r)).toBe("READY_FOR_REVIEW");
  });

  it("ESLint and tsc (NOT_PERFORMED: repository code), scorecard (never executed) and the native sensor (not integrated) never downgrade a valid review", async () => {
    const r = await review(tree({ ...NPM, "src/b.ts": "export const b = (x: string): string => x;\n", "CMakeLists.txt": "project(a)\n", "native/a.cpp": "int f() { return 1; }\n" }), noDocker());
    expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "PASS", completed: true });
    expect(entry(r, "cdas.source.cpp-structure")).toMatchObject({ status: "INCONCLUSIVE", completed: true });
    expect(entry(r, "cdas.support.eslint")).toMatchObject({ source_level: "B", status: "NOT_PERFORMED", completed: false, reason_code: "REPOSITORY_CODE_EXECUTION_REQUIRED" });
    expect(entry(r, "cdas.support.tsc")).toMatchObject({ source_level: "B", status: "NOT_PERFORMED", completed: false, reason_code: "REPOSITORY_CODE_EXECUTION_REQUIRED" });
    expect(entry(r, "cdas.ci.scorecard")).toMatchObject({ status: "NOT_PERFORMED", completed: false, reason_code: "SCORECARD_NOT_EXECUTED" });
    expect(entry(r, "cdas.native.supply-chain")).toMatchObject({ applicability: "APPLICABLE", status: "NOT_PERFORMED", completed: false, reason_code: "EXECUTION_NOT_INTEGRATED" });
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
    expect(r.evaluation.limitations).toEqual(expect.arrayContaining([
      expect.stringMatching(/^Analysis cdas\.support\.eslint is NOT_PERFORMED without blocking the review \(REPOSITORY_CODE_EXECUTION_REQUIRED\)/),
      expect.stringMatching(/^Analysis cdas\.ci\.scorecard is NOT_PERFORMED without blocking the review \(SCORECARD_NOT_EXECUTED\)/),
      expect.stringMatching(/^Analysis cdas\.native\.supply-chain is NOT_PERFORMED without blocking the review \(EXECUTION_NOT_INTEGRATED\)/)]));
    expect(receiptStatus(r)).toBe("READY_FOR_REVIEW");
  });
});

describe("no substantive source analysis: NOT_READY, with every validated result and limitation still returned", () => {
  it("a repository with no implementation code (manifests and a lockfile): every scanner completes, but nothing implementation-level was analysed", async () => {
    const r = await review(tree(LOCK_ONLY), harness());
    expect(r.runs.filter((x) => x.outcome !== "NOT_APPLICABLE").every((x) => x.outcome === "PASS")).toBe(true);
    expect(r.analyses.filter((e) => e.source_level === "A").every((e) => e.status === "NOT_APPLICABLE" && e.reason_code === "NOT_APPLICABLE_TO_TARGET")).toBe(true);
    expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: "NOT_PERFORMED", isReady: false, reasonCode: "NO_SUBSTANTIVE_SOURCE_ANALYSIS",
      summary: expect.stringMatching(/no registered Level A analysis applies to the bound tree; supporting checks, discovery and supply-chain scanners do not make a code review/) });
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS", readiness: { determined_by: ["SUBSTANTIVE_SOURCE_ANALYSIS"] } });
    // The validated scanner results are kept and reported.
    expect(gate(r, "GateC_Vulnerabilities").status).toBe("PASS");
    expect(r.evaluation.summary).toMatch(/criteria not met: SUBSTANTIVE_SOURCE_ANALYSIS\. Validated results and limitations are still reported/);
    expect(receiptStatus(r)).toBe("NOT_READY");
  });

  it("only unsupported code (Go): NOT_READY, the Go code named as unexamined, never covered by another analysis", async () => {
    const r = await review(tree({ ...LOCK_ONLY, "cmd/main.go": "package main\nfunc main() {}\n", "web/App.vue": "<template/>" }), harness());
    expect(r.unexamined_source.map((u) => `${u.language}:${u.files}`)).toEqual(["Go:1", "Vue:1"]);
    expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: "NOT_PERFORMED", isReady: false, reasonCode: "NO_SUBSTANTIVE_SOURCE_ANALYSIS", summary: expect.stringMatching(/\(Go, Vue code is unexamined\)/) });
    expect(r.evaluation).toMatchObject({ status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS" });
    expect(receiptStatus(r)).toBe("NOT_READY");
  });

  it("Go next to analysed code: the review is READY and the Go code is still named as unexamined", async () => {
    const r = await review(tree({ ...NPM, "cmd/main.go": "package main\nfunc main() {}\n" }), harness());
    expect(r.unexamined_source.map((u) => `${u.language}:${u.files}`)).toEqual(["Go:1"]);
    expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: "INCONCLUSIVE", isReady: true });
    expect(r.evaluation.limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^Unexamined source: 1 Go file\(s\) \(cmd\/main\.go\)/)]));
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
  });

  it("Python with the parser unavailable: the structure analysis is NOT_PERFORMED (PARSER_UNAVAILABLE) and syntax-only never substitutes", async () => {
    const h = harness({ probe: false });
    h.deps.runSourceAnalyses = (root, o) => runReviewSourceAnalyses(root, { ...o, pythonParser: null });
    const r = await review(tree({ "a.py": "x = 1\n" }), h);
    expect(entry(r, "cdas.source.python-structure")).toMatchObject({ status: "NOT_PERFORMED", completed: false, reason_code: "PARSER_UNAVAILABLE" });
    expect(entry(r, "cdas.support.python-syntax")).toMatchObject({ status: "NOT_PERFORMED", completed: false });
    expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: "NOT_PERFORMED", isReady: false, reasonCode: "NO_SUBSTANTIVE_SOURCE_ANALYSIS",
      summary: expect.stringMatching(/cdas\.source\.python-structure NOT_PERFORMED \(PARSER_UNAVAILABLE\)/) });
    expect(r.evaluation).toMatchObject({ status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS", readiness: { determined_by: ["SUBSTANTIVE_SOURCE_ANALYSIS"] } });
    expect(receiptStatus(r)).toBe("NOT_READY");
  });

  it("a failed source inventory: applicability is UNKNOWN (never NOT_APPLICABLE) and nothing is claimed analysed", async () => {
    const h = harness();
    h.deps.runSourceAnalyses = async () => { throw new Error("inventory refused: synthetic failure"); };
    const r = await review(tree(NPM), h);
    expect(r.analyses.filter((e) => e.analysis_class === "SOURCE_CODE").every((e) => e.applicability === "UNKNOWN" && e.status === "NOT_PERFORMED" && !e.completed && e.reason_code === "INVENTORY_FAILED")).toBe(true);
    expect(entry(r, "cdas.source.node-dataflow").summary).toMatch(/inventory refused: synthetic failure/);
    expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: "NOT_PERFORMED", isReady: false, reasonCode: "NO_SUBSTANTIVE_SOURCE_ANALYSIS" });
    expect(r.evaluation).toMatchObject({ status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS" });
    expect(receiptStatus(r)).toBe("NOT_READY");
  });
});

describe("source binding: a source analysis of other content is never combined with the review", () => {
  it("an analysed file whose content differs from the review's bound tree: SOURCE_BINDING_MISMATCH, NOT_READY (SOURCE_IDENTIFIED and no substantive analysis)", async () => {
    const t = tree(NPM);
    // The review's bound tree says src/index.js had other content than what the source analyses read.
    const files = t.files.map((f) => (f.path === "src/index.js" ? { ...f, sha256: "0".repeat(64) } : f));
    const r = await review({ root: t.root, files }, harness());
    expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "NOT_PERFORMED", completed: false, reason_code: "SOURCE_BINDING_MISMATCH", binding: { bound_to_review: false } });
    expect(gate(r, "GateS_SourceAnalysis")).toMatchObject({ status: "FAIL", isReady: false, reasonCode: "SOURCE_BINDING_MISMATCH" });
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY", reason: "SOURCE_BINDING_MISMATCH", readiness: { determined_by: ["SOURCE_IDENTIFIED", "SUBSTANTIVE_SOURCE_ANALYSIS"] } });
    expect(receiptStatus(r)).toBe("NOT_READY");
  });
});

describe("independent projects and unavailable dependencies", () => {
  it("a project whose private dependency is inaccessible (no lockfile, not installed) limits that dependency's conclusions only", async () => {
    const r = await review(tree({ ...NPM, "svc/package.json": JSON.stringify({ dependencies: { "private-paid-sdk": "^2.0.0" } }), "svc/index.js": "const s = require('private-paid-sdk');\nmodule.exports = s;\n" }), harness());
    expect(gate(r, "GateA_Inventory")).toMatchObject({ status: "INCONCLUSIVE", isReady: true });
    expect(entry(r, "cdas.source.node-dataflow")).toMatchObject({ status: "PASS", completed: true, scope: { examined: 2 } });
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
    // The unavailable dependency is not a finding and its implementation is not claimed reviewed.
    expect(r.findings.vulnerabilities.some((v) => v.package === "private-paid-sdk")).toBe(false);
    expect(receiptStatus(r)).toBe("READY_FOR_REVIEW");
  });
});

describe("evaluated gates: inventory consistency (Gate F), supporting-only results, findings versus readiness", () => {
  const ctx = async (): Promise<Stage11EvaluationContext> => ({ declaredManifests: [], inventoriedManifests: [], nativeConfigFiles: [], gitleaksFindings: [], isGitleaksCompleted: true,
    isSecretScanScoped: true, dependencyRecords: [], isVulnerabilityScanCompleted: true, isEvidenceCurrent: true, advisoryCheckResult: await syntheticCleanAdvisory() });
  const at = async (inv: Stage11EvaluationContext["analysisInventory"], extra: Partial<Stage11EvaluationContext> = {}) =>
    evaluateStage11Gates({ ...(await ctx()), analysisInventory: inv, ...extra });
  const gateOf = (r: Awaited<ReturnType<typeof at>>, g: string) => r.gateResults.find((x) => x.gate === g)!;

  it("baseline: complete and consistent is READY", async () => {
    expect(await at(completedInventory())).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
  });

  it("an unregistered, missing or duplicated analysis, or no inventory at all, fails ANALYSIS_INVENTORY_REPORTED", async () => {
    const extra = { ...inventoryEntry("cdas.source.node-dataflow"), analysis_id: "cdas.source.semgrep" };
    let r = await at([...completedInventory(), extra]);
    expect(r).toMatchObject({ isReady: false, status: "NOT_READY", readiness: { determined_by: ["ANALYSIS_INVENTORY_REPORTED"] } });
    expect(r.blockers).toEqual([expect.stringMatching(/^Analysis cdas\.source\.semgrep is not registered/)]);
    r = await at(completedInventory().filter((e) => e.analysis_id !== "cdas.ci.scorecard"));
    expect(r.readiness.determined_by).toEqual(["ANALYSIS_INVENTORY_REPORTED"]);
    expect(r.blockers).toEqual([expect.stringMatching(/cdas\.ci\.scorecard appears 0 times/)]);
    r = await at([...completedInventory(), inventoryEntry("cdas.ci.scorecard", { status: "NOT_PERFORMED", completed: false, reason_code: "SCORECARD_NOT_EXECUTED" })]);
    expect(r.readiness.determined_by).toEqual(["ANALYSIS_INVENTORY_REPORTED"]);
    expect(r.blockers).toEqual([expect.stringMatching(/cdas\.ci\.scorecard appears 2 times/)]);
    r = await at(undefined);
    expect(r).toMatchObject({ isReady: false, reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS", readiness: { determined_by: ["SUBSTANTIVE_SOURCE_ANALYSIS", "ANALYSIS_INVENTORY_REPORTED"] } });
  });

  it("success without completion, or a gate PASS over an analysis that did not complete, is false-success evidence (EVIDENCE_INTEGRITY)", async () => {
    let r = await at(completedInventory({ "cdas.support.eslint": { status: "PASS" } }));
    expect(r.readiness.determined_by).toEqual(["EVIDENCE_INTEGRITY"]);
    expect(r.blockers).toEqual([expect.stringMatching(/^Analysis cdas\.support\.eslint reports PASS without meeting its completion criteria/),
      expect.stringMatching(/^GateS_SourceAnalysis reports PASS, but its analysis cdas\.support\.eslint did not complete/)]);
    r = await at(completedInventory({ "cdas.secrets.gitleaks": { status: "NOT_PERFORMED", completed: false, reason_code: "PROCESS_ERROR" } }));
    expect(r.blockers).toEqual([expect.stringMatching(/^GateB_Secrets reports PASS, but its analysis cdas\.secrets\.gitleaks did not complete/)]);
    expect(r.readiness.determined_by).toEqual(["EVIDENCE_INTEGRITY"]);
    r = await at(completedInventory({ "cdas.source.node-dataflow": { result_sha256: null } }));
    expect(r.blockers).toEqual([expect.stringMatching(/node-dataflow reports completion without a result hash and source binding/)]);
    expect(r.readiness.determined_by).toEqual(["EVIDENCE_INTEGRITY"]);
  });

  it("supporting-only results (ESLint, tsc, Python syntax, discovery, every scanner) cannot satisfy the substantive-analysis requirement", async () => {
    const supporting = { applicability: "APPLICABLE", status: "PASS", completed: true, reason_code: null, binding: BOUND, result_sha256: "d".repeat(64) } as const;
    const r = await at(completedInventory({
      "cdas.source.node-dataflow": { status: "NOT_PERFORMED", completed: false, reason_code: "ANALYZER_ERROR", binding: null, result_sha256: null },
      "cdas.support.eslint": supporting, "cdas.support.tsc": supporting, "cdas.support.python-syntax": supporting,
    }));
    expect(gateOf(r, "GateS_SourceAnalysis")).toMatchObject({ status: "NOT_PERFORMED", isReady: false, reasonCode: "NO_SUBSTANTIVE_SOURCE_ANALYSIS" });
    for (const g of ["GateB_Secrets", "GateC_Vulnerabilities"]) expect(gateOf(r, g).status).toBe("PASS");
    expect(r).toMatchObject({ isReady: false, status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS", readiness: { determined_by: ["SUBSTANTIVE_SOURCE_ANALYSIS"] } });
  });

  it("a validated source rule failure: the analysis and Gate S FAIL, the review stays READY_FOR_REVIEW", async () => {
    const finding = { kind: "FINDING", rule_id: "CDAS-DF-CMD-INJECTION", status: "FAIL", origin_class: "production", path: "src/index.js", line: 1, message: "synthetic" };
    const r = await at(completedInventory({ "cdas.source.node-dataflow": { status: "FAIL", findings: [finding] as never, findings_total: 1 } }));
    expect(gateOf(r, "GateS_SourceAnalysis")).toMatchObject({ status: "FAIL", isReady: true, summary: expect.stringMatching(/1 validated production rule failure\(s\) reported for review \(not blocking/) });
    expect(r).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
  });

  it("a confirmed secret: Gate B FAIL with the finding, the review READY_FOR_REVIEW; blockOnSecretFindings alone makes it NOT_READY (CALLER_POLICY)", async () => {
    const secret = { ruleId: "github-pat", description: "GitHub PAT", file: "config/app.env", startLine: 3, endLine: 3, redactedSecret: "[REDACTED:github-pat]",
      redactedMatch: "[REDACTED:github-pat]", isConfirmed: true, secret: "[REDACTED:github-pat]", status: "CONFIRMED_SECRET" as const, candidate: false };
    const inv = completedInventory({ "cdas.secrets.gitleaks": { status: "FAIL", findings_total: 1 } });
    let r = await at(inv, { gitleaksFindings: [secret] as never });
    expect(gateOf(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true, limitations: [expect.stringMatching(/^CONFIRMED_SECRET finding in config\/app\.env:3 \[Rule: github-pat\]/)] });
    expect(r).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", readiness: { determined_by: [] } });
    r = await at(inv, { gitleaksFindings: [secret] as never, policy: { blockOnSecretFindings: true } });
    expect(gateOf(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED" });
    expect(r).toMatchObject({ isReady: false, status: "NOT_READY", readiness: { determined_by: ["CALLER_POLICY"] } });
  });

  it("each stricter caller option fails only CALLER_POLICY, and the underlying analysis outcome is not rewritten", async () => {
    const vuln = [{ recordId: "r", ecosystem: "npm" as const, packageName: "lodash", resolvedVersion: "4.17.20",
      vulnerabilities: [{ id: "CVE-1", severity: "CRITICAL", reachability: "UNKNOWN" as never, fixAvailability: "UNKNOWN" as never, sourceTool: "trivy" }] }];
    const r = await at(completedInventory(), { dependencyRecords: vuln as never, policy: { policyMode: "EXPLICIT_POLICY", blockingSeverities: ["CRITICAL"] } });
    expect(r).toMatchObject({ isReady: false, reason: "POLICY_BLOCKER_ENFORCED", readiness: { determined_by: ["CALLER_POLICY"] } });
    // Gate S keeps its own outcome (INCONCLUSIVE: the baseline's ESLint/tsc NOT_PERFORMED).
    expect(gateOf(r, "GateS_SourceAnalysis")).toMatchObject({ status: "INCONCLUSIVE", isReady: true });
  });
});
