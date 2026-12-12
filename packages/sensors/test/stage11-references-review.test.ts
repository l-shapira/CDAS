/**
 * Reference evidence in the production review (Phase 2 wiring; Gate B directive sections 8-9; user decisions 2026-10-22). The
 * reference records are in the cdas.stage11_review.v2 review, Gate A reports their gaps (referenceCoverage), the receipt carries the gap
 * list only. Reference gaps never block by default; requireCompleteDependencyEvidence blocks only on the gaps
 * REFERENCE_STRICT_BLOCKING_POLICY names (REF_TARGET_ABSENT, REF_MUTABLE, with no lockfile exception), never merely because a
 * reference is remote or unverified, and never rewrites the reference evidence. No Docker daemon: injected sandbox results.
 */
import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import type { Stage11Review } from "../src/stage11-review.js";
import { stage11ReceiptConsistencyProblems, stage11ReceiptFor, type Stage11Receipt } from "../src/stage11-receipt.js";
import { REFERENCE_GAP_KINDS, REFERENCE_STRICT_BLOCKING_POLICY, type GateResult } from "../src/stage11-gates.js";
import { STAGE11_REASON_CODES } from "../src/stage11-vocab.js";
import { NPM, T0, harness, review, tree } from "./stage11-harness.js";

const PIN = "0123456789abcdef0123456789abcdef01234567";
const PASSWORD = "s3cretPassw0rd";
/** Reference fixtures beside the NPM project: every one is a declaration, none is code CDAS executes. */
const REFS = {
  ...NPM,
  ".gitmodules": '[submodule "absent"]\n\tpath = vendor/absent\n\turl = https://example.test/absent.git\n' +
    '[submodule "present"]\n\tpath = vendor/present\n\turl = https://example.test/present.git\n',
  "vendor/present/lib.js": "module.exports = function add(a, b) { return a + b; };\n",
  "CMakeLists.txt": "cmake_minimum_required(VERSION 3.24)\nproject(p)\ninclude(FetchContent)\n" +
    `FetchContent_Declare(pinned GIT_REPOSITORY https://example.test/pinned.git GIT_TAG ${PIN})\n` +
    `FetchContent_Declare(moving GIT_REPOSITORY https://ci:${PASSWORD}@example.test/moving.git GIT_TAG main)\n`,
};
/** Only gaps that do not block under the strict policy: a present submodule (pinned commit unread) and a remote pinned to a commit. */
const NON_BLOCKING = {
  ...NPM,
  ".gitmodules": '[submodule "present"]\n\tpath = vendor/present\n\turl = https://example.test/present.git\n',
  "vendor/present/lib.js": "module.exports = function add(a, b) { return a + b; };\n",
  "CMakeLists.txt": `include(FetchContent)\nFetchContent_Declare(pinned GIT_REPOSITORY https://example.test/pinned.git GIT_TAG ${PIN})\n`,
};

const gate = (r: Stage11Review, g: GateResult["gate"]): GateResult => r.evaluation.gateResults.find((x) => x.gate === g)!;
const receipt = (r: Stage11Review): Stage11Receipt => stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
const ref = (r: Stage11Review, name: string) => r.references.references.find((x) => x.name === name)!;
const STRICT = { requireCompleteDependencyEvidence: true };

/** The exact gap list for REFS (sorted by file, field, kind, name, target as the module sorts records). */
const REFS_GAPS = [
  { file: ".gitmodules", field: "line 1: submodule \"absent\"", kind: "GIT_SUBMODULE", target: "vendor/absent <- https://example.test/absent.git", code: "REF_TARGET_ABSENT", strict_blocking: true },
  { file: ".gitmodules", field: "line 1: submodule \"absent\"", kind: "GIT_SUBMODULE", target: "vendor/absent <- https://example.test/absent.git", code: "REF_UNVERIFIED", strict_blocking: false },
  { file: ".gitmodules", field: "line 4: submodule \"present\"", kind: "GIT_SUBMODULE", target: "vendor/present <- https://example.test/present.git", code: "REF_UNVERIFIED", strict_blocking: false },
];

describe("reference evidence in the review (cdas.stage11_review.v2) and Gate A", () => {
  it("the review is v2, records every reference, and Gate A reports the gaps without blocking accessible code (default)", async () => {
    const r = await review(tree(REFS), harness());
    expect(r.schema).toBe("cdas.stage11_review.v2");
    // Separately versioned contracts: the embedded gate evaluation carries its own schema.
    expect(r.evaluation.schemaVersion).toBe("cdas.stage11_gates.v2");
    expect(r.references.references.map((x) => [x.kind, x.name, x.snapshot.status, x.analysis.status, x.gaps.map((g) => g.code)])).toEqual([
      ["GIT_SUBMODULE", "absent", "ABSENT", "NOT_PERFORMED", ["REF_TARGET_ABSENT", "REF_UNVERIFIED"]],
      ["GIT_SUBMODULE", "present", "INCLUDED", "ANALYZED", ["REF_UNVERIFIED"]],
      ["BUILD_DOWNLOAD", "pinned", "OUTSIDE", "NOT_PERFORMED", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]],
      ["BUILD_DOWNLOAD", "moving", "OUTSIDE", "NOT_PERFORMED", ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]],
    ]);
    const a = gate(r, "GateA_Inventory");
    expect(a).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [] });
    expect(a.reasonCode).toBeUndefined();
    expect(a.referenceCoverage).toMatchObject({ complete: false, requireComplete: false, blockingPolicy: REFERENCE_STRICT_BLOCKING_POLICY.version, references: 4, notes: [] });
    expect(a.summary).toMatch(/reference evidence incomplete: 4 reference\(s\) with gaps; conclusions about those references are INCONCLUSIVE; the source review is not blocked$/);
    // Accessible code is still reviewed: the substantive analysis completed and the review is ready.
    expect(gate(r, "GateS_SourceAnalysis").isReady).toBe(true);
    expect(r.analyses.find((e) => e.analysis_id === "cdas.source.node-dataflow")).toMatchObject({ completed: true, source_level: "A" });
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    expect(r.evaluation.limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^GateA_Inventory is INCONCLUSIVE without blocking the review: .*reference evidence incomplete/)]));
  });

  it("a missing target is never represented as reviewed; a remote target's implementation is not claimed as analyzed (tests 2, 3)", async () => {
    const r = await review(tree(REFS), harness());
    expect(ref(r, "absent")).toMatchObject({ snapshot: { status: "ABSENT", files: 0 }, analysis: { status: "NOT_PERFORMED", level_a: [] }, verification: { status: "NOT_VERIFIED" } });
    for (const n of ["pinned", "moving"]) expect(ref(r, n)).toMatchObject({ snapshot: { status: "OUTSIDE" }, analysis: { status: "NOT_PERFORMED", level_a: [] } });
    expect(ref(r, "present").analysis).toMatchObject({ status: "ANALYZED", level_a: ["cdas.source.node-dataflow"] });
    expect(JSON.stringify(r.references)).not.toMatch(/paywall|private|inaccessible/i);
  });

  it("credentials in a reference URL are redacted in the review, Gate A and the receipt", async () => {
    const r = await review(tree(REFS), harness());
    expect(ref(r, "moving")).toMatchObject({ credentials_redacted: true, target: expect.stringMatching(/^https:\/\/ci:\[REDACTED:[0-9a-f]{8}\]@example\.test\/moving\.git$/) });
    const rc = receipt(r);
    for (const text of [JSON.stringify(r), JSON.stringify(rc)]) expect(text).not.toContain(PASSWORD);
    expect(stage11ReceiptConsistencyProblems(rc, r)).toEqual([]);
  });

  it("the reference gap codes are in the Stage 11 reason-code vocabulary", () => {
    for (const k of REFERENCE_GAP_KINDS) expect((STAGE11_REASON_CODES as Record<string, string>)[k]).toBe(k);
  });
});

describe("strict dependency-completeness policy over reference evidence (test 8)", () => {
  it("blocks only on the strict-blocking gaps (absent target, mutable reference), as CALLER_POLICY, evidence unchanged", async () => {
    const t = tree(REFS);
    const open = await review(t, harness());
    const strict = await review(t, harness(), { policy: STRICT });
    expect(strict.references).toEqual(open.references);
    const a = gate(strict, "GateA_Inventory");
    expect(a).toMatchObject({ status: "INCONCLUSIVE", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED", referenceCoverage: { complete: false, requireComplete: true } });
    expect(a.referenceCoverage!.gaps).toEqual(gate(open, "GateA_Inventory").referenceCoverage!.gaps);
    expect(a.blockers).toEqual([
      expect.stringMatching(/^\[reference evidence\] \.gitmodules line 1: submodule "absent": GIT_SUBMODULE vendor\/absent <- https:\/\/example\.test\/absent\.git: REF_TARGET_ABSENT blocks readiness because requireCompleteDependencyEvidence is set/),
      expect.stringMatching(/^\[reference evidence\] CMakeLists\.txt line 5: FetchContent_Declare\(moving\): BUILD_DOWNLOAD https:\/\/ci:\[REDACTED:[0-9a-f]{8}\]@example\.test\/moving\.git: REF_MUTABLE blocks readiness/),
    ]);
    expect(strict.evaluation).toMatchObject({ isReady: false, status: "NOT_READY" });
    expect(strict.evaluation.readiness.determined_by).toEqual(["CALLER_POLICY"]);
    const rc = receipt(strict);
    expect(rc).toMatchObject({ status: "NOT_READY", require_complete_dependency_evidence: true, reference_evidence_complete: false });
    expect(rc.reference_gaps).toEqual(receipt(open).reference_gaps);
    expect(stage11ReceiptConsistencyProblems(rc, strict)).toEqual([]);
  });

  it("does not block merely because references are remote or unverified", async () => {
    const r = await review(tree(NON_BLOCKING), harness(), { policy: STRICT });
    const a = gate(r, "GateA_Inventory");
    expect(a).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [], referenceCoverage: { complete: false, requireComplete: true } });
    expect(a.referenceCoverage!.gaps.map((g) => [g.code, g.strictBlocking])).toEqual([
      ["REF_UNVERIFIED", false], ["REF_OUT_OF_SCOPE", false], ["REF_UNVERIFIED", false],
    ]);
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    expect(stage11ReceiptConsistencyProblems(receipt(r), r)).toEqual([]);
  });

  it("a lockfile does not excuse a mutable git dependency: its recorded revision is not verified, so REF_MUTABLE still blocks under strict policy", async () => {
    const files = {
      "package.json": JSON.stringify({ name: "a", dependencies: { lodash: "4.17.21", lib: "github:o/lib#main" } }),
      "package-lock.json": JSON.stringify({ name: "a", lockfileVersion: 3, packages: {
        "": { name: "a", dependencies: { lodash: "4.17.21", lib: "github:o/lib#main" } },
        "node_modules/lodash": { version: "4.17.21" },
        "node_modules/lib": { version: "1.0.0", resolved: `git+ssh://git@github.com/o/lib.git#${PIN}` } } }),
      "src/index.js": "console.log(1)\n",
    };
    const r = await review(tree(files), harness(), { policy: STRICT });
    expect(r.dependency_evidence).toMatchObject([{ manifest: "package.json", status: "COVERED", lockParsed: { status: "PARSED" }, graph: { status: "RESOLVED" } }]);
    expect(gate(r, "GateA_Inventory").referenceCoverage!.gaps).toEqual([
      { file: "package.json", field: "dependencies", kind: "GIT_DEPENDENCY", target: "github:o/lib#main", code: "REF_OUT_OF_SCOPE", strictBlocking: false },
      { file: "package.json", field: "dependencies", kind: "GIT_DEPENDENCY", target: "github:o/lib#main", code: "REF_MUTABLE", strictBlocking: true },
      { file: "package.json", field: "dependencies", kind: "GIT_DEPENDENCY", target: "github:o/lib#main", code: "REF_UNVERIFIED", strictBlocking: false },
    ]);
    expect(gate(r, "GateA_Inventory").blockers).toEqual([expect.stringMatching(/^\[reference evidence\] package\.json dependencies: GIT_DEPENDENCY github:o\/lib#main: REF_MUTABLE blocks readiness/)]);
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY" });
    expect(r.evaluation.readiness.determined_by).toEqual(["CALLER_POLICY"]);
    expect(stage11ReceiptConsistencyProblems(receipt(r), r)).toEqual([]);
    // Default policy: the same gaps are reported and nothing blocks; the accessible code is still reviewed.
    const open = await review(tree(files), harness());
    expect(gate(open, "GateA_Inventory").referenceCoverage!.gaps).toEqual(gate(r, "GateA_Inventory").referenceCoverage!.gaps);
    expect(open.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
  });
});

describe("Gate F keeps findings, coverage limitations, integrity failures and caller-policy blocks apart (tests 1, 9)", () => {
  const FINDING = { "src/k.ts": "export const k = 1;\n" };
  const leak = JSON.stringify([{ RuleID: "github-pat", Description: "GitHub PAT", File: "/work/src/k.ts", StartLine: 1, EndLine: 1, Secret: "[REDACTED]", Match: "k=[REDACTED]" }]);

  it("a validated source finding FAILs its gate while reference gaps limit conclusions and the review stays READY_FOR_REVIEW (test 1)", async () => {
    const r = await review(tree({ ...REFS, ...FINDING }), harness({ outputs: { gitleaks: { stdout: leak, exit: 3 } } }));
    expect(gate(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true });
    expect(r.findings.secrets).toEqual([{ rule_id: "github-pat", file: "src/k.ts", line: 1, status: "CANDIDATE_SECRET" }]);
    expect(gate(r, "GateA_Inventory")).toMatchObject({ status: "INCONCLUSIVE", isReady: true });
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    expect(r.evaluation.readiness.determined_by).toEqual([]);
  });

  it("strict policy: only CALLER_POLICY determines NOT_READY; the finding stays a finding and the reference gaps stay evidence", async () => {
    const r = await review(tree({ ...REFS, ...FINDING }), harness({ outputs: { gitleaks: { stdout: leak, exit: 3 } } }), { policy: STRICT });
    expect(gate(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true });
    expect(r.evaluation.readiness.determined_by).toEqual(["CALLER_POLICY"]);
    const c = r.evaluation.readiness.criteria;
    expect(c.find((x) => x.criterion === "EVIDENCE_INTEGRITY")).toMatchObject({ met: true, blockers: [] });
    expect(c.find((x) => x.criterion === "SUBSTANTIVE_SOURCE_ANALYSIS")).toMatchObject({ met: true });
    expect(c.find((x) => x.criterion === "CALLER_POLICY")!.blockers.every((b) => /requireCompleteDependencyEvidence|reference evidence/.test(b))).toBe(true);
  });

  it("an integrity failure (source changed during the review) is SOURCE_IDENTIFIED, not a reference or policy outcome", async () => {
    const r = await review(tree(REFS), harness(), { digestAfter: "0".repeat(64) });
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY" });
    expect(r.evaluation.readiness.determined_by).not.toContain("CALLER_POLICY");
    expect(gate(r, "GateA_Inventory")).toMatchObject({ isReady: true, referenceCoverage: { complete: false, requireComplete: false } });
  });
});

describe("receipt consistency over reference evidence", () => {
  it("rejects a receipt whose reference completeness, gap list, strict-policy readiness or targets disagree with the review", async () => {
    const r = await review(tree(REFS), harness());
    const rc = receipt(r);
    expect(rc.reference_gaps.filter((g) => g.file === ".gitmodules")).toEqual(REFS_GAPS);
    expect(stage11ReceiptConsistencyProblems(rc, r)).toEqual([]);
    expect(stage11ReceiptConsistencyProblems({ ...rc, reference_evidence_complete: true }, r)).toEqual([
      "reference_evidence_complete is true but the review's reference evidence is incomplete", "reference_evidence_complete with reference gaps listed"]);
    expect(stage11ReceiptConsistencyProblems({ ...rc, reference_gaps: rc.reference_gaps.slice(1) }, r)).toEqual(["reference_gaps differ from the review's reference records"]);
    expect(stage11ReceiptConsistencyProblems({ ...rc, require_complete_dependency_evidence: true }, r)).toEqual([
      "READY_FOR_REVIEW with a strict-blocking reference gap although requireCompleteDependencyEvidence is set"]);
    const leaked = rc.reference_gaps.map((g) => (g.target.includes("moving") ? { ...g, target: `https://ci:${PASSWORD}@example.test/moving.git` } : g));
    expect(stage11ReceiptConsistencyProblems({ ...rc, reference_gaps: leaked }, r)).toEqual([
      "reference_gaps differ from the review's reference records", "reference gap target in CMakeLists.txt carries an unredacted credential"]);
  });

  it("a review with no references is complete within the stated discovery scope, never beyond it", async () => {
    const r = await review(tree(NPM), harness());
    const a = gate(r, "GateA_Inventory");
    expect(a).toMatchObject({ status: "PASS", referenceCoverage: { complete: true, references: 0, gaps: [], notes: [] } });
    expect(a.limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^\[reference evidence\] scope: .*not read: lockfile-recorded resolutions/)]));
    expect(receipt(r)).toMatchObject({ reference_evidence_complete: true, reference_gaps: [] });
  });
});
