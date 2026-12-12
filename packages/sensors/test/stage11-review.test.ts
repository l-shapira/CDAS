import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { OFFICIAL_SCANNER_MANIFESTS } from "@cdas/runner";
import { depCheckNvdTimestamps, discoverStage11, stage11ScanArgv, zizmorAlertsFromOutput, type Stage11Review } from "../src/stage11-review.js";
import { fixedClock } from "@cdas/core";
import { scannerExecutionRecordProblems } from "../src/scanner-execution-record.js";
import { stage11ReceiptFor } from "../src/stage11-receipt.js";
import { ZIZMOR_API_AUDITS } from "../src/stage11-gates.js";
import { GITLEAKS_PINNED_CONFIG, gitleaksPinnedConfigPath } from "../src/gitleaks-pinned-config.js";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { recordedScannersAdvisory, staleAdvisory } from "./advisory-helpers.js";
import { DEPCHECK_OK, IMAGE, NPM, T0, TRIVY_OK, ZIZMOR_OK, approvedCatalog, harness, review, tree, type Harness } from "./stage11-harness.js";

const gate = (r: Stage11Review, g: string) => r.evaluation.gateResults.find((x) => x.gate === g)!;
const run = (r: Stage11Review, t: string) => r.runs.find((x) => x.tool === t)!;

describe("Stage 11 discovery (bound file list x CDAS patterns)", () => {
  it("declares lockfiles, finds manifests without lockfiles, workflows, native configs, and excludes dependency trees", () => {
    const t = tree({
      ...NPM,
      // A root lock exists, but the root declares no workspaces: it is NOT proven to cover this manifest.
      "packages/web/package.json": JSON.stringify({ dependencies: { react: "18.0.0" } }),
      "tools/x/package.json": JSON.stringify({ name: "x", scripts: { a: "b" } }), // declares no dependencies
      "svc/App.csproj": '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>',
      "rust/Cargo.toml": "[package]\nname='r'\n[dependencies]\nserde='1'\n",
      "native/CMakeLists.txt": "project(x)\n",
      ".gitmodules": "[submodule \"a\"]\n",
      ".github/workflows/ci.yml": "on: push\n",
      "node_modules/lodash/package.json": "{}",
    });
    const d = discoverStage11(t.root, t.files);
    expect(d.declared).toEqual([{ path: "package-lock.json", ecosystem: "npm" }]);
    expect(d.missingLockfiles.sort()).toEqual(["packages/web/package.json", "rust/Cargo.toml", "svc/App.csproj"]);
    expect(d.lockCoverage.find((c) => c.manifest === "packages/web/package.json")).toMatchObject({ status: "MISSING", reason: "packages/web is not a workspace of package.json" });
    // tools/x declares nothing: recorded, not a gap, not dropped
    expect(d.noDeclarations).toEqual([{ manifest: "tools/x/package.json", ecosystem: "npm", files: ["tools/x/package.json"],
      reason: "tools/x/package.json declares nothing in dependencies, devDependencies, optionalDependencies, peerDependencies (bundled and install-script downloads are not assessed)" }]);
    expect(d.workflows).toEqual([".github/workflows/ci.yml"]);
    expect(d.nativeConfigs.sort()).toEqual([".gitmodules", "native/CMakeLists.txt"]);
    expect(d.excluded).toEqual(["node_modules/lodash/package.json"]);
    expect(d.unneutralisedScannerConfig).toEqual([]);
  });

  it("excluding node_modules cannot hide a missing lockfile: locks inside dependency trees satisfy nothing and are not declared", () => {
    const t = tree({
      "package.json": JSON.stringify({ dependencies: { lodash: "4.17.21" } }),
      "node_modules/.package-lock.json": "{}",
      "node_modules/lodash/package-lock.json": "{}",
      "app/node_modules/package-lock.json": "{}",
      "app/package.json": JSON.stringify({ dependencies: { react: "18.0.0" } }),
    });
    const d = discoverStage11(t.root, t.files);
    expect(d.declared).toEqual([]);
    expect(d.missingLockfiles.sort()).toEqual(["app/package.json", "package.json"]);
    expect(d.excluded.sort()).toEqual(["app/node_modules/package-lock.json", "node_modules/.package-lock.json", "node_modules/lodash/package-lock.json"]);
  });

  it("names repository files that would silently change scanner rules and cannot be disabled by flag", () => {
    const t = tree({ ".gitleaks.toml": "[allowlist]\npaths=['.*']\n", ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v4 # zizmor: ignore[artipacked]\n" });
    const d = discoverStage11(t.root, t.files);
    expect(d.unneutralisedScannerConfig.map((c) => `${c.tool}:${c.file}`)).toEqual(["zizmor:.github/workflows/ci.yml"]);
    // The repository's gitleaks config is overridden by the CDAS-pinned one: recorded with its hash, never used.
    expect(d.overriddenScannerConfig).toEqual([{ tool: "gitleaks", file: ".gitleaks.toml", sha256: t.files.find((f) => f.path === ".gitleaks.toml")!.sha256,
      effect: `not used: gitleaks runs with --config /opt/cdas-config/gitleaks.toml (gitleaks-default@v8.21.2, sha256 ${GITLEAKS_PINNED_CONFIG.sha256})` }]);
  });

  it("a manifest that changed after binding is reported, never read as declaring nothing", () => {
    const t = tree({ "package.json": "{}" });
    t.files[0]!.sha256 = "0".repeat(64);
    const d = discoverStage11(t.root, t.files);
    expect(d.missingLockfiles).toEqual(["package.json"]);
    expect(d.noDeclarations).toEqual([]);
    expect(d.lockCoverage[0]).toMatchObject({ manifest: "package.json", status: "MALFORMED", declaration: { status: "MALFORMED" }, reason: expect.stringMatching(/package\.json: changed after it was bound/) });
  });
});

describe("Stage 11 scan argv neutralises repository-supplied scanner configuration", () => {
  it("trivy, osv-scanner, gitleaks and zizmor flags", () => {
    const trivy = stage11ScanArgv("trivy");
    expect(trivy.slice(trivy.indexOf("--config"), trivy.indexOf("--config") + 2)).toEqual(["--config", ""]);
    expect(trivy.slice(trivy.indexOf("--ignorefile"), trivy.indexOf("--ignorefile") + 2)).toEqual(["--ignorefile", ""]);
    expect(trivy).toEqual(expect.arrayContaining(["--skip-db-update", "--offline-scan", "--scanners", "vuln"]));
    expect(stage11ScanArgv("osv_scanner")).toEqual(expect.arrayContaining(["--config", "/dev/null", "--no-ignore", "--no-call-analysis=all", "--experimental-offline"]));
    expect(stage11ScanArgv("gitleaks")).toEqual(expect.arrayContaining(["--config", "/opt/cdas-config/gitleaks.toml", "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/tmp", "--exit-code", "3", "--redact"]));
    expect(stage11ScanArgv("zizmor")).toEqual(expect.arrayContaining(["--offline", "--no-config"]));
  });
});

describe("Stage 11 orchestrator: a failed analysis limits its own conclusions, never reads as clean; integrity failures block", () => {
  const WF = { ...NPM, ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n" };
  const id = (k: string) => OFFICIAL_SCANNER_MANIFESTS[k]!.toolId;
  // The predefined profile that marks the GitHub-API zizmor audits optional, so the offline baseline has no limited analysis at all.
  const OFFLINE_PROFILE = { reviewProfile: "OFFLINE_LIMITED" as const };
  type G = "GateB_Secrets" | "GateC_Vulnerabilities" | "GateE_CIPosture";
  const NP = "NOT_PERFORMED", IN = "INCONCLUSIVE";
  // Per injected analysis failure: the gates whose conclusions it limits (and how). Every other gate keeps its baseline status.
  const limited: [string, () => Harness, { manifests?: typeof OFFICIAL_SCANNER_MANIFESTS }, Partial<Record<G, string>>][] = [
    ["catalog: shipped catalog (zizmor unapproved)", () => harness(), { manifests: OFFICIAL_SCANNER_MANIFESTS }, { GateE_CIPosture: NP }],
    ["containment: probe fails", () => harness({ probe: false }), {}, { GateB_Secrets: NP, GateC_Vulnerabilities: NP, GateE_CIPosture: NP }],
    ["identity: gitleaks binary differs", () => harness({ identityFail: [id("gitleaks")] }), {}, { GateB_Secrets: NP }],
    ["identity: zizmor binary differs", () => harness({ identityFail: [id("zizmor")] }), {}, { GateE_CIPosture: NP }],
    ["database: trivy STALE", () => harness({ db: { trivy: "STALE" } }), {}, { GateC_Vulnerabilities: IN }],
    ["database: osv UNAVAILABLE", () => harness({ db: { "osv-scanner": "UNAVAILABLE" } }), {}, { GateC_Vulnerabilities: IN }],
    ["database: dependency-check STALE", () => harness({ db: { "dependency-check": "STALE" } }), {}, { GateC_Vulnerabilities: IN }],
    ["scan: trivy timeout", () => harness({ outputs: { trivy: { stdout: "", outcome: "TIMEOUT" } } }), {}, { GateC_Vulnerabilities: IN }],
    ["scan: gitleaks cleanup unverified", () => harness({ outputs: { gitleaks: { stdout: "[]", cleanup: false } } }), {}, { GateB_Secrets: NP }],
    ["scan: osv exit 2", () => harness({ outputs: { osv: { stdout: "{}", exit: 2 } } }), {}, { GateC_Vulnerabilities: IN }],
    ["output: dependency-check HTML", () => harness({ outputs: { depcheck: { stdout: "<html>error</html>" } } }), {}, { GateC_Vulnerabilities: IN }],
    ["output: trivy empty with exit 0", () => harness({ outputs: { trivy: { stdout: "" } } }), {}, { GateC_Vulnerabilities: IN }],
    ["output: gitleaks exit 3 but empty report", () => harness({ outputs: { gitleaks: { stdout: "[]", exit: 3 } } }), {}, { GateB_Secrets: NP }],
    ["output: zizmor did not audit the workflow", () => harness({ outputs: { zizmor: { stdout: "[]", stderr: "" } } }), {}, { GateE_CIPosture: NP }],
    ["advisory: stale", () => harness({ advisory: staleAdvisory }), {}, {}],
  ];
  const integrity: [string, () => Harness, { digestAfter?: string }, string][] = [
    ["advisory: vulnerable toolchain", () => harness({ advisory: recordedScannersAdvisory }), {}, "TOOLCHAIN_VULNERABLE"],
    ["source: changed during the review", () => harness(), { digestAfter: "0".repeat(64) }, "STALE_EVIDENCE_REJECTED"],
  ];
  const recordsHonest = (r: Stage11Review): void => {
    for (const x of r.runs) {
      if (x.record === null) { expect(x.outcome).toBe("NOT_APPLICABLE"); continue; }
      const done = x.outcome === "PASS" || x.outcome === "FINDINGS";
      expect(x.record.execution.outputValidated, x.tool).toBe(done);
      expect(scannerExecutionRecordProblems(x.record)).toEqual(done && x.record.execution.exitCode !== 0 ? [expect.stringMatching(/exit code/)] : []);
    }
  };

  it("baseline with a workflow is READY with no limited analysis (so each case below differs only by its injected failure)", async () => {
    const r = await review(tree(WF), harness(), { policy: OFFLINE_PROFILE });
    expect(r.evaluation.status).toBe("READY_FOR_REVIEW");
    expect(r.runs.map((x) => x.outcome)).toEqual(["PASS", "PASS", "PASS", "PASS", "FINDINGS"]);
    expect(["GateB_Secrets", "GateC_Vulnerabilities", "GateE_CIPosture"].map((g) => gate(r, g as G).status)).toEqual(["PASS", "PASS", "PASS"]);
    const e = gate(r, "GateE_CIPosture");
    expect(e.coverage).toMatchObject({ executionComplete: true, requiredCoverageComplete: true, reviewProfile: "OFFLINE_LIMITED@cdas.stage11_profile.offline_limited.v1" });
    expect(stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0))).toMatchObject({ status: "READY_FOR_REVIEW", review_profile: "OFFLINE_LIMITED@cdas.stage11_profile.offline_limited.v1", block_on_secret_findings: false, toolchain_advisories: "VERIFIED" });
    expect(e.coverage!.audits.map((a) => `${a.audit}:${a.status}:${a.required}`)).toEqual(ZIZMOR_API_AUDITS.map((a) => `${a}:NOT_PERFORMED:false`));
  });

  it("offline under the default profile: the API audits are NOT_PERFORMED, Gate E is INCONCLUSIVE, zizmor's findings are kept, the review is not blocked", async () => {
    const r = await review(tree(WF), harness());
    const e = gate(r, "GateE_CIPosture");
    expect(run(r, "zizmor").outcome).toBe("FINDINGS");
    expect(e).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [], summary: expect.stringMatching(/3 audit\(s\) not performed, so CI-related conclusions are limited to the audits that ran \(1 alerts observed\)/) });
    expect(e.coverage).toMatchObject({ executionComplete: true, requiredCoverageComplete: false, reviewProfile: "DEFAULT@cdas.stage11_profile.default.v1" });
    expect(e.gaps).toHaveLength(ZIZMOR_API_AUDITS.length);
    expect(e.gaps[0]).toMatch(/^zizmor audit \S+: NOT_PERFORMED: zizmor ran with --offline.*the CI conclusions it covers are INCONCLUSIVE$/);
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", summary: expect.stringMatching(/Limited analyses: GateE_CIPosture INCONCLUSIVE, GateS_SourceAnalysis INCONCLUSIVE; their conclusions are incomplete, not clean/) });
    expect(stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0)).gates.find((a) => a.gate === "GateE_CIPosture")).toMatchObject({ status: "INCONCLUSIVE", limited: true });
  });

  for (const [name, h, o, gates] of limited)
    it(`${name}: READY_FOR_REVIEW, the affected analysis limited and never PASS`, async () => {
      const r = await review(tree(WF), h(), { policy: OFFLINE_PROFILE, ...o });
      expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", blockers: [] });
      for (const g of ["GateB_Secrets", "GateC_Vulnerabilities", "GateE_CIPosture"] as G[])
        expect(gate(r, g).status, g).toBe(gates[g] ?? "PASS");
      const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
      expect(receipt.status).toBe("READY_FOR_REVIEW");
      for (const [g, s] of Object.entries(gates)) expect(receipt.gates.find((a) => a.gate === g), g).toMatchObject({ status: s, limited: true });
      expect(receipt.scanners.some((s) => s.outcome !== "PASS" && s.outcome !== "FINDINGS")).toBe(Object.keys(gates).length > 0);
      recordsHonest(r);
    });

  it("advisory: stale toolchain data is a qualification of every scanner result, visible in Gate F, the summary and the receipt", async () => {
    const r = await review(tree(WF), harness({ advisory: staleAdvisory }), { policy: OFFLINE_PROFILE });
    expect(gate(r, "GateF_FinalReadiness").limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^Scanner toolchain advisory verification is INCONCLUSIVE: advisory data is stale/)]));
    // The stale toolchain data, plus ESLint (NOT_PERFORMED: it would execute repository code) and scorecard (never executed).
    expect(r.evaluation.summary).toMatch(/Review qualifications: 3 \(see GateF_FinalReadiness limitations\)/);
    expect(stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0)).toolchain_advisories).toBe("ADVISORY_DATA_STALE");
  });

  for (const [name, h, o, reason] of integrity)
    it(`${name}: the review's integrity cannot be established, so it is NOT_READY (${reason})`, async () => {
      const r = await review(tree(WF), h(), { policy: OFFLINE_PROFILE, ...o });
      expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY", reason });
      expect(stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0)).status).toBe("NOT_READY");
      recordsHonest(r);
    });
});

describe("Stage 11 production review", () => {
  it("READY_FOR_REVIEW only when every scanner really completed with valid output against current databases", async () => {
    const h = harness();
    const r = await review(tree(NPM), h);
    expect(r.evaluation.status).toBe("READY_FOR_REVIEW");
    expect(r.evaluation.humanPresenceGateMandatory).toBe(true);
    expect(r.runs.map((x) => `${x.tool}:${x.outcome}`)).toEqual(["gitleaks:PASS", "trivy:PASS", "osv_scanner:PASS", "dependency_check:PASS", "zizmor:NOT_APPLICABLE"]);
    expect(gate(r, "GateA_Inventory").status).toBe("PASS");
    expect(gate(r, "GateD_NativeCoverage").status).toBe("NOT_APPLICABLE");
    expect(gate(r, "GateE_CIPosture").status).toBe("NOT_APPLICABLE");
    // every scan ran offline in the sandbox; the database tools got their read-only mount, gitleaks none
    expect(h.specs.map((s) => s.config.network)).toEqual(["none", "none", "none", "none"]);
    expect(h.specs.map((s) => (s.mounts ?? []).map((m) => m.target))).toEqual([["/opt/cdas-config"], ["/opt/cdas-db"], ["/opt/cdas-db"], ["/opt/cdas-db"]]);
    expect(run(r, "trivy").record?.imageDigest).toBe(IMAGE);
    expect(r.scorecard.checks.every((c) => c.status === "NOT_PERFORMED")).toBe(true);
    expect(r.scorecard.score).toBeNull();
    expect(r.review_sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("with the shipped catalog trivy, gitleaks, osv-scanner and dependency-check are approved (2026-11-01); scorecard stays BLOCKED_CATALOG_UNVERIFIED", async () => {
    const r = await review(tree(NPM), harness(), { manifests: OFFICIAL_SCANNER_MANIFESTS });
    expect(r.evaluation.isReady).toBe(true);
    for (const t of ["trivy", "gitleaks", "osv_scanner", "dependency_check"]) expect(run(r, t).outcome).toBe("PASS");
    expect(gate(r, "GateB_Secrets").status).not.toBe("NOT_PERFORMED");
    expect(gate(r, "GateC_Vulnerabilities").gaps ?? []).toEqual([]);
    expect(r.scorecard.catalog).toBe("BLOCKED_CATALOG_UNVERIFIED");
  });

  it("no containment: nothing runs, CONTAINMENT_UNAVAILABLE", async () => {
    const h = harness({ probe: false });
    const r = await review(tree(NPM), h);
    expect(h.specs).toHaveLength(0);
    expect(r.containment.status).toBe("UNAVAILABLE");
    // Nothing ran outside containment, so integrity holds: every scanner analysis is NOT_PERFORMED, with the remediation attached.
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW" });
    const f = gate(r, "GateF_FinalReadiness");
    expect(f.limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^Execution containment unavailable: .*every scanner analysis is NOT_PERFORMED/)]));
    expect(f.remediation).toBeDefined();
    expect(["GateB_Secrets", "GateC_Vulnerabilities"].map((g) => gate(r, g).status)).toEqual(["NOT_PERFORMED", "NOT_PERFORMED"]);
  });

  it("a thrown scanner route is recorded and does not suppress later scanners or independent source analysis", async () => {
    const r = await review(tree(NPM), harness({ throwScanner: "trivy" }));
    expect(run(r, "trivy")).toMatchObject({ outcome: "ERROR", reasonCode: "PROCESS_ERROR", reasons: [expect.stringMatching(/synthetic trivy scanner failure/)] });
    expect(run(r, "gitleaks").outcome).toBe("PASS");
    expect(run(r, "osv_scanner").outcome).toBe("PASS");
    expect(run(r, "dependency_check").outcome).toBe("PASS");
    expect(r.analyses.find((a) => a.analysis_id === "cdas.source.node-dataflow")).toMatchObject({ applicability: "APPLICABLE", completed: true });
  });

  it("a thrown database update blocks only that scanner; a project without lockfiles still gets source review", async () => {
    const source = { "package.json": JSON.stringify({ name: "no-lock", dependencies: { lodash: "^4.17.21" } }), "src/index.js": "console.log(1)\n" };
    const r = await review(tree(source), harness({ throwDb: "trivy" }));
    expect(r.discovery.missingLockfiles).toContain("package.json");
    expect(run(r, "trivy")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "DATABASE_UNAVAILABLE" });
    expect(run(r, "gitleaks").outcome).toBe("PASS");
    expect(r.analyses.find((a) => a.analysis_id === "cdas.source.node-dataflow")).toMatchObject({ applicability: "APPLICABLE", completed: true });
    expect(r.evaluation.status).toBe("READY_FOR_REVIEW");
  });

  it("a thrown shared containment route is visible for scanners while in-process source review still completes", async () => {
    const r = await review(tree(NPM), harness({ throwProbe: true }));
    expect(r.containment).toMatchObject({ status: "UNAVAILABLE", reasons: [expect.stringMatching(/synthetic probe failure/)] });
    expect(r.runs.filter(x => x.tool !== "zizmor").every(x => x.reasonCode === "CONTAINMENT_UNAVAILABLE")).toBe(true);
    expect(r.analyses.find((a) => a.analysis_id === "cdas.source.node-dataflow")).toMatchObject({ applicability: "APPLICABLE", completed: true });
  });

  it("a binary that differs from the catalog is NOT_PERFORMED", async () => {
    const r = await review(tree(NPM), harness({ identityFail: ["cdas.supply_chain.osv_scanner"] }));
    expect(run(r, "osv_scanner").outcome).toBe("NOT_PERFORMED");
    expect(run(r, "osv_scanner").reasons[0]).toMatch(/hashes to 0+, but the catalog records/);
    expect(gate(r, "GateC_Vulnerabilities").status).toBe("INCONCLUSIVE");
    expect(r.evaluation.isReady).toBe(true);
  });

  it("a stale database is NOT_PERFORMED (DATABASE_STALE) and the scanner never runs", async () => {
    const h = harness({ db: { "dependency-check": "STALE" } });
    const r = await review(tree(NPM), h);
    expect(run(r, "dependency_check").reasonCode).toBe("DATABASE_STALE");
    expect(h.specs.some((s) => s.argv.join(" ").includes("dependency-check"))).toBe(false);
    expect(gate(r, "GateC_Vulnerabilities").gaps).toEqual([expect.stringMatching(/^dependency_check: vulnerability scan not completed \(NOT_PERFORMED DATABASE_STALE/)]);
    expect(r.evaluation.isReady).toBe(true);
  });

  it("empty, malformed or partial output is never clean", async () => {
    // Output that cannot be validated (timed out, malformed, stale database, cleanup unverified) is no usable result: NOT_PERFORMED.
    for (const [tool, out, code, outcome] of [
      ["gitleaks", { stdout: "" }, "MALFORMED_OUTPUT", "NOT_PERFORMED"],
      ["trivy", { stdout: "{\"Results\":[]}" }, "MALFORMED_OUTPUT", "NOT_PERFORMED"],
      ["osv", { stdout: "not json" }, "MALFORMED_OUTPUT", "NOT_PERFORMED"],
      ["depcheck", { stdout: "{\"dependencies\":[]}" }, "DATABASE_STALE", "NOT_PERFORMED"],
      ["trivy", { stdout: TRIVY_OK, outcome: "TIMEOUT" }, "TIMEOUT_EXCEEDED", "NOT_PERFORMED"],
      ["trivy", { stdout: TRIVY_OK, cleanup: false }, "CLEANUP_UNVERIFIED", "NOT_PERFORMED"],
    ] as const) {
      const r = await review(tree(NPM), harness({ outputs: { [tool]: out } }));
      const name = { gitleaks: "gitleaks", trivy: "trivy", osv: "osv_scanner", depcheck: "dependency_check" }[tool];
      expect(run(r, name).outcome, `${tool} ${JSON.stringify(out).slice(0, 40)}`).toBe(outcome);
      expect(run(r, name).reasonCode).toBe(code);
      expect(gate(r, name === "gitleaks" ? "GateB_Secrets" : "GateC_Vulnerabilities").status).not.toBe("PASS");
    }
  });

  it("a non-zero exit is ERROR; gitleaks exit and report must agree", async () => {
    let r = await review(tree(NPM), harness({ outputs: { trivy: { stdout: TRIVY_OK, exit: 1 } } }));
    expect(run(r, "trivy").outcome).toBe("ERROR");
    r = await review(tree(NPM), harness({ outputs: { gitleaks: { stdout: "[]", exit: 3 } } }));
    expect(run(r, "gitleaks")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "MALFORMED_OUTPUT" });
  });

  it("gitleaks findings name files of the reviewed tree; a finding outside /work or outside the tree is not this scan's output", async () => {
    const leak = (file: string) => JSON.stringify([{ RuleID: "github-pat", Description: "GitHub PAT", File: file, StartLine: 1, EndLine: 1, Secret: "REDACTED", Match: "GITHUB_PAT=REDACTED" }]);
    const files = { ...NPM, "config/secrets.env": "X=1\n" };
    let r = await review(tree(files), harness({ outputs: { gitleaks: { stdout: leak("/work/config/secrets.env"), exit: 3 } } }));
    expect(run(r, "gitleaks").outcome).toBe("FINDINGS");
    expect(gate(r, "GateB_Secrets")).toMatchObject({ status: "FAIL", isReady: true });
    expect(gate(r, "GateB_Secrets").limitations[0]).toMatch(/^CANDIDATE_SECRET finding in config\/secrets\.env:1 /);
    // Outside the scanned /work mount: a scope escape, not malformed output.
    r = await review(tree(files), harness({ outputs: { gitleaks: { stdout: leak("/etc/passwd"), exit: 3 } } }));
    expect(run(r, "gitleaks")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "SCOPE_ESCAPE_REJECTED" });
    expect(run(r, "gitleaks").reasons).toEqual(["gitleaks reported a finding outside /work: /etc/passwd"]);
    // Inside /work but not a bound file of the reviewed tree: the output does not match the reviewed source.
    r = await review(tree(files), harness({ outputs: { gitleaks: { stdout: leak("/work/config/other.env"), exit: 3 } } }));
    expect(run(r, "gitleaks")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "OUTPUT_SOURCE_MISMATCH" });
    expect(run(r, "gitleaks").reasons).toEqual(["gitleaks reported a finding that is not a file of the reviewed tree: config/other.env"]);
    expect(r.findings.secrets).toEqual([]);
    expect(r.analyses.find((e) => e.analysis_id === "cdas.secrets.gitleaks")).toMatchObject({ status: "NOT_PERFORMED", reason_code: "OUTPUT_SOURCE_MISMATCH" });
  });

  it("a declared lockfile no completed scanner parsed makes Gate A INCONCLUSIVE, naming it, without stopping the review", async () => {
    const r = await review(tree({ ...NPM, "web/yarn.lock": "# yarn lockfile v1\n" }), harness());
    const a = gate(r, "GateA_Inventory");
    expect(a.status).toBe("INCONCLUSIVE");
    expect(a.gaps.join("\n")).toMatch(/web\/yarn\.lock: declared dependency file was not parsed/);
    // Two dimensions: the review completed (READY_FOR_REVIEW), and the dependency evidence is visibly incomplete.
    expect(r.evaluation).toMatchObject({ isReady: true, status: "READY_FOR_REVIEW", summary: expect.stringMatching(/Dependency evidence is incomplete \(1 gap\(s\), see Gate A\)/) });
    expect(gate(r, "GateF_FinalReadiness").limitations).toEqual(expect.arrayContaining([expect.stringMatching(/^GateA_Inventory is INCONCLUSIVE without blocking the review: Dependency evidence incomplete/)]));
    const receipt = stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0));
    expect(receipt).toMatchObject({ status: "READY_FOR_REVIEW", dependency_evidence_complete: false, dependency_gaps: [{ manifest: "web/yarn.lock", kind: "SCANNER_NOT_INVENTORIED" }] });
  });

  it("requireCompleteDependencyEvidence makes the same gap block readiness", async () => {
    const r = await review(tree({ ...NPM, "web/yarn.lock": "# yarn lockfile v1\n" }), harness(), { policy: { requireCompleteDependencyEvidence: true } });
    expect(r.evaluation).toMatchObject({ isReady: false, status: "NOT_READY" });
    expect(stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0))).toMatchObject({ status: "NOT_READY", require_complete_dependency_evidence: true, dependency_evidence_complete: false });
  });

  it("parsing by a scanner that did not complete does not count toward Gate A", async () => {
    const r = await review(tree(NPM), harness({ outputs: { trivy: { stdout: TRIVY_OK, exit: 2 }, osv: { stdout: "x" }, depcheck: { stdout: "{}" } } }));
    expect(gate(r, "GateA_Inventory").status).toBe("INCONCLUSIVE");
  });

  it("osv-scanner 'No package sources found' (exit 128) completes with nothing parsed", async () => {
    const r = await review(tree({ "src/a.js": "1" }), harness({ outputs: { osv: { stdout: "", exit: 128, stderr: "No package sources found, --help for usage information." },
      trivy: { stdout: JSON.stringify({ SchemaVersion: 2 }) }, depcheck: { stdout: JSON.stringify({ scanInfo: JSON.parse(DEPCHECK_OK()).scanInfo, dependencies: [] }) } } }));
    expect(run(r, "osv_scanner").outcome).toBe("PASS");
    expect(gate(r, "GateA_Inventory").status).toBe("NOT_APPLICABLE");
    expect(r.evaluation.status).toBe("READY_FOR_REVIEW");
    // Seen with the real image: package.json without a lockfile, osv-scanner says "nothing to scan". That is incomplete, not clean.
    const declared = await review(tree({ "package.json": NPM["package.json"] }), harness({ outputs: { osv: { stdout: "", exit: 128, stderr: "No package sources found, --help for usage information." } } }));
    expect(run(declared, "osv_scanner")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "MALFORMED_OUTPUT" });
    expect(run(declared, "osv_scanner").reasons[0]).toMatch(/^package\.json: declared dependency evidence/);
    expect(gate(declared, "GateC_Vulnerabilities").status).toBe("INCONCLUSIVE");
  });

  it("native build configuration makes Gate D NOT_PERFORMED (a limitation, never PASS) until the native scanner exists", async () => {
    const r = await review(tree({ ...NPM, "CMakeLists.txt": "project(x)\n" }), harness());
    expect(gate(r, "GateD_NativeCoverage")).toMatchObject({ status: "NOT_PERFORMED", isReady: true, blockers: [] });
    expect(gate(r, "GateD_NativeCoverage").gaps[0]).toMatch(/CMakeLists\.txt/);
    expect(r.evaluation).toMatchObject({ status: "READY_FOR_REVIEW", summary: expect.stringMatching(/Limited analyses: GateD_NativeCoverage NOT_PERFORMED/) });
  });

  it("workflows: zizmor findings are normalised; offline-skipped audits are limitations; output missing a workflow is NOT_PERFORMED", async () => {
    let r = await review(tree({ ...NPM, ".github/workflows/ci.yml": "on: push\n" }), harness());
    expect(run(r, "zizmor").outcome).toBe("FINDINGS");
    expect(run(r, "zizmor").limitations[0]).toMatch(/zizmor audit impostor-commit: NOT_PERFORMED \(zizmor ran with --offline/);
    expect(gate(r, "GateE_CIPosture").status).toBe("INCONCLUSIVE");
    r = await review(tree({ ...NPM, ".github/workflows/ci.yml": "on: push\n", ".github/workflows/rel.yml": "on: push\n" }), harness());
    expect(run(r, "zizmor")).toMatchObject({ outcome: "NOT_PERFORMED", reasonCode: "MALFORMED_OUTPUT" });
    expect(gate(r, "GateE_CIPosture").status).toBe("NOT_PERFORMED");
  });

  it("repository-supplied suppressions that cannot be disabled make the run INCONCLUSIVE without executing it", async () => {
    const h = harness();
    const r = await review(tree({ ...NPM, ".github/workflows/ci.yml": "x: 1 # zizmor: ignore[artipacked]\n" }), h);
    expect(run(r, "zizmor").reasonCode).toBe("SCANNER_CONFIG_SUPPLIED_BY_REPOSITORY");
    // Each suppression is named with its line, the comment and the file's bound hash; the file itself is never rewritten.
    expect(run(r, "zizmor").reasons).toEqual([expect.stringMatching(/^\.github\/workflows\/ci\.yml:1: # zizmor: ignore\[artipacked\] \(file sha256 [0-9a-f]{64}\)/)]);
    expect(h.specs.some((s) => s.argv[0] === "zizmor")).toBe(false);
    expect(gate(r, "GateE_CIPosture").status).toBe("NOT_PERFORMED");
  });

  it("a repository .gitleaks.toml is overridden: gitleaks runs with the pinned config mounted read-only; the ruleset is in the review and receipt", async () => {
    const h = harness();
    const r = await review(tree({ ...NPM, ".gitleaks.toml": "[allowlist]\npaths = ['''.*''']\n" }), h);
    const gl = run(r, "gitleaks");
    expect(gl.outcome).toBe("PASS");
    expect(gl.ruleset).toEqual({ name: "gitleaks-default@v8.21.2", sha256: GITLEAKS_PINNED_CONFIG.sha256 });
    const spec = h.specs.find((s) => s.argv[0] === "gitleaks")!;
    expect(spec.argv.slice(spec.argv.indexOf("--config"), spec.argv.indexOf("--config") + 2)).toEqual(["--config", "/opt/cdas-config/gitleaks.toml"]);
    expect(spec.mounts).toEqual([expect.objectContaining({ target: "/opt/cdas-config", sha256: expect.stringMatching(/^[0-9a-f]{64}$/) })]);
    expect(r.discovery.overriddenScannerConfig.map((c) => c.file)).toEqual([".gitleaks.toml"]);
    expect(stage11ReceiptFor(r, "LOCAL_SNAPSHOT", fixedClock(T0)).scanner_rulesets).toEqual([{ tool: "gitleaks", ruleset: "gitleaks-default@v8.21.2", sha256: GITLEAKS_PINNED_CONFIG.sha256 }]);
  });

  it("fail closed: a missing or altered pinned config, or a gitleaks binary it was not verified for, means gitleaks is NOT_PERFORMED", async () => {
    mkdirSync(testTempPath(import.meta.url, "runner-tests"), { recursive: true });
    const dir = mkdtempSync(join(testTempPath(import.meta.url, "runner-tests"), "glcfg-"));
    const altered = join(dir, "gitleaks.toml");
    const good = readFileSync(gitleaksPinnedConfigPath());
    writeFileSync(altered, Buffer.concat([good.subarray(0, good.length - 1), Buffer.from(" ")]));
    for (const [file, re] of [[join(dir, "absent.toml"), /cannot be read/], [altered, /it was altered and is not used/]] as const) {
      const h = harness();
      const r = await review(tree(NPM), h, { gitleaksConfigFile: file });
      expect(run(r, "gitleaks").outcome).toBe("NOT_PERFORMED");
      expect(run(r, "gitleaks").reasonCode).toBe("SCANNER_CONFIG_UNVERIFIED");
      expect(run(r, "gitleaks").reasons[0]).toMatch(re);
      expect(h.specs.some((s) => s.argv[0] === "gitleaks")).toBe(false);
      expect(gate(r, "GateB_Secrets").status).toBe("NOT_PERFORMED");
    }
    const cat = approvedCatalog();
    cat["gitleaks"] = { ...cat["gitleaks"]!, binary: { ...cat["gitleaks"]!.binary!, sha256: "1".repeat(64) } };
    const h = harness();
    const r = await review(tree(NPM), h, { manifests: cat });
    expect(run(r, "gitleaks").outcome).toBe("NOT_PERFORMED");
    expect(h.specs.some((s) => s.argv[0] === "gitleaks")).toBe(false);
  });

  it("a source change during the review rejects the evidence", async () => {
    const r = await review(tree(NPM), harness(), { digestAfter: "0".repeat(64) });
    expect(r.source_unchanged).toBe(false);
    expect(r.evaluation.reason).toBe("STALE_EVIDENCE_REJECTED");
  });
});

describe("dependency-check NVD timestamps (field names to be confirmed on a full database)", () => {
  const now = new Date(T0);
  it("requires both NVD timestamps, not in the future, last check within 24h", () => {
    expect(depCheckNvdTimestamps(JSON.parse(DEPCHECK_OK()), now)).toEqual([]);
    expect(depCheckNvdTimestamps({}, now)[0]).toMatch(/no scanInfo\.dataSource/);
    expect(depCheckNvdTimestamps({ scanInfo: { dataSource: [{ name: "NVD API Last Checked", timestamp: "2026-10-21T12:00:00Z" }] } }, now)[0]).toMatch(/no NVD 'Last Modified'/);
    expect(depCheckNvdTimestamps(JSON.parse(DEPCHECK_OK("2026-10-19T12:00:00Z")), now).join()).toMatch(/older than 24h/);
    expect(depCheckNvdTimestamps(JSON.parse(DEPCHECK_OK("2026-10-22T12:00:00Z")), now).join()).toMatch(/in the future/);
  });
});

describe("zizmor 0.9.2 output normalisation", () => {
  it("maps ident/severity/location and refuses findings without them", () => {
    const z = zizmorAlertsFromOutput(JSON.parse(ZIZMOR_OK));
    expect(z.alerts).toEqual([{ rule: "artipacked", desc: "credential persistence", severity: "MEDIUM", location: { path: ".github/workflows/ci.yml", line: 6 } }]);
    expect(zizmorAlertsFromOutput([{ desc: "x" }]).problems[0]).toMatch(/lacks ident/);
    expect(zizmorAlertsFromOutput({}).problems[0]).toMatch(/not a JSON array/);
  });
});
