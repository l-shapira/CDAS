import { testTempPath } from "../../store/test/helpers.js";
import { beforeAll, describe, expect, it } from "vitest";
import {
  evaluateGateA,
  evaluateGateB,
  evaluateGateC,
  evaluateGateD,
  evaluateGateE,
  ZIZMOR_API_AUDITS,
  STAGE11_REVIEW_PROFILES,
  evaluateGateF,
  evaluateStage11Gates,
  normalizePolicyConfig,
  type Stage11EvaluationContext,
} from "../src/stage11-gates.js";
import { CDAS_REASON_CODES, CDAS_STATUS_CODES, STAGE11_REASON_CODES } from "../src/stage11-vocab.js";
import type { NormalizedDependencyRecord } from "../src/stage11-dependency-record.js";
import type { GitleaksFinding } from "../src/supply-gitleaks.js";
import type { NativeSupplyReport } from "../src/native-supply-chain.js";
import type { ScorecardPosture } from "../src/posture-scorecard.js";
import type { ZizmorAlert } from "../src/ci-zizmor.js";
import type { AdvisoryCheckResult } from "@cdas/runner";
import {
  inconclusiveAdvisory,
  malformedAdvisory,
  recordedScannersAdvisory,
  staleAdvisory,
  syntheticCleanAdvisory,
  unavailableAdvisory,
} from "./advisory-helpers.js";
import { completedInventory } from "./stage11-inventory-fixture.js";

describe("CDAS Stage 11: Supply Chain & CI Posture Gates A through F", () => {
  const baseContext: Stage11EvaluationContext = {
    declaredManifests: ["package.json", "package-lock.json"],
    inventoriedManifests: ["package.json", "package-lock.json"],
    hasMissingMandatoryArtifacts: false,
    // Discovery found no native build configuration, so Gate D is NOT_APPLICABLE (it can never PASS without a native scanner).
    nativeConfigFiles: [],

    isSecretScanScoped: true,
    secretFindings: [],

    isVulnerabilityScanCompleted: true,
    dependencyRecords: [],

    unresolvedDependencies: [],
    nativeReport: undefined,

    ciAlerts: [],
    workflowFiles: [".github/workflows/ci.yml"],
    // Full coverage (an online run): every required audit performed.
    workflowAudits: ZIZMOR_API_AUDITS.map((audit) => ({ audit, status: "PERFORMED" as const, reason: "performed" })),

    scorecardPosture: {
      score: 8.5,
      checks: [
        { name: "Branch-Protection", score: 8 },
        { name: "Token-Permissions", score: 9 },
      ],
      timestamp: "2026-10-18T20:00:00.000Z",
    },
    isRemoteScorecardAuthorized: false,
    isEvidenceCurrent: true,

    // A completed Level A source analysis (the readiness minimum) and every other registered analysis, exactly once.
    analysisInventory: completedInventory(),
  };

  // Gate F requires a real advisory verification; the baseline is the verifier run on SYNTHETIC clean OSV/NVD answers.
  beforeAll(async () => {
    baseContext.advisoryCheckResult = await syntheticCleanAdvisory();
    expect(baseContext.advisoryCheckResult.summary).toBe("VERIFIED");
  });

  describe("Policy Normalization & Validation Contract", () => {
    it("resolves undefined policy to DEFAULT_OBSERVATION with non-blocking defaults and valid SHA-256 hash", () => {
      const { config, error } = normalizePolicyConfig(undefined);
      expect(error).toBeUndefined();
      expect(config).toBeDefined();
      expect(config!.policyMode).toBe("DEFAULT_OBSERVATION");
      expect(config!.blockingSeverities).toEqual([]);
      expect(config!.requireStackProtection).toBe(false);
      expect(config!.minScorecardScore).toBeNull();
      expect(config!.blockingWorkflowSeverities).toEqual([]);
      expect(config!.policyHash).toMatch(/^[a-f0-9]{64}$/);
    });

    it("normalizes severity levels deterministically (case-insensitive, deduplicated, sorted CRITICAL->LOW)", () => {
      const { config, error } = normalizePolicyConfig({
        blockingSeverities: ["low", "CRITICAL", "high", "critical", "low"],
      });
      expect(error).toBeUndefined();
      expect(config!.blockingSeverities).toEqual(["CRITICAL", "HIGH", "LOW"]);
    });

    it("fails closed on invalid severity strings", () => {
      const { config, error } = normalizePolicyConfig({
        blockingSeverities: ["EXTREME_RISK"],
      });
      expect(config).toBeUndefined();
      expect(error).toContain("Invalid severity level");
    });

    it("fails closed on non-finite or out-of-scale minScorecardScore", () => {
      const nanRes = normalizePolicyConfig({ minScorecardScore: NaN });
      expect(nanRes.error).toContain("must be a finite number");

      const outOfScale = normalizePolicyConfig({ minScorecardScore: 11.5 });
      expect(outOfScale.error).toContain("must be within [0.0, 10.0]");

      const negativeScale = normalizePolicyConfig({ minScorecardScore: -0.5 });
      expect(negativeScale.error).toContain("must be within [0.0, 10.0]");
    });

    it("evaluates two identical policies to identical policyHash digests", () => {
      const { config: c1 } = normalizePolicyConfig({ blockingSeverities: ["HIGH", "CRITICAL"] });
      const { config: c2 } = normalizePolicyConfig({ blockingSeverities: ["critical", "high"] });
      expect(c1!.policyHash).toBe(c2!.policyHash);
    });
  });

  describe("Gate A — Inventory Completeness", () => {
    it("passes when all declared manifests are inventoried", () => {
      const res = evaluateGateA(baseContext);
      expect(res.status).toBe("PASS");
      expect(res.isReady).toBe(true);
      expect(res.blockers.length).toBe(0);
    });

    it("is INCONCLUSIVE, naming the file, when a declared manifest was not parsed", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        declaredManifests: ["package.json", "package-lock.json", "conanfile.txt"],
        inventoriedManifests: ["package.json", "package-lock.json"],
      };
      const res = evaluateGateA(ctx);
      expect(res.status).toBe("INCONCLUSIVE");
      // A scanner-coverage gap limits dependency conclusions; it does not stop the review (user decision 2026-10-22).
      expect(res.isReady).toBe(true);
      expect(res.blockers).toEqual([]);
      expect(res.gaps.some((b) => b.includes("conanfile.txt"))).toBe(true);
    });

    it("an absent mandatory lockfile makes dependency conclusions INCONCLUSIVE without blocking (unless complete evidence is required)", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        hasMissingMandatoryArtifacts: true,
      };
      const res = evaluateGateA(ctx, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [], dependencyCoverage: { complete: false } });
      expect(evaluateGateA(ctx, normalizePolicyConfig({ requireCompleteDependencyEvidence: true }).config)).toMatchObject({ status: "INCONCLUSIVE", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED" });
    });
  });

  describe("Gate B — Secret Scanning & Candidate Classification", () => {
    it("passes when secret scan is scoped and zero credentials detected", () => {
      const res = evaluateGateB(baseContext);
      expect(res.status).toBe("PASS");
      expect(res.isReady).toBe(true);
      expect(res.blockers.length).toBe(0);
    });

    it("an unscoped or incomplete scan is NOT_PERFORMED: secret conclusions unavailable, never clean, the review not blocked", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        isSecretScanScoped: false,
        secretScanReason: "ERROR NONZERO_EXIT",
      };
      const res = evaluateGateB(ctx);
      expect(res).toMatchObject({ status: "NOT_PERFORMED", isReady: true, blockers: [] });
      expect(res.gaps[0]).toBe("Secret scan was not performed or its scope was incomplete (ERROR NONZERO_EXIT): no secret conclusion is drawn for the reviewed tree");
      expect(res.summary).toMatch(/not clean/);
    });

    it("fails when confirmed secrets or unredacted secrets are detected", () => {
      const unredacted: GitleaksFinding = {
        ruleId: "pat",
        description: "PAT",
        file: "auth.ts",
        line: 10,
        secret: "unredacted_raw_token",
        fingerprint: "abc",
        entropy: 4.5,
        status: "CONFIRMED_SECRET",
        candidate: false,
      };
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        secretFindings: [unredacted],
      };
      const res = evaluateGateB(ctx);
      expect(res.status).toBe("FAIL");
      expect(res.isReady).toBe(false);
      expect(res.blockers.some((b) => b.includes("Unredacted secret value"))).toBe(true);
    });

    it("handles candidate alerts: candidate != confirmed secret, a finding outcome (FAIL) that does not block the review", () => {
      const candidate: GitleaksFinding = {
        ruleId: "generic-api-key",
        description: "Potential API Key",
        file: "config.json",
        line: 5,
        secret: "[REDACTED:1234abcd]",
        fingerprint: "[REDACTED:1234abcd]",
        entropy: 3.8,
        status: "CANDIDATE_SECRET",
        candidate: true,
      };
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        secretFindings: [candidate],
      };
      const res = evaluateGateB(ctx);
      expect(res.status).toBe("FAIL");
      expect(res.isReady).toBe(true);
      expect(res.limitations).toEqual(["CANDIDATE_SECRET finding in config.json:5 [Rule: generic-api-key], reported for review (not blocking: blockOnSecretFindings is not set; value redacted)"]);
    });
  });

  describe("Gate C — Vulnerability Findings & Policy Decoupling", () => {
    const depWithHighVuln: NormalizedDependencyRecord = {
      recordId: "npm:axios:0.21.1",
      purl: "pkg:npm/axios@0.21.1",
      ecosystem: "npm",
      packageName: "axios",
      resolvedVersion: "0.21.1",
      sources: ["cdas.supply_chain.trivy"],
      vulnerabilities: [
        {
          id: "CVE-2021-3749",
          source: "cdas.supply_chain.trivy",
          severity: "HIGH",
          reachability: "REACHABLE",
        },
      ],
      conflicts: [],
    };

    it("records vulnerabilities as observations without blocking under DEFAULT_OBSERVATION policy", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        dependencyRecords: [depWithHighVuln],
      };
      const { config } = normalizePolicyConfig(undefined);
      const res = evaluateGateC(ctx, config);
      expect(res.status).toBe("PASS");
      expect(res.isReady).toBe(true);
      expect(res.blockers.length).toBe(0);
      expect(res.limitations.some((l) => l.includes("vulnerabilities observed"))).toBe(true);
    });

    it("fails when vulnerability severity matches explicit policy threshold", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        dependencyRecords: [depWithHighVuln],
      };
      const { config } = normalizePolicyConfig({ blockingSeverities: ["HIGH", "CRITICAL"] });
      const res = evaluateGateC(ctx, config);
      expect(res.status).toBe("FAIL");
      expect(res.isReady).toBe(false);
      expect(res.blockers.some((b) => b.includes("CVE-2021-3749"))).toBe(true);
    });

    it("no completed vulnerability scan -> NOT_PERFORMED (limitation, not clean, not blocking)", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        isVulnerabilityScanCompleted: false,
      };
      const res = evaluateGateC(ctx);
      expect(res).toMatchObject({ status: "NOT_PERFORMED", isReady: true, blockers: [] });
      expect(res.reasonCode).toBeUndefined();
    });

    it("some scanners completed -> INCONCLUSIVE: their findings are kept, the missing scanners named; policy still applies to found vulnerabilities", () => {
      const scanners = [{ tool: "trivy", completed: true, reason: "PASS" }, { tool: "osv_scanner", completed: false, reason: "NOT_PERFORMED DATABASE_STALE: osv database is 30h old" }];
      const ctx: Stage11EvaluationContext = { ...baseContext, dependencyRecords: [depWithHighVuln], isVulnerabilityScanCompleted: false, vulnerabilityScanners: scanners };
      const res = evaluateGateC(ctx, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [],
        gaps: ["osv_scanner: vulnerability scan not completed (NOT_PERFORMED DATABASE_STALE: osv database is 30h old); the vulnerabilities it would report are not checked"],
        summary: "Vulnerability analysis partial: trivy completed (1 vulnerabilities observed), osv_scanner did not; vulnerability conclusions are incomplete" });
      expect(res.limitations).toContain("1 vulnerabilities observed (non-blocking under DEFAULT_OBSERVATION policy)");
      expect(evaluateGateC(ctx, normalizePolicyConfig({ blockingSeverities: ["HIGH"] }).config)).toMatchObject({ status: "FAIL", isReady: false, gaps: res.gaps });
    });
  });

  describe("Gate D — Dependency & Native Build Coverage", () => {
    it("unresolved dependencies are named gaps: their conclusions INCONCLUSIVE, the review not blocked", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        unresolvedDependencies: ["libcrypto.so.1.1 (missing resolution)"],
      };
      const res = evaluateGateD(ctx);
      expect(res).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [] });
      expect(res.gaps[0]).toBe("Unresolved dependency: libcrypto.so.1.1 (missing resolution); conclusions about it are INCONCLUSIVE");
    });

    it("missing stack-protector stays an observation under DEFAULT_OBSERVATION, but a caller-supplied report never makes Gate D PASS", () => {
      const nativeReport: NativeSupplyReport = {
        dependencies: [{ name: "openssl", manager: "conan" }],
        hardening: {
          stack_protector: false,
          pie_fpie: true,
          relro: "full",
          fortify_source: 2,
        },
      };

      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        nativeConfigFiles: ["conanfile.txt"],
        nativeReport,
      };
      const { config } = normalizePolicyConfig(undefined);
      const res = evaluateGateD(ctx, config);
      expect(res).toMatchObject({ status: "NOT_PERFORMED", isReady: true, blockers: [] });
      expect(res.gaps[0]).toMatch(/conanfile.txt/);
      expect(res.limitations.some((l) => l.includes("OBSERVED_UNVERIFIED"))).toBe(true);
      // Clean hardening values assembled by a caller are not completed native analysis either.
      const clean = evaluateGateD({ ...ctx, nativeReport: { dependencies: [], hardening: { stack_protector: true, pie_fpie: true, relro: "full", fortify_source: 2 } } }, config);
      expect(clean.status).toBe("NOT_PERFORMED");
      // No native inventory from discovery at all: NOT_PERFORMED, never PASS.
      const noInventory: Stage11EvaluationContext = { ...ctx, nativeConfigFiles: undefined };
      const none = evaluateGateD({ ...noInventory, nativeReport: undefined }, config);
      expect(none.status).toBe("NOT_PERFORMED");
      expect(none.gaps[0]).toMatch(/inventory was not supplied/);
    });

    it("blocks Gate D when requireStackProtection is enabled by policy", () => {
      const nativeReport: NativeSupplyReport = {
        dependencies: [{ name: "openssl", manager: "conan" }],
        hardening: {
          stack_protector: false,
          pie_fpie: true,
        },
      };

      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        nativeReport,
      };
      const { config } = normalizePolicyConfig({ requireStackProtection: true });
      const res = evaluateGateD(ctx, config);
      expect(res.status).toBe("FAIL");
      expect(res.isReady).toBe(false);
      expect(res.blockers.some((b) => b.includes("stack-protector"))).toBe(true);
    });
  });

  describe("Gate E — CI Posture & Workflow Permissions", () => {
    const injectionAlert: ZizmorAlert = {
      rule: "workflow-injection",
      desc: "Untrusted input in run step",
      location: { path: ".github/workflows/pr.yml", line: 33 },
    };

    it("records workflow alerts as observations under DEFAULT_OBSERVATION policy without blocking", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        ciAlerts: [injectionAlert],
      };
      const { config } = normalizePolicyConfig(undefined);
      const res = evaluateGateE(ctx, config);
      expect(res.status).toBe("PASS");
      expect(res.isReady).toBe(true);
      expect(res.limitations.some((l) => l.includes("workflow alerts observed"))).toBe(true);
    });

    it("blocks Gate E when alert matches blockingWorkflowSeverities policy", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        ciAlerts: [injectionAlert],
      };
      const { config } = normalizePolicyConfig({ blockingWorkflowSeverities: ["HIGH"] });
      const res = evaluateGateE(ctx, config);
      expect(res.status).toBe("FAIL");
      expect(res.isReady).toBe(false);
      expect(res.blockers.some((b) => b.includes("workflow-injection"))).toBe(true);
    });

    // User decision 2026-10-22: execution completion and required coverage are separate facts; offline never relaxes coverage.
    const offline = ZIZMOR_API_AUDITS.map((audit) => ({ audit, status: "NOT_PERFORMED" as const, reason: "zizmor ran with --offline", dependency: "GitHub API access" }));
    const optionalPolicy = { reviewProfile: "OFFLINE_LIMITED" as const };

    it("execution complete + required coverage complete -> PASS, both facts reported", () => {
      const res = evaluateGateE(baseContext, normalizePolicyConfig(undefined).config);
      expect(res.status).toBe("PASS");
      expect(res.coverage).toMatchObject({ executionComplete: true, requiredCoverageComplete: true, reviewProfile: "DEFAULT@cdas.stage11_profile.default.v1" });
      expect(res.coverage!.audits.every((a) => a.required && a.status === "PERFORMED")).toBe(true);
    });

    it("execution complete + audits not performed (offline, default profile) -> INCONCLUSIVE, each audit named, not blocking", () => {
      const res = evaluateGateE({ ...baseContext, workflowAudits: offline }, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [] });
      expect(res.coverage).toMatchObject({ executionComplete: true, requiredCoverageComplete: false });
      for (const a of ZIZMOR_API_AUDITS) expect(res.gaps.some((b) => b.includes(`zizmor audit ${a}: NOT_PERFORMED`) && b.includes("GitHub API access") && b.endsWith("the CI conclusions it covers are INCONCLUSIVE"))).toBe(true);
      expect(res.summary).toMatch(/^Workflow scan completed; 3 audit\(s\) not performed, so CI-related conclusions are limited to the audits that ran/);
      // Alerts from the audits that ran still meet an explicit blocking severity.
      const alert = { rule: "workflow-injection", desc: "x", location: { path: ".github/workflows/pr.yml", line: 3 } };
      expect(evaluateGateE({ ...baseContext, workflowAudits: offline, ciAlerts: [alert] }, normalizePolicyConfig({ blockingWorkflowSeverities: ["HIGH"] }).config))
        .toMatchObject({ status: "FAIL", isReady: false, gaps: res.gaps });
    });

    it("execution incomplete -> NOT_PERFORMED whatever the coverage or policy", () => {
      for (const policy of [undefined, optionalPolicy]) {
        const res = evaluateGateE({ ...baseContext, isWorkflowScanCompleted: false, workflowScanReason: "ERROR: exit 2" }, normalizePolicyConfig(policy).config);
        expect(res).toMatchObject({ status: "NOT_PERFORMED", isReady: true, blockers: [] });
        expect(res.coverage).toMatchObject({ executionComplete: false, requiredCoverageComplete: false });
      }
    });

    it("no per-audit report while workflows are present -> required coverage cannot be established", () => {
      const res = evaluateGateE({ ...baseContext, workflowAudits: undefined }, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "INCONCLUSIVE", isReady: true });
      expect(res.gaps[0]).toMatch(/Per-audit workflow coverage was not reported/);
    });

    it("the predefined OFFLINE_LIMITED profile makes the API audits optional; they stay visibly NOT_PERFORMED, never PASS", () => {
      const { config } = normalizePolicyConfig(optionalPolicy);
      expect(config).toMatchObject({ reviewProfile: "OFFLINE_LIMITED", reviewProfileVersion: STAGE11_REVIEW_PROFILES.OFFLINE_LIMITED.version, optionalWorkflowAudits: [...ZIZMOR_API_AUDITS] });
      const res = evaluateGateE({ ...baseContext, workflowAudits: offline }, config);
      expect(res.status).toBe("PASS");
      expect(res.coverage).toMatchObject({ executionComplete: true, requiredCoverageComplete: true, reviewProfile: "OFFLINE_LIMITED@cdas.stage11_profile.offline_limited.v1" });
      expect(res.coverage!.audits.every((a) => !a.required && a.status === "NOT_PERFORMED")).toBe(true);
      for (const a of ZIZMOR_API_AUDITS) expect(res.limitations).toContain(`zizmor audit ${a}: NOT_PERFORMED (optional under review profile OFFLINE_LIMITED): zizmor ran with --offline`);
      // A skipped audit the profile does not name stays required.
      const other = evaluateGateE({ ...baseContext, workflowAudits: [...offline, { audit: "template-injection", status: "NOT_PERFORMED" as const, reason: "skipped" }] }, config);
      expect(other).toMatchObject({ status: "INCONCLUSIVE", isReady: true });
      expect(other.gaps).toEqual([expect.stringMatching(/^zizmor audit template-injection: NOT_PERFORMED: skipped/)]);
    });

    it("callers can only pick a predefined profile: invented profiles, audit lists or version labels are rejected (fail closed)", () => {
      expect(normalizePolicyConfig({ reviewProfile: "LENIENT" as never }).error).toMatch(/Unknown reviewProfile 'LENIENT'/);
      expect(normalizePolicyConfig({ reviewProfile: "toString" as never }).error).toMatch(/Unknown reviewProfile/);
      for (const smuggled of [{ optionalWorkflowAudits: ["ref-confusion"] }, { policyVersion: "my-v1" }, { reviewProfileVersion: "x" }])
        expect(normalizePolicyConfig(smuggled as never).error).toMatch(/Unknown policy field/);
      expect(normalizePolicyConfig(optionalPolicy).config!.policyHash).not.toBe(normalizePolicyConfig({ reviewProfile: "DEFAULT" }).config!.policyHash);
      expect(evaluateStage11Gates({ ...baseContext, policy: { optionalWorkflowAudits: ["ref-confusion"] } as never }).isReady).toBe(false);
    });
  });

  describe("Gate B — secret findings FAIL the gate without blocking the review unless blockOnSecretFindings is set", () => {
    const finding = { ruleId: "github-pat", description: "GitHub PAT", file: "secrets.env", startLine: 1, endLine: 1, redactedSecret: "[REDACTED:github-pat]",
      redactedMatch: "[REDACTED:github-pat]", isConfirmed: false, secret: "[REDACTED:github-pat]", status: "CANDIDATE_SECRET" as const, candidate: true };

    it("scanner did not complete -> NOT_PERFORMED", () => {
      expect(evaluateGateB({ ...baseContext, isGitleaksCompleted: false }).status).toBe("NOT_PERFORMED");
    });

    it("valid scan with a candidate secret -> FAIL (never clean) with the finding recorded, not blocking (default observation policy)", () => {
      const res = evaluateGateB({ ...baseContext, gitleaksFindings: [finding], secretFindings: undefined }, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "FAIL", isReady: true, blockers: [] });
      expect(res.limitations[0]).toMatch(/^CANDIDATE_SECRET finding in secrets\.env:1 \[Rule: github-pat\], reported for review \(not blocking/);
    });

    it("blockOnSecretFindings -> FAIL as POLICY_BLOCKER_ENFORCED, scan still reported completed; no version or signature needed", () => {
      const { config } = normalizePolicyConfig({ blockOnSecretFindings: true });
      expect(config!.blockOnSecretFindings).toBe(true);
      const res = evaluateGateB({ ...baseContext, gitleaksFindings: [finding], secretFindings: undefined }, config);
      expect(res.status).toBe("FAIL");
      expect(res.reasonCode).toBe("POLICY_BLOCKER_ENFORCED");
      expect(res.blockers[0]).toMatch(/blocks readiness \(blockOnSecretFindings; scan completed; value redacted\)/);
      expect(res.summary).toMatch(/^Secret scan completed/);
      expect(evaluateGateB({ ...baseContext, secretFindings: [] }, config).status).toBe("PASS");
      expect(normalizePolicyConfig({ blockOnSecretFindings: "yes" as never }).error).toMatch(/must be a boolean/);
    });

    it("a confirmed secret is a finding, not an integrity failure: FAIL (never clean), listed without its value, the review stays ready", () => {
      const confirmedFinding = { ...finding, isConfirmed: true, status: "CONFIRMED_SECRET" as const, candidate: false };
      const res = evaluateGateB({ ...baseContext, gitleaksFindings: [confirmedFinding], secretFindings: undefined }, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "FAIL", isReady: true, blockers: [] });
      expect(res.reasonCode).toBeUndefined();
      expect(res.summary).toBe("Secret scan completed: 1 secret finding(s) reported for review (0 candidate, 1 confirmed; values redacted; not blocking: blockOnSecretFindings is not set)");
      expect(res.limitations).toEqual(["CONFIRMED_SECRET finding in secrets.env:1 [Rule: github-pat], reported for review (not blocking: blockOnSecretFindings is not set; value redacted)"]);
      // Only the caller's explicit policy turns it into a readiness verdict.
      const blocked = evaluateGateB({ ...baseContext, gitleaksFindings: [confirmedFinding], secretFindings: undefined }, normalizePolicyConfig({ blockOnSecretFindings: true }).config);
      expect(blocked).toMatchObject({ status: "FAIL", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED" });
      expect(blocked.blockers).toEqual(["CONFIRMED_SECRET finding in secrets.env:1 [Rule: github-pat] blocks readiness (blockOnSecretFindings; scan completed; value redacted)"]);
    });

    it("an unredacted value is an evidence-handling failure, and the value is never repeated in the result", () => {
      const leaked = { ...finding, isConfirmed: true, status: "CONFIRMED_SECRET" as const, secret: "ghp_leakedvalue123", redactedSecret: "ghp_leakedvalue123" };
      const res = evaluateGateB({ ...baseContext, gitleaksFindings: [leaked], secretFindings: undefined }, normalizePolicyConfig(undefined).config);
      expect(res).toMatchObject({ status: "FAIL", isReady: false });
      expect(res.blockers).toEqual([expect.stringMatching(/^Unredacted secret value in the review evidence for secrets\.env:1 \[Rule: github-pat\]: an evidence-handling failure/)]);
      expect(JSON.stringify(res)).not.toContain("ghp_leakedvalue123");
    });

    it("false (the default) never overrides the unconditional rules: incomplete scan or unredacted secret", () => {
      const { config } = normalizePolicyConfig({ blockOnSecretFindings: false });
      expect(evaluateGateB({ ...baseContext, isGitleaksCompleted: false }, config).status).toBe("NOT_PERFORMED");
      const unredacted = { ...finding, secret: "ghp_unredactedvalue", redactedSecret: "ghp_unredactedvalue" };
      const res = evaluateGateB({ ...baseContext, gitleaksFindings: [unredacted], secretFindings: undefined }, config);
      expect(res.status).toBe("FAIL");
      expect(res.blockers.some((b) => /Unredacted secret value/.test(b))).toBe(true);
    });
  });

  describe("Gate F — Final Readiness & Mandatory Obligations", () => {
    it("directly rejects when preceding gate results are missing or malformed", () => {
      const incompleteGates = [
        evaluateGateA(baseContext),
        evaluateGateB(baseContext),
        // Gate C missing!
        evaluateGateD(baseContext),
        evaluateGateE(baseContext),
      ];
      const res = evaluateGateF(baseContext, incompleteGates);
      expect(res.status).toBe("FAIL");
      expect(res.isReady).toBe(false);
      expect(res.blockers.some((b) => b.includes("Authoritative gate result missing"))).toBe(true);
    });

    it("an analysis NOT_PERFORMED (Gate C) is a named limitation in Gate F and the summary; the review stays READY_FOR_REVIEW", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        isVulnerabilityScanCompleted: false,
      };
      const evalResult = evaluateStage11Gates(ctx);
      expect(evalResult).toMatchObject({ isReady: true, status: CDAS_STATUS_CODES.READY_FOR_REVIEW, blockers: [] });
      expect(evalResult.limitations).toContain(`GateC_Vulnerabilities is NOT_PERFORMED without blocking the review: ${evaluateGateC(ctx).summary}`);
      expect(evalResult.summary).toMatch(/Limited analyses: GateC_Vulnerabilities NOT_PERFORMED, GateS_SourceAnalysis INCONCLUSIVE; their conclusions are incomplete, not clean/);
      expect(evalResult.gateResults.find((g) => g.gate === "GateF_FinalReadiness")!.summary).toMatch(/^Final Readiness: review integrity established .* 3 analysis limitation\(s\) qualify the review$/);
    });

    it("fails when evidence is stale (source or database changed)", () => {
      const ctx: Stage11EvaluationContext = {
        ...baseContext,
        isEvidenceCurrent: false,
      };
      const evalResult = evaluateStage11Gates(ctx);
      expect(evalResult.isReady).toBe(false);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.NOT_READY);
      expect(evalResult.reason).toBe(STAGE11_REASON_CODES.STALE_EVIDENCE_REJECTED);
    });

    it("enforces minScorecardScore only when explicitly configured by policy", () => {
      const lowPosture: ScorecardPosture = {
        score: 3.2,
        checks: [{ name: "Token-Permissions", score: 0 }],
      };

      // Default observation mode: does not block
      const defRes = evaluateStage11Gates({ ...baseContext, scorecardPosture: lowPosture });
      expect(defRes.isReady).toBe(true);
      expect(defRes.status).toBe(CDAS_STATUS_CODES.READY_FOR_REVIEW);

      // Policy mode with threshold: blocks
      const polRes = evaluateStage11Gates({
        ...baseContext,
        scorecardPosture: lowPosture,
        policy: { minScorecardScore: 5.0 },
      });
      expect(polRes.isReady).toBe(false);
      expect(polRes.blockers.some((b) => b.includes("below configured policy threshold"))).toBe(true);
    });
  });

  describe("Gate F — advisory verification (OSV + NIST NVD) of the scanner toolchain", () => {
    const blockedBy = async (advisory: AdvisoryCheckResult | undefined, reason: string, blocker: string): Promise<void> => {
      const res = evaluateStage11Gates({ ...baseContext, advisoryCheckResult: advisory });
      expect(res.isReady).toBe(false);
      expect(res.status).toBe(CDAS_STATUS_CODES.NOT_READY);
      expect(res.reason).toBe(reason);
      expect(res.blockers.some((b) => b.includes(blocker)), res.blockers.join("\n")).toBe(true);
    };

    it("passes only with an intact VERIFIED result", () => {
      expect(evaluateStage11Gates(baseContext).isReady).toBe(true);
    });

    // Missing, stale, unavailable, malformed or inconclusive data leaves the toolchain unverified: a qualification of every scanner
    // result, never "verified", and not a block. An altered result or a compromised toolchain undermines the review and blocks.
    const limitedBy = (advisory: AdvisoryCheckResult | undefined, limitation: string): void => {
      const res = evaluateStage11Gates({ ...baseContext, advisoryCheckResult: advisory });
      expect(res).toMatchObject({ isReady: true, status: CDAS_STATUS_CODES.READY_FOR_REVIEW, blockers: [] });
      expect(res.limitations.some((l) => l.startsWith("Scanner toolchain advisory verification") && l.includes(limitation) && l.endsWith("every scanner result carries that limitation")), res.limitations.join("\n")).toBe(true);
    };

    it("missing advisory verification is a limitation", () => {
      limitedBy(undefined, "was NOT_PERFORMED");
    });

    it("blocks when the result was altered after it was produced (e.g. a COMPROMISED result relabelled VERIFIED)", async () => {
      const real = await recordedScannersAdvisory();
      expect(real.summary).toBe("TOOLCHAIN_COMPROMISED");
      await blockedBy({ ...real, summary: "VERIFIED", findings: [] }, CDAS_REASON_CODES.ADVISORY_VERIFICATION_INCOMPLETE, "fails its receipt hash");
    });

    it("blocks with TOOLCHAIN_VULNERABLE on the recorded 2026-10-21 data (trivy 0.76.0, CVE-2026-33634)", async () => {
      await blockedBy(await recordedScannersAdvisory(), CDAS_REASON_CODES.TOOLCHAIN_VULNERABLE, "CVE-2026-33634");
    });

    it("data older than 24 h that cannot be refreshed is a limitation", async () => {
      const a = await staleAdvisory();
      expect(a.summary).toBe("ADVISORY_DATA_STALE");
      expect(a.tier1_frontline_provider.status).not.toBe("CURRENT");
      limitedBy(a, "stale, unavailable or malformed");
    });

    it("unavailable data (offline, no cache) is a limitation", async () => {
      const a = await unavailableAdvisory();
      expect(a.tier1_frontline_provider.status).toBe("UNAVAILABLE");
      expect(a.tier2_secondary_nist.status).toBe("UNAVAILABLE");
      limitedBy(a, "stale, unavailable or malformed");
    });

    it("malformed data is a limitation", async () => {
      const a = await malformedAdvisory();
      expect(a.tier1_frontline_provider.status).toBe("MALFORMED");
      limitedBy(a, "response is not JSON");
    });

    it("an INCONCLUSIVE verification (an advisory with no established severity) is a limitation", async () => {
      const a = await inconclusiveAdvisory();
      expect(a.summary).toBe("INCONCLUSIVE");
      limitedBy(a, "is INCONCLUSIVE");
    });
  });

  describe("Composite Stage 11 Readiness & Policy Receipt Binding", () => {
    it("binds normalized appliedPolicy and 64-char SHA-256 hash into result", () => {
      const evalResult = evaluateStage11Gates(baseContext);

      expect(evalResult.isReady).toBe(true);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.READY_FOR_REVIEW);
      expect(evalResult.appliedPolicy).toBeDefined();
      expect(evalResult.appliedPolicy.policyMode).toBe("DEFAULT_OBSERVATION");
      expect(evalResult.appliedPolicy.policyHash).toMatch(/^[a-f0-9]{64}$/);

      // Invariant check: READY != release authorization
      expect(evalResult.reason).toBe(CDAS_REASON_CODES.GATE_EVALUATION_STAGE14_REQUIRED);
      expect(evalResult.humanPresenceGateMandatory).toBe(true);
      expect(evalResult.summary).toContain("Stage 14 human review gate remains mandatory");
    });

    it("fails closed immediately on invalid policy configuration", () => {
      const evalResult = evaluateStage11Gates({
        ...baseContext,
        policy: { blockingSeverities: ["NON_EXISTENT_SEVERITY"] },
      });

      expect(evalResult.isReady).toBe(false);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.NOT_READY);
      expect(evalResult.reason).toBe(STAGE11_REASON_CODES.POLICY_VALIDATION_FAILED);
      expect(evalResult.blockers[0]).toContain("Policy configuration validation failed");
    });
  });

  describe("Scanner Upgrade Ruleset Gate F Enforcement (upgrade_rules.txt)", () => {
    it("fails Gate F fail-closed when upgrade audit record is BLOCKED_NO_ACCEPTABLE_CANDIDATE", () => {
      const evalResult = evaluateStage11Gates({
        ...baseContext,
        upgradeAuditRecords: [
          {
            schema: "cdas.scanner_upgrade_audit_record.v1",
            toolId: "cdas.supply_chain.trivy",
            timestamp: "2026-10-19T12:00:00.000Z",
            policyVersion: 1,
            catalogVersion: "2026.10.19.1",
            currentPin: {
              version: "v0.57.1",
              imageDigest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            },
            triggers: [
              {
                trigger: "BLOCKING_VULNERABILITY",
                tripped: true,
                detail: "CVE-2026-9999",
              },
            ],
            provenanceVerification: { verified: true, detail: "cosign" },
            databaseStatus: { compatible: true, fresh: true },
            validationStatus: "NOT_APPLICABLE",
            resolution: "BLOCKED_NO_ACCEPTABLE_CANDIDATE",
            gateEffect: "BLOCKING",
            auditReason: "No acceptable upgrade candidate found",
          },
        ],
      });

      expect(evalResult.isReady).toBe(false);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.NOT_READY);
      expect(evalResult.reason).toBe(STAGE11_REASON_CODES.SCANNER_UPGRADE_POLICY_BLOCKED);
      expect(evalResult.blockers.some((b) => b.includes("resolution=BLOCKED_NO_ACCEPTABLE_CANDIDATE"))).toBe(true);
    });

    it("fails Gate F fail-closed when upgrade audit record is UPGRADE_PENDING_VALIDATION", () => {
      const evalResult = evaluateStage11Gates({
        ...baseContext,
        upgradeAuditRecords: [
          {
            schema: "cdas.scanner_upgrade_audit_record.v1",
            toolId: "cdas.supply_chain.trivy",
            timestamp: "2026-10-19T12:00:00.000Z",
            policyVersion: 1,
            catalogVersion: "2026.10.19.1",
            currentPin: {
              version: "v0.57.1",
              imageDigest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            },
            triggers: [
              {
                trigger: "CAPABILITY_GAP",
                tripped: true,
                detail: "Missing CVSS_V4",
              },
            ],
            proposedPin: {
              version: "v0.76.0",
              imageDigest: "sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222",
            },
            provenanceVerification: { verified: true, detail: "cosign" },
            databaseStatus: { compatible: true, fresh: true },
            validationStatus: "PENDING_VALIDATION",
            resolution: "UPGRADE_PENDING_VALIDATION",
            gateEffect: "BLOCKING",
            auditReason: "Upgrade required but candidate pending regression testing",
          },
        ],
      });

      expect(evalResult.isReady).toBe(false);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.NOT_READY);
      expect(evalResult.reason).toBe(STAGE11_REASON_CODES.SCANNER_UPGRADE_POLICY_BLOCKED);
      expect(evalResult.blockers.some((b) => b.includes("resolution=UPGRADE_PENDING_VALIDATION"))).toBe(true);
    });

    it("passes Gate F when resolution is RETAIN_PIN with neutral gate effect and valid evidence", () => {
      const evalResult = evaluateStage11Gates({
        ...baseContext,
        upgradeAuditRecords: [
          {
            schema: "cdas.scanner_upgrade_audit_record.v1",
            toolId: "cdas.supply_chain.trivy",
            timestamp: "2026-10-19T12:00:00.000Z",
            policyVersion: 1,
            catalogVersion: "2026.10.19.1",
            currentPin: {
              version: "v0.76.0",
              imageDigest: "sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222",
            },
            triggers: [
              { trigger: "BLOCKING_VULNERABILITY", tripped: false, detail: "none" },
              { trigger: "CAPABILITY_GAP", tripped: false, detail: "none" },
              { trigger: "MANIFEST_INCOMPATIBILITY", tripped: false, detail: "none" },
              { trigger: "DATABASE_INCOMPATIBILITY", tripped: false, detail: "none" },
              { trigger: "SUPPLY_CHAIN_VERIFICATION_FAILURE", tripped: false, detail: "none" },
            ],
            provenanceVerification: { verified: true, detail: "aquasec/cosign" },
            databaseStatus: { compatible: true, fresh: true },
            validationStatus: "VALIDATED",
            resolution: "RETAIN_PIN",
            gateEffect: "NEUTRAL",
            auditReason: "All mandatory upgrade requirements verified; retaining pinned version",
          },
        ],
      });

      expect(evalResult.isReady).toBe(true);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.READY_FOR_REVIEW);
    });

    it("enforces core invariant: RETAIN_PIN does not substitute for actual execution (fails if scanner execution was NOT_PERFORMED)", () => {
      const evalResult = evaluateStage11Gates({
        ...baseContext,
        upgradeAuditRecords: [
          {
            schema: "cdas.scanner_upgrade_audit_record.v1",
            toolId: "cdas.supply_chain.trivy",
            timestamp: "2026-10-19T12:00:00.000Z",
            policyVersion: 1,
            catalogVersion: "2026.10.19.1",
            currentPin: {
              version: "v0.76.0",
              imageDigest: "sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222",
            },
            triggers: [],
            provenanceVerification: { verified: true, detail: "cosign" },
            databaseStatus: { compatible: true, fresh: true },
            validationStatus: "VALIDATED",
            resolution: "RETAIN_PIN",
            gateEffect: "NEUTRAL",
            auditReason: "Pin retained",
          },
        ],
        executionRecords: [
          {
            schema: "cdas.scanner_execution_record.v1",
            toolId: "cdas.supply_chain.trivy",
            toolName: "trivy",
            timestamp: "2026-10-19T12:00:00.000Z",
            executionTarget: {
              workspaceRoot: testTempPath(import.meta.url, "workspace"),
              manifestsChecked: ["package.json"],
              commitRevision: "HEAD",
            },
            containment: {
              isolationMode: "CONTAINER",
              sandboxEngine: "docker",
              containerImage: "cdas-scanners:latest",
              networkIsolated: true,
              readOnlyRoot: true,
            },
            execution: {
              command: ["trivy", "fs"],
              durationMs: 0,
              exitCode: 1,
              stdoutDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
              stderrDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            },
            normalization: {
              findingsExtracted: 0,
              schemaVersion: "cdas.dependency_record.v1",
            },
            outcome: "NOT_PERFORMED",
            reasonCode: "TOOL_NOT_PROVISIONED",
          },
        ],
      });

      // Even though upgrade policy resolution was RETAIN_PIN, Gate F must block because execution was NOT_PERFORMED!
      expect(evalResult.isReady).toBe(false);
      expect(evalResult.status).toBe(CDAS_STATUS_CODES.NOT_READY);
      expect(evalResult.blockers.some((b) => b.includes("NOT_PERFORMED"))).toBe(true);
    });
  });
});

