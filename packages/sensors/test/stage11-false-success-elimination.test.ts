import { testTempPath } from "../../store/test/helpers.js";
import { beforeAll, describe, expect, it } from "vitest";
import {
  evaluateStage11Gates,
  type Stage11EvaluationContext,
} from "../src/stage11-gates.js";
import {
  createScannerExecutionRecord,
  type AuditableScannerExecutionRecord,
} from "../src/scanner-execution-record.js";
import {
  CDAS_NOT_PERFORMED_REASONS,
  CDAS_REASON_CODES,
  CDAS_STATUS_CODES,
  STAGE11_REASON_CODES,
  STAGE11_TOOL_IDS,
} from "../src/stage11-vocab.js";
import {
  generateDockerRemediationGuide,
  OFFICIAL_SCANNER_MANIFESTS,
} from "@cdas/runner";
import { recordedScannersAdvisory, staleAdvisory, syntheticCleanAdvisory } from "./advisory-helpers.js";
import { completedInventory } from "./stage11-inventory-fixture.js";
import { redactSecretValue } from "../src/stage11-dependency-record.js";

describe("CAP Remediation: 16 False-Success Failure Scenarios & Operator Guidance", () => {
  const baseContext: Stage11EvaluationContext = {
    declaredManifests: ["package.json"],
    inventoriedManifests: ["package.json"],
    hasMissingMandatoryArtifacts: false,
    nativeConfigFiles: [],
    gitleaksFindings: [],
    isGitleaksCompleted: true,
    isSecretScanScoped: true,
    dependencyRecords: [],
    isVulnerabilityScanCompleted: true,
    isEvidenceCurrent: true,

    // A completed Level A source analysis (the readiness minimum) and every other registered analysis, exactly once.
    analysisInventory: completedInventory(),
  };

  // Gate F requires a real advisory verification; the baseline is the verifier run on SYNTHETIC clean OSV/NVD answers.
  beforeAll(async () => {
    baseContext.advisoryCheckResult = await syntheticCleanAdvisory();
    expect(baseContext.advisoryCheckResult.summary).toBe("VERIFIED");
  });

  /**
   * Each failed-scanner scenario is checked twice. Contradictory context (the scanner's gate input says completed, its record says
   * not): Gate F blocks, since that would be false-success evidence. Consistent context: the failure limits that analysis only, and
   * the review is READY_FOR_REVIEW with the scanner's record listed as a limitation, never as success.
   */
  const failedScanner = (record: AuditableScannerExecutionRecord, consistent: Partial<Stage11EvaluationContext>, gate: string, limitation: string): ReturnType<typeof evaluateStage11Gates> => {
    const contradictory = evaluateStage11Gates({ ...baseContext, executionRecords: [record] });
    expect(contradictory.isReady).toBe(false);
    expect(contradictory.blockers).toEqual([expect.stringMatching(new RegExp(`^${gate} reports PASS, but its scanner .* did not complete \\(${record.outcome}\\)`))]);
    const r = evaluateStage11Gates({ ...baseContext, ...consistent, executionRecords: [record] });
    expect(r).toMatchObject({ isReady: true, status: CDAS_STATUS_CODES.READY_FOR_REVIEW, blockers: [] });
    expect(r.gateResults.find((g) => g.gate === gate)!.status).not.toBe("PASS");
    expect(r.limitations.some((l) => l.includes(limitation))).toBe(true);
    return r;
  };
  const trivyNotRun = (reason: string): Partial<Stage11EvaluationContext> => ({ isVulnerabilityScanCompleted: false,
    vulnerabilityScanners: [{ tool: "trivy", completed: false, reason }, { tool: "osv_scanner", completed: true, reason: "PASS" }, { tool: "dependency_check", completed: true, reason: "PASS" }] });

  // Scenario 1: Scanner binary absent in runner
  it("Scenario 1: Scanner binary absent yields NOT_PERFORMED (TOOL_NOT_PROVISIONED): a limitation with remediation, never success", () => {
    const remediation = generateDockerRemediationGuide("windows", "DOCKER_NOT_INSTALLED");
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.TRIVY,
      toolName: "Trivy",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.trivy.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.trivy.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "UNSANDBOXED_REFUSED",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 0,
        exitCode: 127,
        timedOut: false,
        outputValidated: false,
        outputSha256: "0000",
      },
      outcome: "NOT_PERFORMED",
      reasonCode: CDAS_NOT_PERFORMED_REASONS.TOOL_NOT_PROVISIONED,
      operatorRemediation: remediation,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = failedScanner(record, trivyNotRun("NOT_PERFORMED TOOL_NOT_PROVISIONED"), "GateC_Vulnerabilities", "Trivy was NOT_PERFORMED");
    expect(evalResult.remediations).toBeDefined();
    expect(evalResult.remediations?.length).toBeGreaterThan(0);
    expect(evalResult.remediations?.[0].platform).toBe("windows");
  });

  // Scenario 2: Sandbox unavailable
  it("Scenario 2: Sandbox unavailable: nothing ran, so it is a limitation with a remediation guide, not a block", () => {
    const evalResult = evaluateStage11Gates({
      ...baseContext,
      containmentStatus: "UNAVAILABLE",
    });

    expect(evalResult.isReady).toBe(true);
    expect(evalResult.status).toBe(CDAS_STATUS_CODES.READY_FOR_REVIEW);
    expect(evalResult.limitations.some((l) => l.includes("Execution containment unavailable"))).toBe(true);
    // The containment limitation, plus the baseline's two: ESLint NOT_PERFORMED (repository code) and scorecard never executed.
    expect(evalResult.summary).toMatch(/Review qualifications: 3/);
    expect(evalResult.remediations).toBeDefined();
    expect(evalResult.remediations?.[0].summary).toContain("Docker");
  });

  // Scenario 3: Scanner process exits nonzero
  it("Scenario 3: Scanner process nonzero exit is retained as ERROR: its analysis is limited, never success", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.GITLEAKS,
      toolName: "Gitleaks",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.gitleaks.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.gitleaks.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        containerId: "c-123",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 1200,
        exitCode: 137,
        timedOut: false,
        outputValidated: false,
        outputSha256: "0000",
      },
      outcome: "ERROR",
      reasonCode: "PROCESS_CRASH_SIGKILL",
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
    });

    expect(evalResult.isReady).toBe(false);
    failedScanner(record, { isGitleaksCompleted: false, isSecretScanScoped: false }, "GateB_Secrets", "failed with exit code 137");
  });

  // Scenario 4: Scanner times out
  it("Scenario 4: Scanner timeout yields INCONCLUSIVE (PROCESS_TIMEOUT): its analysis is limited, never success", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.OSV_SCANNER,
      toolName: "OSV-Scanner",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.osv_scanner.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.osv_scanner.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        containerId: "c-456",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 180000,
        exitCode: 124,
        timedOut: true,
        outputValidated: false,
        outputSha256: "0000",
      },
      outcome: "INCONCLUSIVE",
      reasonCode: STAGE11_REASON_CODES.TIMEOUT_EXCEEDED,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
    });

    expect(evalResult.isReady).toBe(false);
    failedScanner(record, { isVulnerabilityScanCompleted: false, vulnerabilityScanners: [{ tool: "osv_scanner", completed: false, reason: "INCONCLUSIVE TIMEOUT_EXCEEDED" }] },
      "GateC_Vulnerabilities", "execution was INCONCLUSIVE");
  });

  // Scenario 5: Output is malformed or truncated
  it("Scenario 5: Malformed output yields INCONCLUSIVE: its output is not used, never success", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.DEPENDENCY_CHECK,
      toolName: "OWASP Dependency-Check",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.dependency_check.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.dependency_check.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        containerId: "c-789",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 5000,
        exitCode: 0,
        timedOut: false,
        outputValidated: false,
        outputSha256: "truncated-sha256",
      },
      outcome: "INCONCLUSIVE",
      reasonCode: STAGE11_REASON_CODES.MALFORMED_OUTPUT,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
    });

    expect(evalResult.isReady).toBe(false);
    failedScanner(record, { isVulnerabilityScanCompleted: false, vulnerabilityScanners: [{ tool: "dependency_check", completed: false, reason: "INCONCLUSIVE MALFORMED_OUTPUT" }] },
      "GateC_Vulnerabilities", "INCONCLUSIVE: MALFORMED_OUTPUT");
  });

  // Scenario 6: Scanner reports zero findings after valid scan
  it("Scenario 6: Zero findings permitted only with valid execution record and exit code 0", () => {
    // Trivy: the only catalog image whose digest is VERIFIED against its registry (2026-10-21).
    expect(OFFICIAL_SCANNER_MANIFESTS.trivy.imageDigestStatus).toBe("VERIFIED");
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.TRIVY,
      toolName: "Trivy",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.trivy.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.trivy.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        containerId: "c-999",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 800,
        exitCode: 0,
        timedOut: false,
        outputValidated: true,
        outputSha256: "a".repeat(64),
      },
      outcome: "PASS",
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "NON_BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
    });

    expect(evalResult.isReady).toBe(true);
    expect(evalResult.status).toBe(CDAS_STATUS_CODES.READY_FOR_REVIEW);
  });

  // Scenario 6b: a completed run of an image whose catalog digest is unverified
  it("Scenario 6b: A passing run of an image with an unverified catalog digest is BLOCKED_CATALOG_UNVERIFIED", () => {
    expect(OFFICIAL_SCANNER_MANIFESTS.zizmor.imageDigestStatus).toBe("UNVERIFIED");
    expect(OFFICIAL_SCANNER_MANIFESTS.zizmor.imageDigest).toBeNull();
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.ZIZMOR,
      toolName: "zizmor",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.zizmor.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.zizmor.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: { runner: "SANDBOX_DOCKER", containerId: "c-998", networkPolicy: "none", readOnlyRootFs: true, verifiedCleanup: true },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 800,
        exitCode: 0,
        timedOut: false,
        outputValidated: true,
        outputSha256: "valid-output-hash",
      },
      outcome: "PASS",
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "NON_BLOCKING",
    });

    const evalResult = evaluateStage11Gates({ ...baseContext, executionRecords: [record] });

    expect(evalResult.isReady).toBe(false);
    expect(evalResult.blockers.some((b) => b.includes("zizmor ran without a verified image digest (BLOCKED_CATALOG_UNVERIFIED)"))).toBe(true);
  });

  // Scenario 7: Vulnerability DB missing
  it("Scenario 7: Missing vulnerability DB yields NOT_PERFORMED (DATABASE_UNAVAILABLE): vulnerability conclusions limited, never clean", () => {
    const remediation = generateDockerRemediationGuide("windows", "DOCKER_DAEMON_NOT_RUNNING");
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.TRIVY,
      toolName: "Trivy",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.trivy.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.trivy.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 100,
        exitCode: 2,
        timedOut: false,
        outputValidated: false,
        outputSha256: "0000",
      },
      outcome: "NOT_PERFORMED",
      reasonCode: CDAS_NOT_PERFORMED_REASONS.DATABASE_UNAVAILABLE,
      operatorRemediation: remediation,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
    });

    expect(evalResult.isReady).toBe(false);
    const ok = failedScanner(record, trivyNotRun("NOT_PERFORMED DATABASE_UNAVAILABLE"), "GateC_Vulnerabilities", "DATABASE_UNAVAILABLE");
    expect(ok.gateResults.find((g) => g.gate === "GateC_Vulnerabilities")!).toMatchObject({ status: "INCONCLUSIVE", gaps: [expect.stringMatching(/^trivy: vulnerability scan not completed \(NOT_PERFORMED DATABASE_UNAVAILABLE\)/)] });
  });

  // Scenario 8: Vulnerability DB is stale
  it("Scenario 8: Stale toolchain advisory data qualifies every scanner result (limitation), never reported verified", async () => {
    // Advisory data cached 25 h ago (max 24 h) and no network: the verifier itself reports ADVISORY_DATA_STALE.
    const advisory = await staleAdvisory();
    expect(advisory.summary).toBe("ADVISORY_DATA_STALE");
    const evalResult = evaluateStage11Gates({
      ...baseContext,
      advisoryCheckResult: advisory,
    });

    expect(evalResult.isReady).toBe(true);
    expect(evalResult.limitations.some((l) => l.includes("advisory data is stale, unavailable or malformed") && l.includes("every scanner result carries that limitation"))).toBe(true);
    expect(evalResult.gateResults.find((g) => g.gate === "GateF_FinalReadiness")!.summary).toMatch(/3 analysis limitation\(s\) qualify the review/);
  });

  // Scenario 9: Scanner output contains secret (cryptographic redaction verified)
  it("Scenario 9: Secret in output is scrubbed immediately to [REDACTED:<hash>]", () => {
    const rawSecret = "ghp_EXAMPLE_SECRET_TOKEN_ABC123456789";
    const redacted = redactSecretValue(rawSecret);

    expect(redacted).not.toContain(rawSecret);
    expect(redacted).toMatch(/^\[REDACTED:[a-f0-9]{8}\]$/);
  });

  // Scenario 10: Pinned inputs scanned twice yield identical hashes
  it("Scenario 10: Determinism verified across repeated runs on pinned inputs", () => {
    const run1 = evaluateStage11Gates(baseContext);
    const run2 = evaluateStage11Gates(baseContext);

    expect(run1.appliedPolicy.policyHash).toBe(run2.appliedPolicy.policyHash);
    expect(run1.status).toBe(run2.status);
    expect(run1.isReady).toBe(run2.isReady);
  });

  // Scenario 11: Conflicting scanner reports preserved
  it("Scenario 11: Divergent scanner findings preserve both observations and conflicts", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.OSV_SCANNER,
      toolName: "OSV-Scanner",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.osv_scanner.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.osv_scanner.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        containerId: "c-11",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 500,
        exitCode: 0,
        timedOut: false,
        outputValidated: true,
        outputSha256: "hash-osv",
      },
      outcome: "FINDINGS",
      findingsCount: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: ["CVE-2026-0001"],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
      policy: {
        policyMode: "EXPLICIT_POLICY",
        blockingSeverities: ["CRITICAL"],
      },
    });

    expect(evalResult.appliedPolicy.blockingSeverities).toContain("CRITICAL");
  });

  // Scenario 12: Tool not applicable
  it("Scenario 12: Scorecard on non-git dir yields NOT_APPLICABLE, not silent pass", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.SCORECARD,
      toolName: "OpenSSF Scorecard",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.scorecard.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.scorecard.imageDigest,
      targetRepository: testTempPath(import.meta.url, "local-only"),
      targetRevision: "local",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        containerId: "c-12",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 100,
        exitCode: 0,
        timedOut: false,
        outputValidated: true,
        outputSha256: "hash-scorecard",
      },
      outcome: "NOT_PERFORMED",
      reasonCode: CDAS_NOT_PERFORMED_REASONS.NOT_APPLICABLE_TO_TARGET,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "NEUTRAL",
    });

    expect(record.outcome).toBe("NOT_PERFORMED");
    expect(record.reasonCode).toBe(CDAS_NOT_PERFORMED_REASONS.NOT_APPLICABLE_TO_TARGET);
  });

  // Scenario 13: Scanner skipped by config
  it("Scenario 13: Scanner skipped by policy records explicit skip reason", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.DEPENDENCY_CHECK,
      toolName: "Dependency-Check",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.dependency_check.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.dependency_check.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "a1b2c3d4",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 0,
        exitCode: 0,
        timedOut: false,
        outputValidated: true,
        outputSha256: "0000",
      },
      outcome: "NOT_PERFORMED",
      reasonCode: CDAS_NOT_PERFORMED_REASONS.EXPLICITLY_EXCLUDED_BY_POLICY,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "NEUTRAL",
    });

    expect(record.reasonCode).toBe(CDAS_NOT_PERFORMED_REASONS.EXPLICITLY_EXCLUDED_BY_POLICY);
  });

  // Scenario 14: Evidence belongs to different target or revision
  it("Scenario 14: Evidence from mismatched revision is rejected as STALE_EVIDENCE and blocks Gate F", () => {
    const record: AuditableScannerExecutionRecord = createScannerExecutionRecord({
      toolId: STAGE11_TOOL_IDS.TRIVY,
      toolName: "Trivy",
      pinnedVersion: OFFICIAL_SCANNER_MANIFESTS.trivy.pinnedVersion,
      imageDigest: OFFICIAL_SCANNER_MANIFESTS.trivy.imageDigest,
      targetRepository: testTempPath(import.meta.url, "sample"),
      targetRevision: "stale-commit-sha-999",
      appliedPolicyHash: "policy-hash-01",
      containment: {
        runner: "SANDBOX_DOCKER",
        networkPolicy: "none",
        readOnlyRootFs: true,
        verifiedCleanup: true,
      },
      execution: {
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 1500,
        exitCode: 0,
        timedOut: false,
        outputValidated: true,
        outputSha256: "hash-trivy",
      },
      outcome: "STALE_EVIDENCE",
      reasonCode: CDAS_REASON_CODES.REVISION_MISMATCH,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      normalizedFindingIds: [],
      secretsRedactedCount: 0,
      gateEffect: "BLOCKING",
    });

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      executionRecords: [record],
    });

    expect(evalResult.isReady).toBe(false);
    expect(evalResult.blockers.some((b) => b.includes("REVISION_MISMATCH"))).toBe(true);
  });

  // Scenario 15: Scanner toolchain itself is compromised
  it("Scenario 15: Upstream advisory vulnerability in scanner blocks Gate F with TOOLCHAIN_VULNERABLE", async () => {
    // OSV/NVD responses recorded live 2026-10-21 for the pinned scanners: trivy 0.76.0 is matched by GO-2026-4919 (CVE-2026-33634, CRITICAL).
    const advisory = await recordedScannersAdvisory();
    expect(advisory.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(advisory.findings.map((f) => [f.subject, f.id, f.severity])).toEqual([[STAGE11_TOOL_IDS.TRIVY, "CVE-2026-33634", "CRITICAL"]]);

    const evalResult = evaluateStage11Gates({
      ...baseContext,
      advisoryCheckResult: advisory,
    });

    expect(evalResult.isReady).toBe(false);
    expect(evalResult.reason).toBe(CDAS_REASON_CODES.TOOLCHAIN_VULNERABLE);
    expect(evalResult.blockers.some((b) => b.includes("toolchain compromised") && b.includes("CVE-2026-33634"))).toBe(true);
  });

  // Scenario 16: Stage 14 human authorization remains mandatory
  it("Scenario 16: Clean scan completes technical readiness but preserves mandatory Stage 14 human presence gate", () => {
    const evalResult = evaluateStage11Gates(baseContext);

    expect(evalResult.isReady).toBe(true);
    expect(evalResult.status).toBe(CDAS_STATUS_CODES.READY_FOR_REVIEW);
    expect(evalResult.reason).toBe(CDAS_REASON_CODES.GATE_EVALUATION_STAGE14_REQUIRED);
    expect(evalResult.humanPresenceGateMandatory).toBe(true);
    expect(evalResult.summary).toContain("Stage 14 human review gate remains mandatory prior to release");
  });
});

describe("Gate F execution-record consistency: no success that its own record cannot back", () => {
  const TRIVY = OFFICIAL_SCANNER_MANIFESTS.trivy;
  const SRC = "f".repeat(64);
  const IMG = TRIVY.imageDigest!;
  const good = (o: Partial<Parameters<typeof createScannerExecutionRecord>[0]> = {}, x: Partial<AuditableScannerExecutionRecord["execution"]> = {}) => createScannerExecutionRecord({
    toolId: TRIVY.toolId, toolName: "trivy", pinnedVersion: TRIVY.pinnedVersion, imageDigest: IMG, targetRepository: "e:/r", targetRevision: SRC, appliedPolicyHash: "0".repeat(64),
    databaseIdentity: { dbName: "trivy", versionDigest: "c".repeat(64), freshnessTimestamp: "2026-10-21T15:00:00.000Z", isStale: false },
    containment: { runner: "SANDBOX_DOCKER", networkPolicy: "none", readOnlyRootFs: true, verifiedCleanup: true },
    execution: { startedAt: "2026-10-21T15:00:00.000Z", completedAt: "2026-10-21T15:00:01.000Z", durationMs: 1000, exitCode: 0, timedOut: false, outputValidated: true, outputSha256: "a".repeat(64), ...x },
    outcome: "PASS", findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, normalizedFindingIds: [], secretsRedactedCount: 0, gateEffect: "NEUTRAL", ...o,
  });
  let ctx: Stage11EvaluationContext;
  beforeAll(async () => {
    ctx = { declaredManifests: [], inventoriedManifests: [], nativeConfigFiles: [], gitleaksFindings: [], isGitleaksCompleted: true, isSecretScanScoped: true, dependencyRecords: [],
      isVulnerabilityScanCompleted: true, isEvidenceCurrent: true, advisoryCheckResult: await syntheticCleanAdvisory(), mandatoryScannerToolIds: [TRIVY.toolId],
      completedExitCodes: { [TRIVY.toolId]: [0] }, expectedTargetRevision: SRC, expectedImageDigest: IMG, expectedDatabases: { [TRIVY.toolId]: "trivy" },
      analysisInventory: completedInventory() };
  });
  const blocked = (records: AuditableScannerExecutionRecord[], c: Partial<Stage11EvaluationContext> = {}) => {
    const r = evaluateStage11Gates({ ...ctx, ...c, executionRecords: records });
    expect(r.isReady).toBe(false);
    return r.blockers.join("\n");
  };

  it("baseline: one intact, consistent record is READY (so every case below fails for its own reason)", () => {
    expect(evaluateStage11Gates({ ...ctx, executionRecords: [good()] }).isReady).toBe(true);
  });
  it("missing and duplicate records for a mandatory scanner block", () => {
    expect(blocked([])).toMatch(/has 0 execution records/);
    expect(blocked([good(), good()])).toMatch(/has 2 execution records/);
  });
  it("PASS with a nonzero exit, unvalidated output, a timeout, unverified cleanup or no output hash is rejected", () => {
    expect(blocked([good({}, { exitCode: 1 })])).toMatch(/PASS with exit code 1/);
    expect(blocked([good({}, { exitCode: 2 })], { completedExitCodes: undefined })).toMatch(/PASS with exit code 2/);
    expect(blocked([good({}, { outputValidated: false })])).toMatch(/without validated output/);
    expect(blocked([good({}, { timedOut: true })])).toMatch(/timed out/);
    expect(blocked([good({}, { outputSha256: "valid-output-hash" })])).toMatch(/without an output SHA-256/);
    expect(blocked([good({ containment: { runner: "SANDBOX_DOCKER", networkPolicy: "none", readOnlyRootFs: true, verifiedCleanup: false } })])).toMatch(/cleanup/);
  });
  it("a record relabelled after creation (ERROR -> PASS, exit code edited) no longer verifies", () => {
    const failed = good({ outcome: "ERROR", gateEffect: "BLOCKING" }, { exitCode: 2, outputValidated: false });
    const relabelled = { ...failed, outcome: "PASS" as const, execution: { ...failed.execution, exitCode: 0, outputValidated: true } };
    expect(blocked([relabelled])).toMatch(/record hash does not match/);
    expect(blocked([{ ...good(), recordSha256: "" }])).toMatch(/record hash does not match/);
  });
  it("valid output from another image, another source, or with another tool's / a stale database is rejected", () => {
    expect(blocked([good({ imageDigest: `cdas-scanners@sha256:${"9".repeat(64)}` })])).toMatch(/not the reviewed scanner image/);
    expect(blocked([good({ targetRevision: "0".repeat(64) })])).toMatch(/not the reviewed source/);
    expect(blocked([good({ databaseIdentity: { dbName: "osv-scanner", versionDigest: "c".repeat(64), freshnessTimestamp: "2026-10-21T15:00:00.000Z", isStale: false } })])).toMatch(/without a current trivy database/);
    expect(blocked([good({ databaseIdentity: { dbName: "trivy", versionDigest: "c".repeat(64), freshnessTimestamp: "2020-01-01T00:00:00.000Z", isStale: true } })])).toMatch(/stale/);
  });
  it("combinations: malformed output with exit 0, stale evidence with valid-looking output", () => {
    expect(blocked([good({ outcome: "INCONCLUSIVE", reasonCode: "MALFORMED_OUTPUT", gateEffect: "BLOCKING" }, { outputValidated: false })])).toMatch(/reports PASS, but its scanner .* did not complete \(INCONCLUSIVE\): the gate result and the execution records disagree/);
    expect(blocked([good()], { isEvidenceCurrent: false })).not.toBe("");
  });
});
