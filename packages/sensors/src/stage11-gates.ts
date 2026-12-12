/**
 * CDAS Stage 11: Deterministic Gates Engine (Gates A through F).
 * Governed by buildplan_updated_3.md (§28–32, §42 Fifth),
 * CDAS-Stage-11-Full-Implementation-Prompt.md (§5, §6),
 * stage11_flowchart.png, and stage11_3.txt (authoritative corrective action).
 *
 * Invariants:
 * 1. Deterministic-only verdicts (no probabilistic, heuristic, or model-based decisions).
 * 2. Missing/unknown never silently passes.
 * 3. Secrets always cryptographically redacted.
 * 4. Separation of evidence collection/observation from release-blocking policy.
 * 5. Gate F enforces Final Readiness (completeness, freshness, mandatory obligations, no bypass of Gates C-E).
 * 6. READY_FOR_REVIEW != release authorization (Stage 14 human presence gate remains mandatory).
 */

import { hashJson } from "@cdas/core";
import {
  type OperatorRemediationGuide,
  generateDockerRemediationGuide,
  type AdvisoryCheckResult,
  advisoryResultIntact,
  type ScannerUpgradeAuditRecord,
} from "@cdas/runner";
import type { NormalizedGitleaksFinding, GitleaksFinding } from "./supply-gitleaks.js";
import type { NormalizedDependencyRecord } from "./stage11-dependency-record.js";
import type { HardeningFlagObservation, NativeSupplyReport } from "./native-supply-chain.js";
import type { ZizmorAlert } from "./ci-zizmor.js";
import type { LockCoverage, NoDeclarationRecord } from "./lock-evidence.js";
import { REFERENCE_GAP_CODES, REFERENCE_DISCOVERY_SCOPE, type ReferenceEvidence, type ReferenceGapCode, type ReferenceKind } from "./stage11-references.js";
import type { ScorecardCheckResult, ScorecardPosture } from "./posture-scorecard.js";
import { scannerExecutionRecordProblems, type AuditableScannerExecutionRecord } from "./scanner-execution-record.js";
import { CDAS_REASON_CODES, CDAS_STATUS_CODES, STAGE11_REASON_CODES, STAGE11_SCHEMA_VERSIONS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { STAGE11_ANALYSIS_REGISTRY, type AnalysisInventoryEntry, type UnexaminedSource } from "./stage11-analyses.js";

/** The gate whose conclusions each scanner's record backs: a PASS there with that scanner not completed is a contradiction. */
const GATE_OF_TOOL: Record<string, GateResult["gate"]> = {
  [STAGE11_TOOL_IDS.GITLEAKS]: "GateB_Secrets",
  [STAGE11_TOOL_IDS.TRIVY]: "GateC_Vulnerabilities",
  [STAGE11_TOOL_IDS.OSV_SCANNER]: "GateC_Vulnerabilities",
  [STAGE11_TOOL_IDS.DEPENDENCY_CHECK]: "GateC_Vulnerabilities",
  [STAGE11_TOOL_IDS.ZIZMOR]: "GateE_CIPosture",
};

export type GateStatus = "PASS" | "FAIL" | "INCONCLUSIVE" | "NOT_PERFORMED" | "NOT_APPLICABLE";

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

const VALID_SEVERITIES: ReadonlySet<string> = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);

/**
 * Caller-provided policy input options.
 */
export interface Stage11PolicyInput {
  /** Mode: DEFAULT_OBSERVATION or EXPLICIT_POLICY */
  policyMode?: "DEFAULT_OBSERVATION" | "EXPLICIT_POLICY" | undefined;
  /** Vulnerability severities that block Gate C. */
  blockingSeverities?: string[] | undefined;
  /** If true, missing compiler/linker stack protection blocks Gate D. Default: false. */
  requireStackProtection?: boolean | undefined;
  /** Minimum OpenSSF Scorecard aggregate score (0.0 to 10.0). If null, Scorecard is observation-only. */
  minScorecardScore?: number | null | undefined;
  /** Workflow alert severities that block Gate E. */
  blockingWorkflowSeverities?: string[] | undefined;
  /**
   * A predefined CDAS review profile (STAGE11_REVIEW_PROFILES). Absent: DEFAULT. Callers choose a profile by name; they cannot
   * supply their own list of optional audits or a version label, so no caller can invent a weaker policy.
   */
  reviewProfile?: Stage11ReviewProfileId | undefined;
  /**
   * If true, a gitleaks finding blocks readiness (Gate B FAIL as a policy verdict; the scan itself still counts as completed).
   * Default false. Stricter only: it never relaxes the fail-closed rules (incomplete scan, invalid output, unredacted secret).
   */
  blockOnSecretFindings?: boolean | undefined;
  /**
   * If true, any dependency evidence gap (Gate A) blocks readiness. Default false: gaps stay visible and limit the dependency
   * conclusions, but never stop the review of the source CDAS can examine. Stricter only. It covers the Gate A dependency evidence
   * states the user defined (2026-10-22): declaration, lockfile link, lockfile parsed ("did the appropriate scanner or parser
   * successfully process it", hence the SCANNER_* kinds) and graph resolved. Vulnerability analysis coverage (a scanner that did not
   * complete, an ecosystem it parsed but could not analyze) is Gate C's and is not part of it: see requireCompleteVulnerabilityCoverage.
   */
  requireCompleteDependencyEvidence?: boolean | undefined;
  /**
   * If true, incomplete vulnerability-scanner coverage (Gate C) blocks readiness as a caller-policy decision: an applicable
   * vulnerability scanner that did not complete, or an ecosystem a scanner parsed but did not analyze. Default false: the gaps stay
   * visible and make the vulnerability conclusions INCONCLUSIVE / NOT_PERFORMED. Stricter only; it never alters the scanner evidence
   * or removes findings (user decision 2026-10-22).
   */
  requireCompleteVulnerabilityCoverage?: boolean | undefined;
}

/**
 * zizmor (pinned 0.9.2) audits that need the GitHub API. Under --offline they are never performed (verified 2026-10-22 on the pinned
 * image: "skipping <audit>: can't run without a GitHub API token"). They are REQUIRED unless the review profile makes them optional.
 */
export const ZIZMOR_API_AUDITS = ["impostor-commit", "known-vulnerable-actions", "ref-confusion"] as const;

export type Stage11ReviewProfileId = "DEFAULT" | "OFFLINE_LIMITED";

/**
 * Dependency evidence gap kinds (user decisions 2026-10-22). CDAS is a code-review system, not an audit: a gap in dependency evidence
 * never stops the review of the source CDAS can examine, and never turns successful analysis into a failure. Each gap stays visible in
 * Gate A and the receipt and makes the dependency-specific conclusions it touches INCONCLUSIVE; it never becomes a clean result.
 * SCANNER_* gaps: no completed scanner parsed a declared file that exists (the user-defined "lockfile parsed" state). The others:
 * the repository does not provide the evidence.
 * Only the caller's explicit, stricter-only requireCompleteDependencyEvidence option makes them block readiness. An ecosystem a
 * vulnerability scanner parsed but could not analyze is an analysis-coverage limitation, not dependency evidence: it is recorded by
 * Gate C (VulnerabilityScanCoverage), never here.
 */
export const DEPENDENCY_GAP_KINDS = [
  "SCANNER_NOT_INVENTORIED", "SCANNER_LOCK_NOT_PARSED",
  "LOCK_MISSING", "LOCK_UNSUPPORTED", "LOCK_AMBIGUOUS", "LOCK_MALFORMED",
  "GRAPH_INCONCLUSIVE", "GRAPH_UNSUPPORTED", "GRAPH_MISSING", "GRAPH_MALFORMED",
] as const;
export type DependencyGapKind = (typeof DEPENDENCY_GAP_KINDS)[number];

/** Gate A's evidence-coverage dimension, kept apart from whether the review executed. */
export interface DependencyEvidenceCoverage {
  /** True only when every dependency-declaring project is COVERED, parsed by a completed scanner and RESOLVED, and every declared manifest was inventoried. */
  complete: boolean;
  /** The caller's requireCompleteDependencyEvidence setting: whether gaps block readiness. */
  requireComplete: boolean;
  gaps: { manifest: string; kind: DependencyGapKind }[];
}

/**
 * Reference evidence gap kinds (Gate B directive section 8; added to the vocabulary at wiring time, user decision 2026-10-22). They are
 * recorded on each reference (stage11-references.ts) and reported by Gate A apart from the dependency gaps above, keyed by the
 * declaring file and target, never by manifest alone.
 */
export const REFERENCE_GAP_KINDS = REFERENCE_GAP_CODES;
export type ReferenceGapKind = ReferenceGapCode;

/**
 * Which reference gaps block readiness under requireCompleteDependencyEvidence (user decision 2026-10-22: block when a reference gap
 * prevents the required dependency evidence from being complete, never merely because a reference is remote or unverified). Every
 * gap code and record is kept whether or not it blocks; by default none blocks.
 * - REF_TARGET_ABSENT blocks: a target expected in the snapshot is missing, so neither its code nor its dependencies are evidenced.
 * - REF_MUTABLE blocks: what the reference resolves to is not fixed, so the dependency it adds is not determined. No exception for a
 *   lockfile (user decision 2026-10-22): CDAS does not read or verify the revision a lockfile records, so that resolution cannot excuse
 *   a mutable reference. Revisit only when the resolution is directly verified and bound to the reviewed snapshot.
 * - REF_OUT_OF_SCOPE alone does not block: a target outside the snapshot (a remote one included) is a limit of the review's scope.
 * - REF_UNVERIFIED alone does not block: an unverified identity (for example a submodule's unread pinned commit) is a limitation.
 */
export const REFERENCE_STRICT_BLOCKING_POLICY = {
  version: "cdas.stage11_reference_blocking.v1",
  blocking: ["REF_TARGET_ABSENT", "REF_MUTABLE"] as readonly ReferenceGapKind[],
} as const;

/** Whether one reference gap blocks under requireCompleteDependencyEvidence, and why (REFERENCE_STRICT_BLOCKING_POLICY). */
export function referenceGapBlocksUnderStrictPolicy(code: ReferenceGapKind): { blocks: boolean; reason: string } {
  if (!REFERENCE_STRICT_BLOCKING_POLICY.blocking.includes(code)) return { blocks: false, reason: `${code} is a scope or verification limitation, not missing dependency evidence` };
  return { blocks: true, reason: code === "REF_TARGET_ABSENT" ? "the target's code and dependencies are not in the snapshot" : "the dependency it adds is not determined" };
}

/** Gate A's reference-evidence dimension, kept apart from dependencyCoverage and from whether the review executed. */
export interface ReferenceEvidenceCoverage {
  /** True only when no discovered reference has a gap and no declaration was left unread (notes). Within `scope` only. */
  complete: boolean;
  /** The caller's requireCompleteDependencyEvidence setting: whether the strict-blocking gaps block readiness. */
  requireComplete: boolean;
  /** REFERENCE_STRICT_BLOCKING_POLICY.version. */
  blockingPolicy: string;
  /** What CDAS's reference discovery reads and does not read: complete never means complete beyond it. */
  scope: string;
  references: number;
  /** One per gap code on a reference; target as written (credentials redacted). */
  gaps: { file: string; field: string; kind: ReferenceKind; target: string; code: ReferenceGapKind; strictBlocking: boolean }[];
  /** Declarations CDAS saw but did not read, or files it could not read for references. */
  notes: { file: string; reason: string }[];
}

/** Kinds of vulnerability-scanner coverage gap (Gate C): a scanner that did not complete, or an ecosystem one did not analyze. */
export const VULNERABILITY_COVERAGE_GAP_KINDS = ["SCANNER_NOT_COMPLETED", "ECOSYSTEM_NOT_ANALYZED"] as const;
export type VulnerabilityCoverageGapKind = (typeof VULNERABILITY_COVERAGE_GAP_KINDS)[number];

/** Gate C's scanner-coverage dimension: an analysis-coverage record, separate from the repository's dependency evidence (Gate A). */
export interface VulnerabilityScanCoverage {
  /** True only when every vulnerability scanner completed and analyzed every ecosystem it parsed. */
  complete: boolean;
  /** The caller's requireCompleteVulnerabilityCoverage setting: whether gaps block readiness. */
  requireComplete: boolean;
  /** subject: the scanner (SCANNER_NOT_COMPLETED) or the source file (ECOSYSTEM_NOT_ANALYZED). */
  gaps: { tool: string; kind: VulnerabilityCoverageGapKind; subject: string; ecosystem?: string | undefined }[];
}

/**
 * The only review profiles (user decision 2026-10-22). Defined and versioned in CDAS; a change to a profile's meaning needs a new
 * version here. A profile that makes an audit optional never makes it pass: it stays visibly NOT_PERFORMED with its limitation.
 */
export const STAGE11_REVIEW_PROFILES: Readonly<Record<Stage11ReviewProfileId, { version: string; optionalWorkflowAudits: readonly string[]; description: string }>> = {
  DEFAULT: { version: "cdas.stage11_profile.default.v1", optionalWorkflowAudits: [], description: "every workflow audit is required" },
  OFFLINE_LIMITED: {
    version: "cdas.stage11_profile.offline_limited.v1",
    optionalWorkflowAudits: [...ZIZMOR_API_AUDITS],
    description: "the GitHub-API zizmor audits are optional (reported NOT_PERFORMED with their coverage limitation); everything else is as DEFAULT",
  },
};

export interface WorkflowAuditStatus {
  audit: string;
  status: "PERFORMED" | "NOT_PERFORMED";
  required: boolean;
  reason: string;
  /** What the audit needs that this run did not have. */
  dependency?: string | undefined;
}

/** Gate E's two separate facts: did the scanner finish validly, and were all audits the policy requires performed. */
export interface WorkflowCoverage {
  executionComplete: boolean;
  requiredCoverageComplete: boolean;
  /** "<profile id>@<profile version>". */
  reviewProfile: string;
  audits: WorkflowAuditStatus[];
}

/**
 * Validated, normalized, immutable policy configuration bound to the evaluation run.
 */
export interface Stage11PolicyConfig {
  readonly policyMode: "DEFAULT_OBSERVATION" | "EXPLICIT_POLICY";
  readonly blockingSeverities: readonly SeverityLevel[];
  readonly requireStackProtection: boolean;
  readonly minScorecardScore: number | null;
  readonly blockingWorkflowSeverities: readonly SeverityLevel[];
  readonly reviewProfile: Stage11ReviewProfileId;
  readonly reviewProfileVersion: string;
  /** Derived from the profile, never from the caller. */
  readonly optionalWorkflowAudits: readonly string[];
  readonly blockOnSecretFindings: boolean;
  /** Stricter only (default false): dependency evidence gaps block readiness instead of limiting dependency conclusions. */
  readonly requireCompleteDependencyEvidence: boolean;
  /** Stricter only (default false): vulnerability-scanner coverage gaps block readiness instead of limiting vulnerability conclusions. */
  readonly requireCompleteVulnerabilityCoverage: boolean;
  /** Canonical SHA-256 digest of the resolved policy for cryptographic receipt binding. */
  readonly policyHash: string;
}

export interface GateResult {
  gate:
    | "GateA_Inventory"
    | "GateB_Secrets"
    | "GateC_Vulnerabilities"
    | "GateD_NativeCoverage"
    | "GateE_CIPosture"
    | "GateS_SourceAnalysis"
    | "GateF_FinalReadiness";
  status: GateStatus;
  isReady: boolean;
  reasonCode?: string | undefined;
  blockers: string[];
  gaps: string[];
  limitations: string[];
  summary: string;
  remediation?: OperatorRemediationGuide | undefined;
  /** Gate E only: execution completion and required audit coverage, per audit. */
  coverage?: WorkflowCoverage | undefined;
  /** Gate A only: dependency evidence coverage, kept apart from whether the review executed. */
  dependencyCoverage?: DependencyEvidenceCoverage | undefined;
  /** Gate A only: reference evidence coverage (present whenever the review supplied reference evidence). */
  referenceCoverage?: ReferenceEvidenceCoverage | undefined;
  /** Gate C only: vulnerability-scanner coverage (scanners not completed, ecosystems not analyzed). */
  vulnerabilityCoverage?: VulnerabilityScanCoverage | undefined;
  /** Gate F only: each blocker with the readiness criterion it fails. */
  readinessFailures?: ReadinessFailure[] | undefined;
  /** Optional, aligned with `blockers`: the readiness criterion each blocker fails when a gate's blockers fail different criteria. */
  blockerCriteria?: ReadinessCriterion[] | undefined;
}

/**
 * The objective criteria READY_FOR_REVIEW requires (user directive 2026-10-22, section 6). Incomplete coverage fails none of them:
 * it is reported as limitations. Each Gate F blocker fails exactly one.
 */
export const READINESS_CRITERIA = {
  SOURCE_IDENTIFIED: "the source snapshot is identified and every result is bound to it (unchanged during the review)",
  EVIDENCE_INTEGRITY: "discovery and execution records are intact, consistent and trustworthy (no result misrepresented as successful)",
  SUBSTANTIVE_SOURCE_ANALYSIS: "at least one Level A (substantive implementation) source analysis completed with validated, source-bound output",
  ANALYSIS_INVENTORY_REPORTED: "every registered analysis is reported with its actual outcome, exactly once, and no unregistered analysis contributes",
  CALLER_POLICY: "no explicitly enabled stricter caller policy is violated (and the policy is valid)",
} as const;
export type ReadinessCriterion = keyof typeof READINESS_CRITERIA;
export interface ReadinessFailure { criterion: ReadinessCriterion; blocker: string }
export interface ReadinessDecision {
  criteria: Array<{ criterion: ReadinessCriterion; requirement: string; met: boolean; blockers: string[] }>;
  /** The criteria that made the review NOT_READY (empty when READY_FOR_REVIEW). */
  determined_by: ReadinessCriterion[];
}

export interface Stage11EvaluationContext {
  /** Optional policy input. Absent policy resolves to DEFAULT_OBSERVATION. */
  policy?: Stage11PolicyInput | undefined;

  // Gate A inputs
  declaredManifests: string[];
  inventoriedManifests: string[];
  hasMissingMandatoryArtifacts?: boolean | undefined;
  /** Dependency manifests whose lockfile is absent (named): their dependency closure is unresolved, so Gate A is INCONCLUSIVE. */
  missingLockfiles?: string[] | undefined;
  /**
   * Dependency evidence per project (lock-evidence.ts). Three facts are checked separately, each a named Gate A gap when it does not
   * hold: the lock link (status COVERED), the lock parsed by a completed scanner (lockParsed PARSED), the graph RESOLVED.
   */
  lockCoverage?: LockCoverage[] | undefined;
  /** Manifests that declare no dependencies requiring resolution (recorded as limitations of the reading, never as gaps). */
  noDependencyDeclarations?: NoDeclarationRecord[] | undefined;
  /** Reference evidence (stage11-references.ts) over the review's bound files; absent: Gate A reports no reference dimension. */
  referenceEvidence?: ReferenceEvidence | undefined;

  // Gate B inputs
  gitleaksFindings?: NormalizedGitleaksFinding[] | undefined;
  secretFindings?: Array<GitleaksFinding | NormalizedGitleaksFinding> | undefined;
  isGitleaksCompleted?: boolean | undefined;
  isSecretScanScoped?: boolean | undefined;
  /** Why the secret scan did not complete (shown in Gate B's gap). */
  secretScanReason?: string | undefined;
  /** Where a raw secret value was found in the serialized review evidence (field paths only, never the value). */
  secretEvidenceExposures?: string[] | undefined;

  // Gate C inputs
  dependencyRecords?: NormalizedDependencyRecord[] | undefined;
  isVulnerabilityScanCompleted?: boolean | undefined;
  /** Per vulnerability scanner: completed or why not. Present: Gate C keeps the completed scanners' findings and is partial without the rest. */
  vulnerabilityScanners?: Array<{ tool: string; completed: boolean; reason: string; partial?: boolean | undefined }> | undefined;
  /** Ecosystems a vulnerability scanner parsed but did not analyze (no database supplied): a Gate C coverage gap per source file. */
  uncoveredEcosystems?: Array<{ tool: string; ecosystem: string; sources: string[]; packages: number; reason: string }> | undefined;

  // Gate D inputs
  hardeningFlags?: HardeningFlagObservation[] | undefined;
  hasUnresolvedDependencies?: boolean | undefined;
  unresolvedDependencies?: string[] | undefined;
  nativeReport?: NativeSupplyReport | undefined;
  reproducibilityAttestationVerified?: boolean | undefined;
  /**
   * Native build configurations found in the reviewed tree (vcpkg.json, conanfile.*, CMakeLists.txt, .gitmodules, ...) by discovery.
   * Gate D is NOT_APPLICABLE only for an empty list. Absent (no inventory) or non-empty, Gate D can never PASS: no approved native
   * scanner exists, so caller-supplied hardeningFlags / nativeReport are not completed native analysis. Evidence of a defect still FAILs.
   */
  nativeConfigFiles?: string[] | undefined;

  // Gate E inputs
  workflowFilesPresent?: boolean | undefined;
  workflowFiles?: string[] | undefined;
  zizmorAlerts?: ZizmorAlert[] | undefined;
  ciAlerts?: ZizmorAlert[] | undefined;
  /** false: workflows are present but the workflow analysis did not complete, so Gate E is NOT_PERFORMED (never clean). */
  isWorkflowScanCompleted?: boolean | undefined;
  workflowScanReason?: string | undefined;
  /** Per-audit status from the workflow scan. Absent while workflows are present: required coverage cannot be established. */
  workflowAudits?: Array<Omit<WorkflowAuditStatus, "required">> | undefined;

  // Gate F inputs & CAP audit extensions
  scorecardChecks?: ScorecardCheckResult[] | undefined;
  scorecardPosture?: ScorecardPosture | undefined;
  isRemoteScorecardAuthorized?: boolean | undefined;

  // Container containment & operator remediation
  containmentStatus?: "AVAILABLE" | "UNAVAILABLE" | undefined;
  /** The probe's own reasons why containment is unavailable (shown instead of a generic guess). */
  containmentReasons?: string[] | undefined;
  operatorRemediation?: OperatorRemediationGuide | undefined;

  // Dual-tier advisory checks (Tier 1 front-line GHSA/OSV + Tier 2 NIST NVD)
  advisoryCheckResult?: AdvisoryCheckResult | undefined;

  // Gate S inputs: the review's analysis inventory (every registry entry, with its outcome) and source no registered analysis examines.
  analysisInventory?: AnalysisInventoryEntry[] | undefined;
  unexaminedSource?: UnexaminedSource[] | undefined;

  // Auditable scanner execution records
  executionRecords?: AuditableScannerExecutionRecord[] | undefined;
  /** Scanners that must each have exactly one record (missing or duplicate blocks readiness). */
  mandatoryScannerToolIds?: string[] | undefined;
  /** Per toolId, the exit codes that mean "completed" (scannerExecutionRecordProblems). */
  completedExitCodes?: Record<string, readonly number[]> | undefined;
  /** Every record must be bound to this source digest and, when it ran, this scanner image. */
  expectedTargetRevision?: string | undefined;
  expectedImageDigest?: string | undefined;
  /** Per toolId, the vulnerability database a completed run must name. */
  expectedDatabases?: Record<string, string> | undefined;

  // Scanner upgrade audit records (CDAS Scanner Upgrade Ruleset)
  upgradeAuditRecords?: ScannerUpgradeAuditRecord[] | undefined;

  // Evidence freshness
  isEvidenceCurrent?: boolean | undefined;
}

export interface Stage11EvaluationResult {
  isReady: boolean;
  status: string;
  reason: string;
  summary: string;
  appliedPolicy: Stage11PolicyConfig;
  blockers: string[];
  gaps: string[];
  limitations: string[];
  gateResults: GateResult[];
  /** Which objective criteria were met and which made the review NOT_READY. */
  readiness: ReadinessDecision;
  remediations?: OperatorRemediationGuide[] | undefined;
  humanPresenceGateMandatory: true;
  schemaVersion: string;
}

/**
 * Validates and normalizes policy inputs. Rejects invalid configurations fail-closed.
 */
export function normalizePolicyConfig(input?: Stage11PolicyInput): {
  config?: Stage11PolicyConfig;
  error?: string;
} {
  if (input === undefined) {
    const rawDefault = {
      policyMode: "DEFAULT_OBSERVATION" as const,
      blockingSeverities: [] as SeverityLevel[],
      requireStackProtection: false,
      minScorecardScore: null as number | null,
      blockingWorkflowSeverities: [] as SeverityLevel[],
      reviewProfile: "DEFAULT" as Stage11ReviewProfileId,
      reviewProfileVersion: STAGE11_REVIEW_PROFILES.DEFAULT.version,
      optionalWorkflowAudits: [...STAGE11_REVIEW_PROFILES.DEFAULT.optionalWorkflowAudits],
      blockOnSecretFindings: false,
      requireCompleteDependencyEvidence: false,
      requireCompleteVulnerabilityCoverage: false,
    };
    const policyHash = hashJson(rawDefault);
    return {
      config: {
        ...rawDefault,
        policyHash,
      },
    };
  }

  // Validate policyMode if provided
  let mode: "DEFAULT_OBSERVATION" | "EXPLICIT_POLICY" = "EXPLICIT_POLICY";
  if (input.policyMode !== undefined) {
    if (input.policyMode !== "DEFAULT_OBSERVATION" && input.policyMode !== "EXPLICIT_POLICY") {
      return { error: `Invalid policyMode '${input.policyMode}'; must be 'DEFAULT_OBSERVATION' or 'EXPLICIT_POLICY'` };
    }
    mode = input.policyMode;
  }

  // Validate and normalize blockingSeverities
  const normSeverities: SeverityLevel[] = [];
  if (input.blockingSeverities !== undefined) {
    if (!Array.isArray(input.blockingSeverities)) {
      return { error: "blockingSeverities must be an array of severity strings" };
    }
    const seen = new Set<string>();
    for (const raw of input.blockingSeverities) {
      if (typeof raw !== "string") {
        return { error: `Invalid non-string severity in blockingSeverities: ${String(raw)}` };
      }
      const upper = raw.trim().toUpperCase();
      if (!VALID_SEVERITIES.has(upper)) {
        return { error: `Invalid severity level '${raw}'; must be one of: CRITICAL, HIGH, MEDIUM, LOW` };
      }
      if (!seen.has(upper)) {
        seen.add(upper);
        normSeverities.push(upper as SeverityLevel);
      }
    }
    // Deterministic sort: CRITICAL, HIGH, MEDIUM, LOW
    const order: Record<SeverityLevel, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    normSeverities.sort((a, b) => order[a] - order[b]);
  }

  // Validate and normalize blockingWorkflowSeverities
  const normWorkflowSeverities: SeverityLevel[] = [];
  if (input.blockingWorkflowSeverities !== undefined) {
    if (!Array.isArray(input.blockingWorkflowSeverities)) {
      return { error: "blockingWorkflowSeverities must be an array of severity strings" };
    }
    const seen = new Set<string>();
    for (const raw of input.blockingWorkflowSeverities) {
      if (typeof raw !== "string") {
        return { error: `Invalid non-string severity in blockingWorkflowSeverities: ${String(raw)}` };
      }
      const upper = raw.trim().toUpperCase();
      if (!VALID_SEVERITIES.has(upper)) {
        return { error: `Invalid workflow severity level '${raw}'; must be one of: CRITICAL, HIGH, MEDIUM, LOW` };
      }
      if (!seen.has(upper)) {
        seen.add(upper);
        normWorkflowSeverities.push(upper as SeverityLevel);
      }
    }
    const order: Record<SeverityLevel, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    normWorkflowSeverities.sort((a, b) => order[a] - order[b]);
  }

  // Validate requireStackProtection
  let reqStack = false;
  if (input.requireStackProtection !== undefined) {
    if (typeof input.requireStackProtection !== "boolean") {
      return { error: "requireStackProtection must be a boolean" };
    }
    reqStack = input.requireStackProtection;
  }

  // Validate minScorecardScore
  let minScore: number | null = null;
  if (input.minScorecardScore !== undefined && input.minScorecardScore !== null) {
    if (typeof input.minScorecardScore !== "number" || !Number.isFinite(input.minScorecardScore)) {
      return { error: `minScorecardScore must be a finite number between 0.0 and 10.0, received: ${String(input.minScorecardScore)}` };
    }
    if (input.minScorecardScore < 0.0 || input.minScorecardScore > 10.0) {
      return { error: `minScorecardScore must be within [0.0, 10.0], received: ${input.minScorecardScore}` };
    }
    minScore = input.minScorecardScore;
  }

  // Only a predefined profile, by name; anything else (including extra caller fields smuggled in) is rejected, never ignored.
  for (const k of Object.keys(input))
    if (!["policyMode", "blockingSeverities", "requireStackProtection", "minScorecardScore", "blockingWorkflowSeverities", "reviewProfile", "blockOnSecretFindings", "requireCompleteDependencyEvidence", "requireCompleteVulnerabilityCoverage"].includes(k))
      return { error: `Unknown policy field '${k}'; review coverage can only be changed by choosing a predefined reviewProfile (${Object.keys(STAGE11_REVIEW_PROFILES).join(", ")})` };
  let profile: Stage11ReviewProfileId = "DEFAULT";
  if (input.reviewProfile !== undefined) {
    if (typeof input.reviewProfile !== "string" || !Object.prototype.hasOwnProperty.call(STAGE11_REVIEW_PROFILES, input.reviewProfile))
      return { error: `Unknown reviewProfile '${String(input.reviewProfile)}'; must be one of: ${Object.keys(STAGE11_REVIEW_PROFILES).join(", ")}` };
    profile = input.reviewProfile;
  }
  let blockSecrets = false;
  if (input.blockOnSecretFindings !== undefined) {
    if (typeof input.blockOnSecretFindings !== "boolean") return { error: "blockOnSecretFindings must be a boolean" };
    blockSecrets = input.blockOnSecretFindings;
  }
  let requireDeps = false;
  if (input.requireCompleteDependencyEvidence !== undefined) {
    if (typeof input.requireCompleteDependencyEvidence !== "boolean") return { error: "requireCompleteDependencyEvidence must be a boolean" };
    requireDeps = input.requireCompleteDependencyEvidence;
  }
  let requireVuln = false;
  if (input.requireCompleteVulnerabilityCoverage !== undefined) {
    if (typeof input.requireCompleteVulnerabilityCoverage !== "boolean") return { error: "requireCompleteVulnerabilityCoverage must be a boolean" };
    requireVuln = input.requireCompleteVulnerabilityCoverage;
  }

  const rawConfig = {
    policyMode: mode,
    blockingSeverities: normSeverities,
    requireStackProtection: reqStack,
    minScorecardScore: minScore,
    blockingWorkflowSeverities: normWorkflowSeverities,
    reviewProfile: profile,
    reviewProfileVersion: STAGE11_REVIEW_PROFILES[profile].version,
    optionalWorkflowAudits: [...STAGE11_REVIEW_PROFILES[profile].optionalWorkflowAudits],
    blockOnSecretFindings: blockSecrets,
    requireCompleteDependencyEvidence: requireDeps,
    requireCompleteVulnerabilityCoverage: requireVuln,
  };

  const policyHash = hashJson(rawConfig);

  return {
    config: {
      ...rawConfig,
      policyHash,
    },
  };
}

/**
 * Gate A — Inventory Completeness: dependency evidence (dependencyGateA) and, when supplied, reference evidence. Reference gaps make
 * Gate A INCONCLUSIVE and limit the conclusions about those references only; the source review is not blocked unless the caller set
 * requireCompleteDependencyEvidence and a gap blocks under REFERENCE_STRICT_BLOCKING_POLICY (a caller-policy outcome; the reference
 * records and every gap code are unchanged).
 */
export function evaluateGateA(ctx: Stage11EvaluationContext, policy?: Stage11PolicyConfig): GateResult {
  const dep = dependencyGateA(ctx, policy);
  const evidence = ctx.referenceEvidence;
  if (evidence === undefined) return dep;
  const requireComplete = policy?.requireCompleteDependencyEvidence === true;
  const gaps: ReferenceEvidenceCoverage["gaps"] = [];
  const texts: string[] = [];
  const blocking: string[] = [];
  for (const r of evidence.references) {
    if (r.gaps.length === 0) continue;
    const at = `${r.discovery.file} ${r.discovery.field}`;
    const verdicts = r.gaps.map((g) => ({ g, v: referenceGapBlocksUnderStrictPolicy(g.code) }));
    for (const { g, v } of verdicts) gaps.push({ file: r.discovery.file, field: r.discovery.field, kind: r.kind, target: r.target, code: g.code, strictBlocking: v.blocks });
    texts.push(`[reference evidence] ${at}: ${r.kind} ${r.target}: ${r.gaps.map((g) => `${g.code} (${g.reason})`).join("; ")}; implementation analysis ${r.analysis.status}; conclusions about this reference are INCONCLUSIVE`);
    for (const { g, v } of verdicts)
      if (v.blocks) blocking.push(`[reference evidence] ${at}: ${r.kind} ${r.target}: ${g.code} blocks readiness because requireCompleteDependencyEvidence is set (${v.reason})`);
  }
  const notes = evidence.notes.map((n) => ({ file: n.file, reason: n.reason }));
  const referenceCoverage: ReferenceEvidenceCoverage = {
    complete: gaps.length === 0 && notes.length === 0, requireComplete, blockingPolicy: REFERENCE_STRICT_BLOCKING_POLICY.version,
    scope: REFERENCE_DISCOVERY_SCOPE, references: evidence.references.length, gaps, notes,
  };
  const limitations = [...dep.limitations, ...notes.map((n) => `[reference evidence] ${n.file}: ${n.reason}`), `[reference evidence] scope: ${REFERENCE_DISCOVERY_SCOPE}`];
  if (referenceCoverage.complete) return { ...dep, limitations, referenceCoverage };

  const nRefs = new Set(gaps.map((g) => `${g.file}\u0000${g.field}\u0000${g.target}`)).size;
  const what = `${nRefs} reference(s) with gaps${notes.length > 0 ? ` and ${notes.length} declaration(s) not read` : ""}`;
  const enforce = requireComplete && blocking.length > 0;
  const refSummary = enforce
    ? `reference evidence incomplete: ${what}; ${blocking.length} gap(s) block readiness because requireCompleteDependencyEvidence is set`
    : `reference evidence incomplete: ${what}; conclusions about those references are INCONCLUSIVE; the source review is not blocked`;
  return {
    ...dep,
    status: dep.status === "PASS" || dep.status === "NOT_APPLICABLE" ? "INCONCLUSIVE" : dep.status,
    isReady: dep.isReady && !enforce,
    ...(enforce || dep.reasonCode !== undefined ? { reasonCode: dep.reasonCode ?? STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED } : {}),
    blockers: [...dep.blockers, ...(enforce ? blocking : [])],
    gaps: [...dep.gaps, ...texts],
    limitations,
    summary: `${dep.summary}; ${refSummary}`,
    referenceCoverage,
  };
}

/** Gate A's dependency evidence dimension. */
function dependencyGateA(ctx: Stage11EvaluationContext, policy?: Stage11PolicyConfig): GateResult {
  const blockers: string[] = [];
  const declared = ctx.declaredManifests ?? [];
  const inventoried = ctx.inventoriedManifests ?? [];

  const uninventoried = declared.filter((m) => !inventoried.includes(m));
  const evidence = ctx.lockCoverage ?? [];
  const uncovered = evidence.filter((c) => c.status !== "COVERED");
  const explained = new Set(evidence.map((c) => c.manifest));
  // Facts kept apart: a COVERED lock may still be unparsed, and a parsed lock may still leave the graph unproven.
  const unparsed = evidence.filter((c) => c.status === "COVERED" && c.lockParsed.status !== "PARSED");
  const unresolved = evidence.filter((c) => c.status === "COVERED" && c.graph.status !== "RESOLVED");
  const unexplained = (ctx.missingLockfiles ?? []).filter((m) => !explained.has(m));
  const requireComplete = policy?.requireCompleteDependencyEvidence === true;

  // Each gap names the missing evidence and its impact on the conclusions; none is a verdict on the code or a dependency audit, and
  // none stops the review of the source CDAS can examine (user decision 2026-10-22) unless the caller requires complete evidence.
  type Gap = { m: string; kind: DependencyGapKind; text: string };
  const found: Gap[] = [
    ...uninventoried.map((m): Gap => ({ m, kind: "SCANNER_NOT_INVENTORIED", text: `[scanner coverage] ${m}: declared dependency file was not parsed by any completed scanner; its dependencies were not checked` })),
    ...unparsed.map((c): Gap => ({ m: c.manifest, kind: "SCANNER_LOCK_NOT_PARSED", text: `[scanner coverage] ${c.manifest}: lock parse evidence ${c.lockParsed.status}${c.lockParsed.file !== null ? ` (${c.lockParsed.file})` : ""}: ${c.lockParsed.reason}; its resolved dependencies were not checked` })),
    ...unexplained.map((m): Gap => ({ m, kind: "LOCK_MISSING", text: `[repository evidence] ${m}: dependency manifest has no lockfile, so its resolved dependencies cannot be checked` })),
    ...uncovered.map((c): Gap => ({ m: c.manifest, kind: `LOCK_${c.status as Exclude<typeof c.status, "COVERED">}`, text: `[repository evidence] ${c.manifest}: lockfile coverage ${c.status}${c.lockfile !== null ? ` (${c.lockfile})` : ""}: ${c.reason}; its resolved dependencies cannot be checked` })),
    ...unresolved.map((c): Gap => ({ m: c.manifest, kind: `GRAPH_${c.graph.status as Exclude<typeof c.graph.status, "RESOLVED">}`, text: `[repository evidence] ${c.manifest}: dependency graph ${c.graph.status} (${c.lockfile}): ${c.graph.reason}; the review cannot account for every transitive dependency` })),
  ];
  const dependencyCoverage: DependencyEvidenceCoverage = { complete: found.length === 0, requireComplete, gaps: found.map((g) => ({ manifest: g.m, kind: g.kind })) };
  const limitations = (ctx.noDependencyDeclarations ?? []).map((n) => `${n.manifest}: no dependency declarations requiring resolution were found (${n.reason})`);
  if (found.length > 0) {
    const gaps = found.map((g) => g.text);
    const nScanner = found.filter((g) => g.kind.startsWith("SCANNER_")).length;
    const subjects = [...new Set(found.map((g) => g.m))].join(", ");
    const counts = `${nScanner} scanner-coverage gap(s) and ${found.length - nScanner} repository evidence gap(s)`;
    return {
      gate: "GateA_Inventory",
      status: "INCONCLUSIVE",
      // The review is not blocked: the gaps make the dependency conclusions for these projects INCONCLUSIVE, nothing more.
      isReady: !requireComplete,
      ...(requireComplete ? { reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED } : {}),
      blockers: requireComplete ? [...gaps] : [],
      gaps,
      limitations,
      summary: requireComplete
        ? `Dependency evidence incomplete: ${counts} block readiness because requireCompleteDependencyEvidence is set (${subjects})`
        : `Dependency evidence incomplete: ${counts}; dependency conclusions for ${subjects} are INCONCLUSIVE; the source review is not blocked`,
      dependencyCoverage,
    };
  }
  if (ctx.hasMissingMandatoryArtifacts) {
    const msg = `[repository evidence] Uninventoried mandatory manifests: ${uninventoried.join(", ") || "missing required lockfile"}; dependency conclusions are INCONCLUSIVE`;
    if (requireComplete) blockers.push(msg);
    return {
      gate: "GateA_Inventory",
      status: "INCONCLUSIVE",
      isReady: !requireComplete,
      ...(requireComplete ? { reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED } : {}),
      blockers,
      gaps: [msg],
      limitations,
      summary: "Inventory incomplete: mandatory dependency or CI artifacts were not accounted for; dependency conclusions are INCONCLUSIVE",
      dependencyCoverage: { ...dependencyCoverage, complete: false },
    };
  }

  if (declared.length === 0 && evidence.length === 0) {
    const none = ctx.noDependencyDeclarations ?? [];
    return {
      gate: "GateA_Inventory",
      status: "NOT_APPLICABLE",
      isReady: true,
      blockers: [],
      gaps: [],
      limitations: none.length ? limitations : ["No dependency manifests declared in repository"],
      dependencyCoverage,
      summary: none.length
        ? `Inventory check not applicable: no dependency declarations requiring resolution were found in ${none.length} manifest(s), within the limits of CDAS's discovery for each format`
        : "Inventory check not applicable (zero declared manifests)",
    };
  }

  return {
    gate: "GateA_Inventory",
    status: "PASS",
    isReady: true,
    blockers: [],
    gaps: [],
    limitations,
    summary: `Inventory complete: all ${inventoried.length} manifests reconciled; ${evidence.length} project(s) COVERED, parsed and RESOLVED`,
    dependencyCoverage,
  };
}

/**
 * Gate B — Secret Findings (user directive 2026-10-22, section 2). Gitleaks reports candidates: a finding is CANDIDATE_SECRET unless an
 * implemented verification confirmed it (consistently flagged), and it is never relabelled.
 * - The scan did not complete, or its result is not bound to the reviewed source -> NOT_PERFORMED (no partial output is validated, so
 *   never INCONCLUSIVE here and never PASS). Non-blocking: only the secret conclusions are unavailable.
 * - Completed with findings (candidate or confirmed) -> FAIL, a code-review finding outcome: each finding is listed with its rule,
 *   location and validation status (value never shown), and the review stays ready.
 * - Completed, bound, no findings -> PASS, meaning only that no candidate was detected within the validated scan scope.
 * blockOnSecretFindings (default false) makes any finding a caller-policy block (POLICY_BLOCKER_ENFORCED); the scan result is kept.
 * An unredacted value in the review's own evidence (a finding, or anywhere in the serialized review) is an evidence-handling failure,
 * not a source finding: it blocks unconditionally (EVIDENCE_INTEGRITY), and the value is never repeated.
 */
export function evaluateGateB(ctx: Stage11EvaluationContext, policy?: Stage11PolicyConfig): GateResult {
  const evidenceBlockers = (ctx.secretEvidenceExposures ?? []).map((at) =>
    `Unredacted secret value in the review evidence at ${at}: an evidence-handling failure (the review output would disclose it), not a source finding; the value was withheld from the output`);
  const policyBlockers: string[] = [];
  const limitations: string[] = [];
  const blocking = policy?.blockOnSecretFindings === true;
  const findings = ((ctx.secretFindings ?? ctx.gitleaksFindings ?? []) as unknown as Array<Record<string, unknown>>);
  let confirmed = 0;
  for (const f of findings) {
    const where = `${String(f.file ?? "file")}:${String(f.line ?? f.startLine ?? 1)} [Rule: ${String(f.ruleId ?? "secret")}]`;
    const secretVal = String(f.secret ?? f.redactedSecret ?? "");
    if (secretVal.length > 0 && !secretVal.startsWith("[REDACTED"))
      evidenceBlockers.push(`Unredacted secret value in the review evidence for ${where}: an evidence-handling failure (the value would be disclosed by the review output), not a source finding; the value must be redacted`);
    // Confirmed only when every flag says so; anything else is a candidate (Gitleaks' own result), never upgraded.
    const isConfirmed = (f.isConfirmed === true || f.status === "CONFIRMED_SECRET") && f.candidate !== true && f.status !== "CANDIDATE_SECRET";
    if (isConfirmed) confirmed += 1;
    const state = isConfirmed ? "CONFIRMED_SECRET" : "CANDIDATE_SECRET";
    if (blocking) policyBlockers.push(`${state} finding in ${where} blocks readiness (blockOnSecretFindings; scan completed; value redacted)`);
    limitations.push(`${state} finding in ${where}, reported for review (${blocking ? "blocking under blockOnSecretFindings" : "not blocking: blockOnSecretFindings is not set"}; value redacted)`);
  }

  if (evidenceBlockers.length > 0) {
    return {
      gate: "GateB_Secrets",
      status: "FAIL",
      isReady: false,
      reasonCode: CDAS_STATUS_CODES.FAIL,
      blockers: [...evidenceBlockers, ...policyBlockers],
      blockerCriteria: [...evidenceBlockers.map((): ReadinessCriterion => "EVIDENCE_INTEGRITY"), ...policyBlockers.map((): ReadinessCriterion => "CALLER_POLICY")],
      gaps: [],
      limitations,
      summary: `Secret evidence-handling failure: ${evidenceBlockers.length} unredacted value(s) in the review evidence (values not repeated)`,
    };
  }

  // PASS or FAIL needs a completed scan bound to the reviewed source; otherwise no secret conclusion is drawn.
  const unbound: string[] = [];
  if (ctx.isGitleaksCompleted === false || ctx.isSecretScanScoped === false)
    unbound.push(`Secret scan was not performed or its scope was incomplete${ctx.secretScanReason ? ` (${ctx.secretScanReason})` : ""}`);
  if (ctx.isEvidenceCurrent === false) unbound.push("The source changed after the secret scan (SOURCE_BINDING_MISMATCH)");
  for (const r of ctx.executionRecords ?? [])
    if (r.toolId === STAGE11_TOOL_IDS.GITLEAKS && ctx.expectedTargetRevision !== undefined && r.targetRevision !== ctx.expectedTargetRevision)
      unbound.push(`The secret scan execution record is bound to source ${r.targetRevision}, not the reviewed source (SOURCE_BINDING_MISMATCH)`);
  if (unbound.length > 0) {
    return {
      gate: "GateB_Secrets",
      status: "NOT_PERFORMED",
      isReady: true,
      blockers: [],
      gaps: unbound.map((u) => `${u}: no secret conclusion is drawn for the reviewed tree`),
      limitations: [],
      summary: "Secret detection NOT_PERFORMED: secret conclusions are unavailable (not clean); independent analyses continue",
    };
  }

  if (policyBlockers.length > 0) {
    return {
      gate: "GateB_Secrets",
      status: "FAIL",
      isReady: false,
      reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED,
      blockers: policyBlockers,
      gaps: [],
      limitations,
      summary: `Secret scan completed; ${policyBlockers.length} finding(s) block readiness under blockOnSecretFindings (values redacted)`,
    };
  }
  if (findings.length > 0) {
    // A finding outcome, never a clean result; the review stays ready unless the caller's policy says otherwise.
    return {
      gate: "GateB_Secrets",
      status: "FAIL",
      isReady: true,
      blockers: [],
      gaps: [],
      limitations,
      summary: `Secret scan completed: ${findings.length} secret finding(s) reported for review (${findings.length - confirmed} candidate, ${confirmed} confirmed; values redacted; not blocking: blockOnSecretFindings is not set)`,
    };
  }

  return {
    gate: "GateB_Secrets",
    status: "PASS",
    isReady: true,
    blockers: [],
    gaps: [],
    limitations,
    summary: "Secret scan completed: no candidate secrets detected within the validated scan scope (not proof that the repository contains no secrets)",
  };
}

/**
 * Gate C — Vulnerability Findings.
 * A vulnerability scanner that did not complete (stale or unavailable database, failed run, invalid output) limits the vulnerability
 * conclusions; it never blocks the review, and findings from the scanners that did complete are kept. No completed scanner ->
 * NOT_PERFORMED; some -> INCONCLUSIVE (partial); all -> PASS. Under default observation policy findings are recorded without
 * blocking; matching an explicit blocking severity FAILs Gate C as a policy decision.
 */
export function evaluateGateC(ctx: Stage11EvaluationContext, policy?: Stage11PolicyConfig): GateResult {
  const blockers: string[] = [];
  const limitations: string[] = [];
  const deps = ctx.dependencyRecords ?? [];
  const scanners = ctx.vulnerabilityScanners;
  const notRun = (scanners ?? []).filter((s) => !s.completed);
  // A partial scanner (validated output, incomplete coverage) keeps its findings; only the scope it did not cover is unchecked.
  const missing = [
    ...notRun.map((s) => s.partial === true
      ? `${s.tool}: vulnerability scan partial (${s.reason}); its validated findings are retained, the scope it did not analyze is not checked`
      : `${s.tool}: vulnerability scan not completed (${s.reason}); the vulnerabilities it would report are not checked`),
    ...(ctx.uncoveredEcosystems ?? []).flatMap((u) => u.sources.map((m) =>
      `[scanner coverage] ${m}: ${u.tool} parsed its ${u.ecosystem} package(s) but did not analyze them (${u.reason}); their vulnerabilities were not checked`)),
  ];

  // Scanner coverage, an analysis-coverage record (never repository dependency evidence). Only the caller's explicit, stricter-only
  // requireCompleteVulnerabilityCoverage makes its gaps block readiness; the gate's status, gaps and findings stay exactly as observed.
  const requireComplete = policy?.requireCompleteVulnerabilityCoverage === true;
  const coverageGaps: VulnerabilityScanCoverage["gaps"] = [
    ...notRun.filter((s) => s.partial !== true).map((s) => ({ tool: s.tool, kind: "SCANNER_NOT_COMPLETED" as const, subject: s.tool })),
    ...(scanners === undefined && ctx.isVulnerabilityScanCompleted === false ? [{ tool: "(vulnerability scan)", kind: "SCANNER_NOT_COMPLETED" as const, subject: "(vulnerability scan)" }] : []),
    ...(ctx.uncoveredEcosystems ?? []).flatMap((u) => u.sources.map((m) => ({ tool: u.tool, kind: "ECOSYSTEM_NOT_ANALYZED" as const, subject: m, ecosystem: u.ecosystem }))),
  ];
  // A partial scanner that names no unanalyzed ecosystem still did not cover its whole scope.
  for (const s of notRun.filter((x) => x.partial === true && !coverageGaps.some((g) => g.tool === x.tool)))
    coverageGaps.push({ tool: s.tool, kind: "SCANNER_NOT_COMPLETED", subject: s.tool });
  const vulnerabilityCoverage: VulnerabilityScanCoverage = { complete: coverageGaps.length === 0, requireComplete, gaps: coverageGaps };
  const policyBlocks = requireComplete && coverageGaps.length > 0;
  const policyBlockers = policyBlocks ? (missing.length ? missing : ["No complete vulnerability scan evidence available"]).map((m) => `${m} (requireCompleteVulnerabilityCoverage)`) : [];
  const enforced = policyBlocks ? { reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED } : {};
  const policyNote = policyBlocks ? "; incomplete vulnerability-scanner coverage blocks readiness because requireCompleteVulnerabilityCoverage is set" : "";

  const anyCompleted = scanners === undefined ? ctx.isVulnerabilityScanCompleted !== false : scanners.some((s) => s.completed || s.partial === true);
  if (!anyCompleted) {
    return {
      gate: "GateC_Vulnerabilities",
      status: "NOT_PERFORMED",
      isReady: !policyBlocks,
      ...enforced,
      blockers: policyBlockers,
      gaps: missing.length ? missing : ["No complete vulnerability scan evidence available: no vulnerability conclusion is drawn"],
      limitations: [],
      summary: `Vulnerability analysis NOT_PERFORMED: vulnerability conclusions are unavailable (not clean)${policyBlocks ? policyNote : "; independent analyses continue"}`,
      vulnerabilityCoverage,
    };
  }
  // Never PASS with a coverage gap (also when the context gives ecosystem gaps without per-scanner records).
  const partial = notRun.length > 0 || coverageGaps.length > 0;

  const allVulns = deps.flatMap((r) =>
    r.vulnerabilities.map((v) => ({ ...v, packageName: r.packageName, resolvedVersion: r.resolvedVersion }))
  );

  const blockingSet = new Set(policy?.blockingSeverities ?? []);

  const blockingVulns = allVulns.filter((v) => blockingSet.has(v.severity.toUpperCase() as SeverityLevel));

  if (blockingVulns.length > 0) {
    for (const v of blockingVulns) {
      const reachText = v.reachability === "REACHABLE" ? "REACHABLE" : "UNVERIFIED REACHABILITY";
      blockers.push(`${v.id} (${v.severity}) in ${v.packageName}@${v.resolvedVersion ?? "?"} [${reachText}]`);
    }
    return {
      gate: "GateC_Vulnerabilities",
      status: "FAIL",
      isReady: false,
      reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED,
      blockers: [...blockers, ...policyBlockers],
      gaps: missing,
      limitations,
      summary: `Vulnerability gate failed under policy: ${blockingVulns.length} blocking vulnerabilities detected (${Array.from(blockingSet).join(", ")})${policyNote}`,
      vulnerabilityCoverage,
    };
  }

  // Record non-blocking vulnerabilities as observations in limitations
  if (allVulns.length > 0) {
    limitations.push(`${allVulns.length} vulnerabilities observed (non-blocking under ${policy?.policyMode ?? "DEFAULT_OBSERVATION"} policy)`);
  }

  // Check conflicts across corroborating tools
  const allConflicts = deps.flatMap((r) => r.conflicts ?? []);
  if (allConflicts.length > 0) {
    limitations.push(`${allConflicts.length} cross-tool corroboration conflicts preserved`);
  }

  if (partial) {
    const done = (scanners ?? []).filter((s) => s.completed).map((s) => s.tool);
    const part = notRun.filter((s) => s.partial === true).map((s) => s.tool);
    const didNot = notRun.filter((s) => s.partial !== true).map((s) => s.tool);
    const ran = [...(done.length ? [`${done.join(", ")} completed`] : []), ...(part.length ? [`${part.join(", ")} partial (coverage incomplete; findings retained)`] : [])].join(", ");
    return {
      gate: "GateC_Vulnerabilities",
      status: "INCONCLUSIVE",
      isReady: !policyBlocks,
      ...enforced,
      blockers: policyBlockers,
      gaps: missing,
      limitations,
      summary: `Vulnerability analysis partial: ${ran} (${allVulns.length} vulnerabilities observed)${didNot.length ? `, ${didNot.join(", ")} did not` : ""}; vulnerability conclusions are incomplete${policyNote}`,
      vulnerabilityCoverage,
    };
  }

  return {
    gate: "GateC_Vulnerabilities",
    status: "PASS",
    isReady: true,
    blockers: [],
    gaps: [],
    limitations,
    summary: `Vulnerability gate passed: zero blocking vulnerabilities across ${deps.length} dependencies (${allVulns.length} observed)`,
    vulnerabilityCoverage,
  };
}

/**
 * Gate D — Dependency & Native Build Coverage.
 * Native code CDAS cannot analyse (no approved native scanner yet) is NOT_PERFORMED and unresolved native dependencies are named gaps:
 * both limit the review without invalidating independent analysis of other code. Missing stack buffer protection is an observation,
 * and FAILs Gate D only when requireStackProtection is set by policy.
 */
export function evaluateGateD(ctx: Stage11EvaluationContext, policy?: Stage11PolicyConfig): GateResult {
  const blockers: string[] = [];
  const limitations: string[] = [];

  const unresolved = [...(ctx.unresolvedDependencies ?? [])];
  if (ctx.hasUnresolvedDependencies) {
    unresolved.push("Unresolved native dependencies detected without deterministic closure");
  }
  const gaps = unresolved.map((u) => `Unresolved dependency: ${u}; conclusions about it are INCONCLUSIVE`);

  const flags = ctx.hardeningFlags ?? [];
  const missingBufferProt =
    (ctx.nativeReport?.hardening && ctx.nativeReport.hardening.stack_protector === false) ||
    flags.some((h) => h.category === "stack-protector" && h.status === "MISSING");

  if (missingBufferProt) {
    if (policy?.requireStackProtection === true) {
      blockers.push("Missing compiler/linker stack-protector / buffer overflow protection (-fstack-protector / /GS)");
    } else {
      limitations.push("Stack buffer protection absent or not verified (OBSERVED_UNVERIFIED; non-blocking under policy)");
    }
  }

  if (blockers.length > 0)
    return {
      gate: "GateD_NativeCoverage",
      status: "FAIL",
      isReady: false,
      reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED,
      blockers,
      gaps,
      limitations,
      summary: "Native coverage gate failed under policy: stack protection is required (requireStackProtection)",
    };

  const noNative = ctx.nativeConfigFiles !== undefined && ctx.nativeConfigFiles.length === 0;
  if (noNative && gaps.length === 0)
    return {
      gate: "GateD_NativeCoverage", status: "NOT_APPLICABLE", isReady: true, blockers: [], gaps: [],
      limitations: ["No native build configuration (vcpkg, Conan, CMake, git submodules) in the reviewed tree", ...limitations],
      summary: "Native coverage not applicable (no native build configuration)",
    };
  if (noNative)
    return {
      gate: "GateD_NativeCoverage", status: "INCONCLUSIVE", isReady: true, blockers: [], gaps, limitations,
      summary: `Native dependency conclusions INCONCLUSIVE: ${unresolved.length} unresolved dependency(ies); independent analyses stand`,
    };
  // No approved native scanner exists (Gate D contract pending), so nothing here is completed native analysis: never PASS.
  const msg = ctx.nativeConfigFiles === undefined
    ? "Native build inventory was not supplied by discovery: native dependency coverage cannot be established"
    : `Native dependency assessment was not performed for ${ctx.nativeConfigFiles.join(", ")}: no native supply-chain scanner is implemented yet`;
  return {
    gate: "GateD_NativeCoverage", status: "NOT_PERFORMED", isReady: true, blockers: [], gaps: [msg, ...gaps], limitations,
    summary: "Native analysis NOT_PERFORMED: the native code is unanalysed and limits the review; independent analyses of other code stand",
  };
}

/**
 * Gate E — CI & Workflow Posture.
 * Scan not completed -> NOT_PERFORMED; audits not performed (e.g. the GitHub-API audits offline) -> INCONCLUSIVE. Neither blocks. Under default observation policy, alerts are recorded without blocking.
 * If policy defines blocking workflow severities, matching alerts block readiness.
 */
export function evaluateGateE(ctx: Stage11EvaluationContext, policy?: Stage11PolicyConfig): GateResult {
  const blockers: string[] = [];
  const gaps: string[] = [];
  const limitations: string[] = [];

  const workflows = ctx.workflowFiles ?? (ctx.workflowFilesPresent ? ["workflow.yml"] : []);
  if (workflows.length === 0 && !ctx.workflowFilesPresent) {
    return {
      gate: "GateE_CIPosture",
      status: "NOT_APPLICABLE",
      isReady: true,
      blockers: [],
      gaps: [],
      limitations: ["No GitHub Actions workflows present in repository"],
      summary: "CI posture check not applicable (no workflows)",
    };
  }

  // Two separate facts. Required coverage: every audit not made optional by a versioned policy was PERFORMED. Offline never relaxes it.
  const optional = new Set(policy?.optionalWorkflowAudits ?? []);
  const audits: WorkflowAuditStatus[] = (ctx.workflowAudits ?? []).map((a) => ({ ...a, required: !optional.has(a.audit) }));
  const executionComplete = ctx.isWorkflowScanCompleted !== false;
  const auditsKnown = ctx.workflowAudits !== undefined;
  const requiredMissing = audits.filter((a) => a.required && a.status !== "PERFORMED");
  const coverage: WorkflowCoverage = {
    executionComplete,
    requiredCoverageComplete: executionComplete && auditsKnown && requiredMissing.length === 0,
    reviewProfile: `${policy?.reviewProfile ?? "DEFAULT"}@${policy?.reviewProfileVersion ?? STAGE11_REVIEW_PROFILES.DEFAULT.version}`,
    audits,
  };
  const optionalNotPerformed = audits
    .filter((a) => !a.required && a.status !== "PERFORMED")
    .map((a) => `zizmor audit ${a.audit}: NOT_PERFORMED (optional under review profile ${policy?.reviewProfile ?? "DEFAULT"}): ${a.reason}`);

  if (!executionComplete) {
    const msg = `Workflow analysis was not performed for ${workflows.join(", ")}: ${ctx.workflowScanReason ?? "the workflow scanner did not complete"}`;
    return {
      gate: "GateE_CIPosture", status: "NOT_PERFORMED", isReady: true,
      blockers: [], gaps: [msg], limitations: [], summary: "CI posture NOT_PERFORMED: CI-related conclusions are unavailable (not clean); independent analyses continue", coverage,
    };
  }
  // Unperformed audits limit the CI conclusions they cover; they never block the review (user decision 2026-10-22). Alerts from the
  // audits that ran are kept, and an explicit blocking severity still applies to them.
  const coverageGaps = coverage.requiredCoverageComplete ? [] : auditsKnown
    ? requiredMissing.map((a) => `zizmor audit ${a.audit}: NOT_PERFORMED: ${a.reason}${a.dependency ? ` (needs ${a.dependency})` : ""}; the CI conclusions it covers are INCONCLUSIVE`)
    : [`Per-audit workflow coverage was not reported for ${workflows.join(", ")}: audit coverage cannot be established`];
  gaps.push(...coverageGaps);
  limitations.push(...optionalNotPerformed);

  const alerts = ctx.ciAlerts ?? ctx.zizmorAlerts ?? [];
  const blockingSet = new Set(policy?.blockingWorkflowSeverities ?? []);

  if (blockingSet.size > 0 && alerts.length > 0) {
    // If policy specifies severities, check if alert has severity or matches
    for (const a of alerts) {
      // Default zizmor alerts treated as HIGH if severity unspecified
      const sev = ((a as unknown as { severity?: string }).severity ?? "HIGH").toUpperCase() as SeverityLevel;
      if (blockingSet.has(sev)) {
        blockers.push(`Workflow risk [${a.rule}] at ${a.location?.path ?? "workflow"}:${a.location?.line ?? "?"}`);
      }
    }
  }

  if (blockers.length > 0) {
    return {
      gate: "GateE_CIPosture",
      status: "FAIL",
      isReady: false,
      reasonCode: STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED,
      blockers,
      gaps,
      limitations,
      summary: `CI posture gate failed: ${blockers.length} workflow blockers detected under policy`,
      coverage,
    };
  }

  if (alerts.length > 0) {
    limitations.push(`${alerts.length} workflow alerts observed (non-blocking under ${policy?.policyMode ?? "DEFAULT_OBSERVATION"} policy)`);
  }

  if (coverageGaps.length > 0)
    return {
      gate: "GateE_CIPosture", status: "INCONCLUSIVE", isReady: true, blockers: [], gaps, limitations, coverage,
      summary: `Workflow scan completed; ${coverageGaps.length} audit(s) not performed, so CI-related conclusions are limited to the audits that ran (${alerts.length} alerts observed)`,
    };

  return {
    gate: "GateE_CIPosture",
    status: "PASS",
    isReady: true,
    blockers: [],
    gaps: [],
    limitations,
    summary: `CI posture verified (${alerts.length} alerts observed, 0 blocking)`,
    coverage,
  };
}

/**
 * Gate S — Source analysis. READY_FOR_REVIEW needs at least one Level A (substantive implementation) source analysis completed with
 * validated output bound to the reviewed source; supporting (Level B) checks, discovery and supply-chain scanners never substitute.
 * Without one the review is NOT_READY (NO_SUBSTANTIVE_SOURCE_ANALYSIS), with every other result still returned. A source analysis
 * whose binding does not match the reviewed tree is an integrity failure (SOURCE_BINDING_MISMATCH). Source findings never block by
 * default: a completed analysis with validated rule failures makes the gate FAIL with the review still ready (no caller policy blocks
 * on them). Anything applicable that did not complete, or completed for part of its scope, and code no analysis examines, keeps the
 * gate INCONCLUSIVE: those conclusions are open, never clean.
 */
export function evaluateGateS(ctx: Stage11EvaluationContext): GateResult {
  const inv = ctx.analysisInventory;
  if (inv === undefined) {
    const msg = "No analysis inventory: no substantive source analysis is evidenced, so this is not a completed code review";
    return { gate: "GateS_SourceAnalysis", status: "NOT_PERFORMED", isReady: false, reasonCode: STAGE11_REASON_CODES.NO_SUBSTANTIVE_SOURCE_ANALYSIS, blockers: [msg], gaps: [msg], limitations: [], summary: msg };
  }
  const source = inv.filter((e) => e.analysis_class === "SOURCE_CODE");
  const line = (e: AnalysisInventoryEntry): string => `${e.analysis_id} ${e.status}${e.reason_code !== null ? ` (${e.reason_code})` : ""}: ${e.summary}`;
  const mismatched = source.filter((e) => e.reason_code === "SOURCE_BINDING_MISMATCH" || (e.binding !== null && !e.binding.bound_to_review));
  if (mismatched.length > 0) {
    const blockers = mismatched.map((e) => `Source analysis ${e.analysis_id} is not bound to the reviewed source: ${e.binding?.problems.join("; ") || e.summary}`);
    return { gate: "GateS_SourceAnalysis", status: "FAIL", isReady: false, reasonCode: STAGE11_REASON_CODES.SOURCE_BINDING_MISMATCH, blockers, gaps: blockers, limitations: [],
      summary: "Source analysis results are not bound to the reviewed source snapshot: they cannot be combined with this review" };
  }
  const levelA = source.filter((e) => e.source_level === "A");
  const done = levelA.filter((e) => e.completed);
  const open = source.filter((e) => e.status === "NOT_PERFORMED" || e.status === "INCONCLUSIVE");
  const unexamined = (ctx.unexaminedSource ?? []).map((u) => `Unexamined source: ${u.files} ${u.language} file(s) (${u.examples.slice(0, 3).join(", ")}${u.files > 3 ? ", ..." : ""}): ${u.reason}`);
  const gaps = [...open.map(line), ...unexamined];
  if (done.length === 0) {
    const applicable = levelA.filter((e) => e.applicability !== "NOT_APPLICABLE");
    const msg = applicable.length === 0
      ? `No substantive (Level A) source analysis completed: no registered Level A analysis applies to the bound tree${unexamined.length ? ` (${(ctx.unexaminedSource ?? []).map((u) => u.language).join(", ")} code is unexamined)` : ""}; supporting checks, discovery and supply-chain scanners do not make a code review`
      : `No substantive (Level A) source analysis completed: ${applicable.map(line).join("; ")}`;
    return { gate: "GateS_SourceAnalysis", status: "NOT_PERFORMED", isReady: false, reasonCode: STAGE11_REASON_CODES.NO_SUBSTANTIVE_SOURCE_ANALYSIS, blockers: [msg], gaps: [msg, ...gaps], limitations: [], summary: msg };
  }
  const findings = done.reduce((n, e) => n + e.findings.filter((f) => f.kind === "FINDING" && f.status === "FAIL" && f.origin_class === "production").length, 0);
  const completedText = `${done.length} substantive source analysis(es) completed (${done.map((e) => `${e.analysis_id} ${e.status}`).join(", ")})`;
  if (done.some((e) => e.status === "FAIL"))
    return { gate: "GateS_SourceAnalysis", status: "FAIL", isReady: true, blockers: [], gaps, limitations: [],
      summary: `${completedText}: ${findings} validated production rule failure(s) reported for review (not blocking: no caller policy blocks on source findings)${gaps.length ? `; ${gaps.length} source analysis gap(s) stay open` : ""}` };
  if (gaps.length > 0)
    return { gate: "GateS_SourceAnalysis", status: "INCONCLUSIVE", isReady: true, blockers: [], gaps, limitations: [],
      summary: `${completedText}; ${gaps.length} source analysis gap(s) (not performed, partial or unexamined) keep those conclusions open, not clean` };
  return { gate: "GateS_SourceAnalysis", status: "PASS", isReady: true, blockers: [], gaps: [], limitations: [],
    summary: `${completedText}; every applicable source analysis completed for its registered scope (method limits listed per analysis)` };
}

/**
 * Gate F — Final Readiness Gate.
 * Establishes the review's integrity: source binding (current source, records bound to it), execution records (exactly one per scanner,
 * intact, consistent with a completed run), the toolchain (advisory result intact, not compromised). Those failures block: the result
 * could not be trusted. An analysis that was not performed or is partial (Gates A-E, scanner records, containment unavailable, toolchain
 * advisories unverified) is a limitation that qualifies the review; READY_FOR_REVIEW never means every analysis succeeded.
 * Does NOT bypass Gates A-E. Inspects authoritative results of all preceding gates.
 * If policy sets minScorecardScore, enforces it against aggregate scorecard posture.
 */
/** Gate F limitations that qualify the review (an analysis not performed, partial or unverified), as opposed to plain observations. */
function analysisLimitations(limitations: string[]): number {
  return limitations.filter((l) => / is (NOT_PERFORMED|INCONCLUSIVE) without blocking| was NOT_PERFORMED| was INCONCLUSIVE| execution failed|containment unavailable|advisory verification|^Unexamined source/.test(l)).length;
}

export function evaluateGateF(
  ctx: Stage11EvaluationContext,
  gateResultsAthroughE: GateResult[],
  policy?: Stage11PolicyConfig
): GateResult {
  const blockers: string[] = [];
  const gaps: string[] = [];
  const limitations: string[] = [];
  const failures: ReadinessFailure[] = [];
  // Every blocker fails exactly one readiness criterion; the ones still pushed directly below are EVIDENCE_INTEGRITY.
  const fail = (criterion: ReadinessCriterion, msg: string): void => { blockers.push(msg); gaps.push(msg); failures.push({ criterion, blocker: msg }); };
  const criterionOfGate = (g: GateResult): ReadinessCriterion =>
    g.reasonCode === STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED ? "CALLER_POLICY"
      : g.reasonCode === STAGE11_REASON_CODES.NO_SUBSTANTIVE_SOURCE_ANALYSIS ? "SUBSTANTIVE_SOURCE_ANALYSIS"
        : g.reasonCode === STAGE11_REASON_CODES.SOURCE_BINDING_MISMATCH ? "SOURCE_IDENTIFIED" : "EVIDENCE_INTEGRITY";

  // 1. Inspect authoritative gate results: reject missing or malformed gates
  const expectedGates: Array<GateResult["gate"]> = [
    "GateA_Inventory",
    "GateB_Secrets",
    "GateC_Vulnerabilities",
    "GateD_NativeCoverage",
    "GateE_CIPosture",
    "GateS_SourceAnalysis",
  ];

  for (const expected of expectedGates) {
    const found = gateResultsAthroughE.find((g) => g.gate === expected);
    if (!found) {
      fail("EVIDENCE_INTEGRITY", `Authoritative gate result missing for mandatory obligation: ${expected}`);
      continue;
    }

    // An analysis that failed or is partial limits its own conclusions (NOT_PERFORMED / INCONCLUSIVE, never clean); the review is
    // blocked only by a gate that says so (a policy decision) or by an integrity failure below.
    if ((found.status === "NOT_PERFORMED" || found.status === "INCONCLUSIVE") && found.isReady) {
      // Gate S's open items are listed one by one below (per analysis and unexamined source), not again as one gate line.
      if (found.gate !== "GateS_SourceAnalysis") limitations.push(`${expected} is ${found.status} without blocking the review: ${found.summary}`);
    } else if (found.status === "NOT_PERFORMED") {
      fail(criterionOfGate(found), found.gate === "GateS_SourceAnalysis" ? found.summary : `Mandatory obligation ${expected} was NOT_PERFORMED: ${found.summary}`);
    } else if (found.status === "INCONCLUSIVE") {
      fail(criterionOfGate(found), `Mandatory obligation ${expected} is INCONCLUSIVE: ${found.summary}`);
    } else if (!found.isReady) {
      found.blockers.forEach((b, i) => { blockers.push(b); failures.push({ criterion: found.blockerCriteria?.[i] ?? criterionOfGate(found), blocker: b }); });
    }
  }

  // 2. Freshness check: changed source or database invalidates prior evidence
  if (ctx.isEvidenceCurrent === false) {
    fail("SOURCE_IDENTIFIED", "Evidence invalid or stale: dependency inputs, lockfiles, or databases changed after scan");
  }

  // 3. Containment: without the sandbox no scanner runs, so every scanner analysis is NOT_PERFORMED. Nothing ran outside containment,
  //    so the review's integrity holds; the limitation is reported (with remediation), not a block.
  let remediationToAttach = ctx.operatorRemediation;
  if (ctx.containmentStatus === "UNAVAILABLE") {
    const why = (ctx.containmentReasons ?? []).filter((r) => r.trim() !== "").slice(0, 3).join("; ");
    const hint = /windows|OSType|image is windows/i.test(why) ? " Docker Desktop is in Windows-container mode; the scanners need Linux containers (tray icon > Switch to Linux containers)."
      : /not present locally/i.test(why) ? " The scanner image is not on this Docker engine; build it as described in the user guide."
      : /not reachable/i.test(why) ? " Docker is not running or not reachable."
      : "";
    limitations.push(`Execution containment unavailable: ${why || "the container probe gave no reason"}.${hint} No scanner ran, so every scanner analysis is NOT_PERFORMED`);
    if (!remediationToAttach && (why === "" || /not reachable/i.test(why))) {
      const plat = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "darwin" : "linux";
      remediationToAttach = generateDockerRemediationGuide(plat, "DOCKER_NOT_INSTALLED");
    }
  }

  // 4. Dual-tier advisory checks of CDAS's own scanner toolchain: front-line OSV/GHSA & secondary NIST NVD. An altered result or a
  //    compromised toolchain undermines the review's integrity and blocks. A missing, stale or inconclusive check is a limitation:
  //    the toolchain is never reported verified, and the scanner results carry that qualification.
  const advisory = ctx.advisoryCheckResult;
  const advisoryDetail = (r: AdvisoryCheckResult): string => (r.reasons.length > 0 ? `: ${r.reasons.slice(0, 5).join("; ")}` : "");
  const toolchainUnverified = (why: string): void => {
    limitations.push(`Scanner toolchain advisory verification ${why}: the toolchain is not verified against current advisories, and every scanner result carries that limitation`);
  };
  if (advisory === undefined) {
    toolchainUnverified("was NOT_PERFORMED (OSV/GHSA + NIST NVD)");
  } else if (!advisoryResultIntact(advisory)) {
    fail("EVIDENCE_INTEGRITY", "Advisory verification result fails its receipt hash (altered after it was produced)");
  } else if (advisory.summary === "TOOLCHAIN_COMPROMISED") {
    fail("EVIDENCE_INTEGRITY", `Scanner toolchain compromised: advisory at or above the ${advisory.blockingThreshold} threshold${advisoryDetail(advisory)}`);
  } else if (advisory.summary === "ADVISORY_DATA_STALE") {
    toolchainUnverified(`is INCONCLUSIVE: advisory data is stale, unavailable or malformed (OSV/GHSA / NIST NVD, max age ${advisory.maxAgeHours}h)${advisoryDetail(advisory)}`);
  } else if (advisory.summary !== "VERIFIED") {
    toolchainUnverified(`is INCONCLUSIVE${advisoryDetail(advisory)}`);
  }

  // 5. Auditable execution records inspection (Phase 4 & 5 false-success elimination)
  const recordBlock = (msg: string): void => fail("EVIDENCE_INTEGRITY", msg);
  for (const id of ctx.mandatoryScannerToolIds ?? []) {
    const n = (ctx.executionRecords ?? []).filter((r) => r.toolId === id).length;
    if (n !== 1) recordBlock(`Mandatory scanner ${id} has ${n} execution records; exactly one authoritative record is required`);
  }
  if (ctx.executionRecords && ctx.executionRecords.length > 0) {
    for (const record of ctx.executionRecords) {
      const name = record.toolName || record.toolId;
      for (const p of scannerExecutionRecordProblems(record, ctx.completedExitCodes?.[record.toolId])) recordBlock(`Scanner ${name} execution record rejected: ${p}`);
      if (ctx.expectedTargetRevision !== undefined && record.targetRevision !== ctx.expectedTargetRevision)
        fail("SOURCE_IDENTIFIED", `Scanner ${name} execution record is bound to source ${record.targetRevision}, not the reviewed source ${ctx.expectedTargetRevision}`);
      if (record.outcome === "PASS" || record.outcome === "FINDINGS") {
        if (ctx.expectedImageDigest !== undefined && record.imageDigest !== ctx.expectedImageDigest)
          recordBlock(`Scanner ${name} ran in image ${record.imageDigest ?? "none"}, not the reviewed scanner image ${ctx.expectedImageDigest}`);
        const db = ctx.expectedDatabases?.[record.toolId];
        if (db !== undefined && (record.databaseIdentity === undefined || record.databaseIdentity.dbName !== db || record.databaseIdentity.isStale))
          recordBlock(`Scanner ${name} completed without a current ${db} database (${record.databaseIdentity?.dbName ?? "none"}${record.databaseIdentity?.isStale ? ", stale" : ""})`);
      }
      // A scanner that did not complete limits its own analysis (reported by its gate); its record is a limitation here, never success.
      // A gate that nevertheless reports PASS contradicts the records: that is false-success evidence, and it blocks.
      const backed = GATE_OF_TOOL[record.toolId];
      if (record.outcome !== "PASS" && record.outcome !== "FINDINGS" && backed !== undefined && gateResultsAthroughE.find((g) => g.gate === backed)?.status === "PASS")
        recordBlock(`${backed} reports PASS, but its scanner ${name} did not complete (${record.outcome}): the gate result and the execution records disagree`);
      if (record.outcome === "NOT_PERFORMED") {
        limitations.push(`Scanner ${name} was NOT_PERFORMED: ${record.reasonCode ?? "TOOL_NOT_PROVISIONED"}; its analysis is not part of this review's conclusions`);
        if (record.operatorRemediation && !remediationToAttach) {
          remediationToAttach = record.operatorRemediation;
        }
      } else if (record.outcome === "INCONCLUSIVE") {
        limitations.push(record.execution.outputValidated
          ? `Scanner ${name} execution was INCONCLUSIVE: ${record.reasonCode ?? "PARTIAL_COVERAGE"}; its validated partial output and findings are retained, the scope it did not cover is not part of this review's conclusions`
          : `Scanner ${name} execution was INCONCLUSIVE: ${record.reasonCode ?? "PROCESS_TIMEOUT_OR_MALFORMED_OUTPUT"}; its output was not used`);
      } else if (record.outcome === "ERROR") {
        limitations.push(`Scanner ${name} execution failed with exit code ${record.execution.exitCode}; its output was not used`);
      } else if (record.outcome === "STALE_EVIDENCE") {
        fail("SOURCE_IDENTIFIED", `Scanner ${record.toolName || record.toolId} evidence rejected: ${record.reasonCode ?? "REVISION_MISMATCH"}`);
      } else if (typeof record.imageDigest !== "string" || !/@sha256:[0-9a-f]{64}$/.test(record.imageDigest)) {
        // A completed run must name the immutable image it ran; an unverified catalog digest is null (BLOCKED_CATALOG_UNVERIFIED).
        recordBlock(`Scanner ${record.toolName || record.toolId} ran without a verified image digest (BLOCKED_CATALOG_UNVERIFIED)`);
      }
    }
  }

  // 5b. The analysis inventory: every registered analysis exactly once, nothing unregistered, outcomes consistent with completion and
  //     with the gates. An analysis that did not complete or is partial is a limitation (never success); one reported as successful
  //     without completing, or a gate reporting PASS over an analysis of its own that did not complete, is false-success evidence.
  const inventory = ctx.analysisInventory;
  if (inventory === undefined) {
    fail("ANALYSIS_INVENTORY_REPORTED", "No analysis inventory: the review does not report which registered analyses ran and which did not");
  } else {
    const registered = new Set(STAGE11_ANALYSIS_REGISTRY.map((r) => r.analysis_id));
    for (const r of STAGE11_ANALYSIS_REGISTRY) {
      const n = inventory.filter((e) => e.analysis_id === r.analysis_id).length;
      if (n !== 1) fail("ANALYSIS_INVENTORY_REPORTED", `Registered analysis ${r.analysis_id} appears ${n} times in the analysis inventory; exactly once is required`);
    }
    for (const e of inventory) {
      if (!registered.has(e.analysis_id)) { fail("ANALYSIS_INVENTORY_REPORTED", `Analysis ${e.analysis_id} is not registered: an undeclared analysis cannot contribute to the review`); continue; }
      if ((e.status === "PASS" || e.status === "FAIL") && !e.completed)
        fail("EVIDENCE_INTEGRITY", `Analysis ${e.analysis_id} reports ${e.status} without meeting its completion criteria`);
      if (e.completed && e.analysis_class === "SOURCE_CODE" && (e.result_sha256 === null || e.binding === null))
        fail("EVIDENCE_INTEGRITY", `Source analysis ${e.analysis_id} reports completion without a result hash and source binding`);
      const gate = gateResultsAthroughE.find((g) => g.gate === e.gate);
      if (!e.completed && e.status !== "NOT_APPLICABLE" && gate?.status === "PASS" && ["SECRETS", "DEPENDENCY_VULNERABILITY", "CI_WORKFLOW", "SOURCE_CODE"].includes(e.analysis_class))
        fail("EVIDENCE_INTEGRITY", `${e.gate} reports PASS, but its analysis ${e.analysis_id} did not complete (${e.status}): the gate result and the analysis inventory disagree`);
      if ((e.status === "NOT_PERFORMED" || e.status === "INCONCLUSIVE") && ["SOURCE_CODE", "CI_POSTURE", "NATIVE_SUPPLY_CHAIN"].includes(e.analysis_class))
        limitations.push(`Analysis ${e.analysis_id} is ${e.status} without blocking the review${e.reason_code !== null ? ` (${e.reason_code})` : ""}: ${e.summary}`);
      // Partial dependency coverage: each part the analysis did not cover is named; no conclusion (and no clean result) is drawn for it.
      if (e.status === "INCONCLUSIVE" && e.analysis_class === "DEPENDENCY_VULNERABILITY")
        for (const u of e.scope.not_examined) limitations.push(`Analysis ${e.analysis_id} did not analyze ${u.unit}: ${u.reason}; no vulnerability conclusion is drawn for it (not clean)`);
    }
    // Gate S reports a source mismatch as SOURCE_IDENTIFIED; when that leaves no completed, source-bound Level A analysis, the
    // substantive-analysis criterion is unmet too and must not read as met.
    if (!failures.some((f) => f.criterion === "SUBSTANTIVE_SOURCE_ANALYSIS")
      && !inventory.some((e) => registered.has(e.analysis_id) && e.analysis_class === "SOURCE_CODE" && e.source_level === "A" && e.completed && e.binding?.bound_to_review === true))
      fail("SUBSTANTIVE_SOURCE_ANALYSIS", "No Level A source analysis completed with validated output bound to the reviewed source: supporting checks, discovery and supply-chain scanners do not make a code review");
  }
  for (const u of ctx.unexaminedSource ?? [])
    limitations.push(`Unexamined source: ${u.files} ${u.language} file(s) (${u.examples.slice(0, 3).join(", ")}${u.files > 3 ? ", ..." : ""}): ${u.reason}`);

  // 6. Scanner Upgrade Audit Ruleset inspection (upgrade_rules.txt)
  let upgradeBlocked = false;
  if (ctx.upgradeAuditRecords && ctx.upgradeAuditRecords.length > 0) {
    for (const record of ctx.upgradeAuditRecords) {
      if (record.gateEffect === "BLOCKING" || record.resolution !== "RETAIN_PIN") {
        upgradeBlocked = true;
        fail("EVIDENCE_INTEGRITY", `Scanner upgrade policy blocked for ${record.toolId}: resolution=${record.resolution}. ${record.auditReason}`);
      }
    }
  }

  // 7. Scorecard posture check (policy-driven)
  if (ctx.isRemoteScorecardAuthorized === false) {
    limitations.push("Remote OpenSSF Scorecard checks omitted (not authorized / offline)");
  }

  const posture = ctx.scorecardPosture;
  if (policy?.minScorecardScore !== null && policy?.minScorecardScore !== undefined) {
    if (posture && typeof posture.score === "number") {
      if (posture.score < policy.minScorecardScore) {
        fail("CALLER_POLICY", `OpenSSF Scorecard score (${posture.score}) below configured policy threshold (${policy.minScorecardScore})`);
      }
    } else {
      fail("CALLER_POLICY", `Scorecard posture score required by policy (${policy.minScorecardScore}) but no score available`);
    }
  } else if (posture && typeof posture.score === "number") {
    limitations.push(`Scorecard posture score observed: ${posture.score} (no threshold configured)`);
  }

  if (blockers.length > 0) {
    let reasonCode: string;
    if (upgradeBlocked) {
      reasonCode = STAGE11_REASON_CODES.SCANNER_UPGRADE_POLICY_BLOCKED;
    } else if (ctx.advisoryCheckResult?.summary === "TOOLCHAIN_COMPROMISED") {
      reasonCode = CDAS_REASON_CODES.TOOLCHAIN_VULNERABLE;
    } else if (ctx.isEvidenceCurrent === false) {
      reasonCode = STAGE11_REASON_CODES.STALE_EVIDENCE_REJECTED;
    } else if (advisory !== undefined && !advisoryResultIntact(advisory)) {
      reasonCode = CDAS_REASON_CODES.ADVISORY_VERIFICATION_INCOMPLETE;
    } else if (failures.some((f) => f.blocker.startsWith("Source analysis ") && f.criterion === "SOURCE_IDENTIFIED")) {
      reasonCode = STAGE11_REASON_CODES.SOURCE_BINDING_MISMATCH;
    } else if (failures.some((f) => f.criterion === "SUBSTANTIVE_SOURCE_ANALYSIS")) {
      reasonCode = STAGE11_REASON_CODES.NO_SUBSTANTIVE_SOURCE_ANALYSIS;
    } else {
      reasonCode = CDAS_STATUS_CODES.NOT_READY;
    }

    return {
      gate: "GateF_FinalReadiness",
      status: "FAIL",
      isReady: false,
      reasonCode,
      blockers,
      gaps,
      limitations,
      summary: `Final Readiness check failed: ${blockers.length} open blockers / gaps identified across mandatory obligations`,
      remediation: remediationToAttach,
      readinessFailures: failures,
    };
  }

  return {
    gate: "GateF_FinalReadiness",
    status: "PASS",
    isReady: true,
    blockers: [],
    gaps: [],
    limitations,
    summary: analysisLimitations(limitations) === 0
      ? "Final Readiness certified: all mandatory obligations satisfied with current valid evidence"
      : `Final Readiness: review integrity established (source binding, execution records, containment of every run); ${analysisLimitations(limitations)} analysis limitation(s) qualify the review`,
    ...(remediationToAttach ? { remediation: remediationToAttach } : {}),
    readinessFailures: [],
  };
}

/** The readiness decision from Gate F's categorised blockers. */
export function readinessDecision(failures: readonly ReadinessFailure[]): ReadinessDecision {
  const criteria = (Object.keys(READINESS_CRITERIA) as ReadinessCriterion[]).map((criterion) => {
    const blockers = failures.filter((f) => f.criterion === criterion).map((f) => f.blocker);
    return { criterion, requirement: READINESS_CRITERIA[criterion], met: blockers.length === 0, blockers };
  });
  return { criteria, determined_by: criteria.filter((c) => !c.met).map((c) => c.criterion) };
}

/**
 * Stage 11 Composite Readiness Evaluator.
 * Evaluates all gates (Gates A through F) with explicit policy normalization and receipt hash binding.
 * Invariant: READY_FOR_REVIEW != release authorization (Stage 14 human presence gate remains mandatory).
 */
export function evaluateStage11Gates(ctx: Stage11EvaluationContext): Stage11EvaluationResult {
  // Step 1: Normalize and validate policy
  const { config: appliedPolicy, error: policyError } = normalizePolicyConfig(ctx.policy);

  if (policyError || !appliedPolicy) {
    const blockerMsg = `Policy configuration validation failed: ${policyError ?? "unknown error"}`;
    const failedGate: GateResult = {
      gate: "GateF_FinalReadiness",
      status: "FAIL",
      isReady: false,
      reasonCode: STAGE11_REASON_CODES.POLICY_VALIDATION_FAILED,
      blockers: [blockerMsg],
      gaps: [blockerMsg],
      limitations: [],
      summary: blockerMsg,
    };
    return {
      isReady: false,
      status: CDAS_STATUS_CODES.NOT_READY,
      reason: STAGE11_REASON_CODES.POLICY_VALIDATION_FAILED,
      summary: blockerMsg,
      appliedPolicy: {
        policyMode: "EXPLICIT_POLICY",
        blockingSeverities: [],
        requireStackProtection: false,
        minScorecardScore: null,
        blockingWorkflowSeverities: [],
        reviewProfile: "DEFAULT",
        reviewProfileVersion: STAGE11_REVIEW_PROFILES.DEFAULT.version,
        optionalWorkflowAudits: [],
        blockOnSecretFindings: false,
        requireCompleteDependencyEvidence: false,
        requireCompleteVulnerabilityCoverage: false,
        policyHash: "0000000000000000000000000000000000000000000000000000000000000000",
      },
      blockers: [blockerMsg],
      gaps: [blockerMsg],
      limitations: [],
      gateResults: [failedGate],
      readiness: readinessDecision([{ criterion: "CALLER_POLICY", blocker: blockerMsg }]),
      humanPresenceGateMandatory: true,
      schemaVersion: STAGE11_SCHEMA_VERSIONS.GATES_EVALUATION,
    };
  }

  // Step 2: Evaluate Gates A through E
  const gateA = evaluateGateA(ctx, appliedPolicy);
  const gateB = evaluateGateB(ctx, appliedPolicy);
  const gateC = evaluateGateC(ctx, appliedPolicy);
  const gateD = evaluateGateD(ctx, appliedPolicy);
  const gateE = evaluateGateE(ctx, appliedPolicy);
  const gateS = evaluateGateS(ctx);

  // Step 3: Evaluate Gate F with authoritative gate results
  const precedingGates = [gateA, gateB, gateC, gateD, gateE, gateS];
  const gateF = evaluateGateF(ctx, precedingGates, appliedPolicy);

  const gateResults = [...precedingGates, gateF];
  const allBlockers = Array.from(new Set(gateResults.flatMap((g) => g.blockers)));
  const allGaps = Array.from(new Set(gateResults.flatMap((g) => g.gaps)));
  const allLimitations = Array.from(new Set(gateResults.flatMap((g) => g.limitations)));

  const isReady = allBlockers.length === 0 && gateResults.every((g) => g.isReady);
  const limitedAnalyses = [gateB, gateC, gateD, gateE, gateS].filter((g) => g.isReady && (g.status === "NOT_PERFORMED" || g.status === "INCONCLUSIVE"));

  const remediations: OperatorRemediationGuide[] = [];
  for (const g of gateResults) {
    if (g.remediation) remediations.push(g.remediation);
  }
  if (ctx.operatorRemediation && !remediations.includes(ctx.operatorRemediation)) {
    remediations.push(ctx.operatorRemediation);
  }

  let status: string;
  let reason: string;

  if (isReady) {
    status = CDAS_STATUS_CODES.READY_FOR_REVIEW;
    reason = CDAS_REASON_CODES.GATE_EVALUATION_STAGE14_REQUIRED;
  } else {
    status = CDAS_STATUS_CODES.NOT_READY;
    if (gateResults.some((g) => g.reasonCode === STAGE11_REASON_CODES.SCANNER_UPGRADE_POLICY_BLOCKED)) {
      reason = STAGE11_REASON_CODES.SCANNER_UPGRADE_POLICY_BLOCKED;
    } else if (ctx.advisoryCheckResult?.summary === "TOOLCHAIN_COMPROMISED") {
      reason = CDAS_REASON_CODES.TOOLCHAIN_VULNERABLE;
    } else if (ctx.isEvidenceCurrent === false) {
      reason = STAGE11_REASON_CODES.STALE_EVIDENCE_REJECTED;
    } else if (gateF.reasonCode === CDAS_REASON_CODES.ADVISORY_VERIFICATION_INCOMPLETE) {
      reason = CDAS_REASON_CODES.ADVISORY_VERIFICATION_INCOMPLETE;
    } else if (gateS.reasonCode === STAGE11_REASON_CODES.SOURCE_BINDING_MISMATCH) {
      reason = STAGE11_REASON_CODES.SOURCE_BINDING_MISMATCH;
    } else if (gateS.reasonCode === STAGE11_REASON_CODES.NO_SUBSTANTIVE_SOURCE_ANALYSIS) {
      reason = STAGE11_REASON_CODES.NO_SUBSTANTIVE_SOURCE_ANALYSIS;
    } else if (gateResults.some((g) => g.status === "NOT_PERFORMED" && !g.isReady)) {
      reason = STAGE11_REASON_CODES.OBLIGATION_NOT_PERFORMED;
    } else if (gateResults.some((g) => g.reasonCode === STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED)) {
      reason = STAGE11_REASON_CODES.POLICY_BLOCKER_ENFORCED;
    } else {
      reason = CDAS_STATUS_CODES.NOT_READY;
    }
  }

  const readiness = readinessDecision(gateF.readinessFailures ?? []);
  // Every analysis that did not run or did not cover its scope, with its reason and scope (never summarised as clean).
  const open = (ctx.analysisInventory ?? []).filter((e) => e.status === "NOT_PERFORMED" || e.status === "INCONCLUSIVE");
  const openText = open.length > 0
    ? ` Not performed or inconclusive (${open.length}): ${open.map((e) => `${e.analysis_id} ${e.status}${e.reason_code !== null ? ` [${e.reason_code}]` : ""} (examined ${e.scope.examined}, not examined ${e.scope.not_examined_total}, open parts ${e.scope.inconclusive.length})${
      // Partial dependency coverage: what was and was not analyzed, and that the analyzed scope's findings are retained.
      e.status === "INCONCLUSIVE" && e.analysis_class === "DEPENDENCY_VULNERABILITY" && e.scope.not_examined_total > 0 ? ` - ${e.summary}` : ""}`).join("; ")}.`
    : "";
  const summary = isReady
    ? `Stage 11 evaluation passed: a qualified code review under policy ${appliedPolicy.policyMode} [hash: ${appliedPolicy.policyHash.slice(0, 8)}]; ${gateS.summary}.` +
      (gateA.dependencyCoverage?.complete === false ? ` Dependency evidence is incomplete (${gateA.dependencyCoverage.gaps.length} gap(s), see Gate A): dependency-specific conclusions for those projects are INCONCLUSIVE.` : "") +
      (limitedAnalyses.length > 0 ? ` Limited analyses: ${limitedAnalyses.map((g) => `${g.gate} ${g.status}`).join(", ")}; their conclusions are incomplete, not clean (see each gate).` : "") +
      (analysisLimitations(gateF.limitations) > 0 ? ` Review qualifications: ${analysisLimitations(gateF.limitations)} (see GateF_FinalReadiness limitations).` : "") +
      openText +
      " READY_FOR_REVIEW is not proof that the code is safe, secure or approved; the Stage 14 human review gate remains mandatory prior to release."
    : `Stage 11 evaluation failed: ${allBlockers.length} blockers identified; criteria not met: ${readiness.determined_by.join(", ") || "none recorded"}. Validated results and limitations are still reported.${openText}`;

  return {
    isReady,
    status,
    reason,
    summary,
    readiness,
    appliedPolicy,
    blockers: allBlockers,
    gaps: allGaps,
    limitations: allLimitations,
    gateResults,
    remediations: remediations.length > 0 ? remediations : undefined,
    humanPresenceGateMandatory: true,
    schemaVersion: STAGE11_SCHEMA_VERSIONS.GATES_EVALUATION,
  };
}
