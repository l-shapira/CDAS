/**
 * Stage 11 receipts (cdas.stage11_receipt.v2): the source-bound result of one cdas_supply_chain_review, held in an in-memory registry
 * like Stage 13's DesignReceiptRegistry (user decision 2026-10-21). Only the holder of the registrar capability (a private Symbol) can
 * register one. Stage 14 accepts a receipt only when it is known, intact (its digest and the attached review's hash recompute), for the
 * same source digest, READY_FOR_REVIEW, and at most 24 hours old. There is no waiver: a missing or failing receipt refuses the request.
 * A receipt is never release authorization: the Stage 14 signed human decision stays mandatory.
 *
 * v2 (user decision 4, 2026-10-22) adds the analysis inventory (every registered analysis with its outcome, scope, binding and
 * findings), unexamined source, validated scanner findings, per-scanner execution validation, the caller-policy outcome and the
 * readiness decision with the criteria that determined it. v1's per-gate `analyses` list is carried as `gates` (now with Gates S and F).
 * v1 receipts are never read as v2: the registry holds v2 only, and a v1 receipt is refused with UNSUPPORTED_STAGE11_RECEIPT_SCHEMA.
 * Registration and validation both check that the receipt's parts agree with each other and with the review (stage11ReceiptConsistencyProblems).
 *
 * v2 is pre-release: it has never left this branch (user confirmation 2026-10-22), so its definition and every consumer change
 * together. Revised in place on 2026-10-22: vulnerability-scanner coverage (vulnerability_coverage_complete / _gaps and
 * require_complete_vulnerability_coverage) is recorded apart from dependency evidence, and a scanner-finding `source` field was added.
 * Revised in place again on 2026-10-22 (reference evidence, Phase 2): reference_evidence_complete and reference_gaps (the gap list
 * only; the full reference records stay in the cdas.stage11_review.v2 review).
 * Once a v2 receipt reaches any external consumer, a change of this kind needs v3 (or an explicitly backward-compatible extension).
 */

import { z } from "zod";
import { canonicalJson, hashJson, sha256Hex, type Clock } from "@cdas/core";
import { computeReviewSha256, type Stage11Review } from "./stage11-review.js";
import { DEPENDENCY_GAP_KINDS, READINESS_CRITERIA, REFERENCE_GAP_KINDS, referenceGapBlocksUnderStrictPolicy, VULNERABILITY_COVERAGE_GAP_KINDS, type ReadinessCriterion } from "./stage11-gates.js";
import { REFERENCE_KINDS, redactUrlCredentials } from "./stage11-references.js";
import { ANALYSIS_CLASSES, ANALYSIS_GATES, ANALYSIS_STATUSES, STAGE11_ANALYSIS_REGISTRY, STAGE11_ANALYSIS_REGISTRY_VERSION } from "./stage11-analyses.js";

export const STAGE11_RECEIPT_SCHEMA = "cdas.stage11_receipt.v2";
/** Historical schema: never produced, never accepted as v2. */
export const STAGE11_RECEIPT_SCHEMA_V1 = "cdas.stage11_receipt.v1";
const CRITERIA = Object.keys(READINESS_CRITERIA) as [ReadinessCriterion, ...ReadinessCriterion[]];
export const STAGE11_TOOL_ID = "cdas.supply_chain_review@stage-11";
export const STAGE11_RECEIPT_MAX_AGE_HOURS = 24;
export const STAGE11_RELEASE_INVARIANT = "NOT_AUTHORIZED: Stage 14 signed human decision required";

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
export const Stage11ReceiptSchema = z.strictObject({
  schema: z.literal(STAGE11_RECEIPT_SCHEMA),
  receipt_id: z.string().regex(/^S11-[0-9a-f]{24}$/),
  tool: z.literal(STAGE11_TOOL_ID),
  source_mode: z.enum(["GIT", "LOCAL_SNAPSHOT"]),
  source_digest: Sha256,
  review_sha256: Sha256,
  status: z.enum(["READY_FOR_REVIEW", "NOT_READY"]),
  reason: z.string().min(1),
  policy_hash: Sha256,
  /** The predefined review profile the review ran under, "<id>@<version>" (STAGE11_REVIEW_PROFILES). */
  review_profile: z.string().regex(/^(DEFAULT|OFFLINE_LIMITED)@cdas\.stage11_profile\.[a-z_]+\.v\d+$/),
  /** The effective blockOnSecretFindings setting. */
  block_on_secret_findings: z.boolean(),
  /** The effective ruleset of every rule-driven scanner that ran (gitleaks: the CDAS-pinned config and its hash). */
  scanner_rulesets: z.array(z.strictObject({ tool: z.string().min(1), ruleset: z.string().min(1), sha256: Sha256 })),
  /**
   * Dependency evidence per project, each fact separately: lock link, lock parsed, graph (lock-evidence.ts). A receipt reader sees
   * what CDAS established and what stayed unknown without opening the review.
   */
  dependency_evidence: z.array(z.strictObject({
    manifest: z.string().min(1),
    ecosystem: z.string().min(1),
    declaration: z.enum(["BOUND", "MALFORMED"]),
    lockfile: z.string().min(1).nullable(),
    status: z.enum(["COVERED", "MISSING", "UNSUPPORTED", "AMBIGUOUS", "MALFORMED"]),
    lock_parsed: z.enum(["PARSED", "NOT_PARSED", "NOT_APPLICABLE", "PENDING"]),
    graph: z.enum(["RESOLVED", "INCONCLUSIVE", "UNSUPPORTED", "MISSING", "MALFORMED"]),
  })),
  /**
   * Evidence coverage, a separate dimension from `status`: READY_FOR_REVIEW says the review ran to its criteria, never that every
   * dependency was verified. false: dependency conclusions for the listed gaps are INCONCLUSIVE.
   */
  dependency_evidence_complete: z.boolean(),
  dependency_gaps: z.array(z.strictObject({ manifest: z.string().min(1), kind: z.enum(DEPENDENCY_GAP_KINDS) })),
  /** The effective requireCompleteDependencyEvidence setting (stricter only; default false). Gate A dependency evidence only, not Gate C coverage. */
  require_complete_dependency_evidence: z.boolean(),
  /**
   * Reference evidence (Gate A), within the scope reference discovery states (review.references, Gate A limitations): false when a
   * discovered reference has a gap or a declaration was not read. Never a claim that every reference in the source was found.
   */
  reference_evidence_complete: z.boolean(),
  /**
   * One entry per gap code on a reference (target as written, credentials redacted). strict_blocking: whether the gap blocks readiness
   * when require_complete_dependency_evidence is set (REFERENCE_STRICT_BLOCKING_POLICY); it never blocks otherwise.
   */
  reference_gaps: z.array(z.strictObject({
    file: z.string().min(1), field: z.string().min(1), kind: z.enum(REFERENCE_KINDS), target: z.string(), code: z.enum(REFERENCE_GAP_KINDS), strict_blocking: z.boolean(),
  })),
  /**
   * Vulnerability-scanner coverage (Gate C), an analysis-coverage record kept apart from dependency evidence: a scanner that did not
   * complete, or an ecosystem a scanner parsed but did not analyze. false: the vulnerability conclusions for the gaps are incomplete.
   */
  vulnerability_coverage_complete: z.boolean(),
  vulnerability_coverage_gaps: z.array(z.strictObject({ tool: z.string().min(1), kind: z.enum(VULNERABILITY_COVERAGE_GAP_KINDS), subject: z.string().min(1), ecosystem: z.string().min(1).nullable() })),
  /** The effective requireCompleteVulnerabilityCoverage setting (stricter only; default false). */
  require_complete_vulnerability_coverage: z.boolean(),
  /** Manifests that declare no dependencies requiring resolution (within the limits of CDAS's reading of the format). */
  no_dependency_declarations: z.array(z.strictObject({ manifest: z.string().min(1), ecosystem: z.string().min(1) })),
  /**
   * Per gate (A-E, S, F): a NOT_PERFORMED or INCONCLUSIVE gate limits its own conclusions and is never a clean result;
   * READY_FOR_REVIEW never means every analysis succeeded.
   */
  gates: z.array(z.strictObject({
    gate: z.enum([...ANALYSIS_GATES, "GateF_FinalReadiness"]),
    status: z.enum(ANALYSIS_STATUSES),
    /** NOT_PERFORMED or INCONCLUSIVE: the conclusions of this gate are incomplete. */
    limited: z.boolean(),
    summary: z.string().min(1),
  })),
  /** Every registered analysis, exactly once, with its actual outcome (including the ones that did not run). */
  analysis_registry_version: z.literal(STAGE11_ANALYSIS_REGISTRY_VERSION),
  analysis_inventory: z.array(z.strictObject({
    analysis_id: z.string().min(1),
    analysis_class: z.enum(ANALYSIS_CLASSES),
    source_level: z.enum(["A", "B"]).nullable(),
    implementation: z.string().min(1),
    version: z.string().min(1),
    gate: z.enum(ANALYSIS_GATES),
    applicability: z.enum(["APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"]),
    status: z.enum(ANALYSIS_STATUSES),
    completed: z.boolean(),
    reason_code: z.string().min(1).nullable(),
    summary: z.string().min(1),
    scope: z.strictObject({
      examined: z.number().int().nonnegative(),
      examined_units: z.array(z.string()),
      not_examined: z.array(z.strictObject({ unit: z.string(), reason: z.string() })),
      inconclusive: z.array(z.strictObject({ part: z.string(), reason: z.string(), units: z.number().int().nonnegative() })),
      not_examined_total: z.number().int().nonnegative(),
      truncated: z.boolean(),
    }),
    limitations: z.array(z.string()),
    result_sha256: z.string().min(1).nullable(),
    binding: z.strictObject({ subject_hash: Sha256, binding_hash: Sha256, files: z.number().int().nonnegative(), bound_to_review: z.boolean(), problems: z.array(z.string()) }).nullable(),
    findings: z.array(z.strictObject({ kind: z.enum(["FINDING", "OBSERVATION"]), rule_id: z.string(), status: z.string(), origin_class: z.enum(["production", "test"]),
      path: z.string(), line: z.number().int().nullable(), message: z.string() })),
    findings_total: z.number().int().nonnegative(),
  })),
  /** Recognized code that no registered analysis examines. */
  unexamined_source: z.array(z.strictObject({ language: z.string(), files: z.number().int().positive(), examples: z.array(z.string()), reason: z.string() })),
  /** Per scanner: outcome and the execution validation behind it (record hash, bound source, exit code, output validation, image, database). */
  scanners: z.array(z.strictObject({
    tool: z.string().min(1),
    outcome: z.enum(["PASS", "FINDINGS", "NOT_PERFORMED", "INCONCLUSIVE", "ERROR", "NOT_APPLICABLE"]),
    reason_code: z.string().min(1).nullable(),
    record_sha256: Sha256.nullable(),
    target_revision: Sha256.nullable(),
    exit_code: z.number().int().nullable(),
    output_validated: z.boolean(),
    image: z.string().nullable(),
    database: z.strictObject({ name: z.string(), stale: z.boolean() }).nullable(),
  })),
  /** Validated findings of the scanners that completed, and of a partial scanner's validated output (secret values never included). */
  scanner_findings: z.strictObject({
    secrets: z.array(z.strictObject({ rule_id: z.string(), file: z.string(), line: z.number().int(), status: z.enum(["CONFIRMED_SECRET", "CANDIDATE_SECRET"]) })),
    vulnerabilities: z.array(z.strictObject({ ecosystem: z.string(), package: z.string(), version: z.string().nullable(), id: z.string(), severity: z.string(), source_tool: z.string(),
      source: z.string().nullable().optional(), fixed_version: z.string().nullable().optional() })),
    workflow_alerts: z.array(z.strictObject({ rule: z.string(), path: z.string().nullable(), line: z.number().int().nullable(), severity: z.string().nullable() })),
  }),
  /** Every limitation that qualifies the review. */
  limitations: z.array(z.string()),
  /** The caller policy as applied, and whether it blocked. */
  policy_outcome: z.strictObject({
    policy_mode: z.enum(["DEFAULT_OBSERVATION", "EXPLICIT_POLICY"]),
    blocking_severities: z.array(z.string()),
    require_stack_protection: z.boolean(),
    min_scorecard_score: z.number().nullable(),
    blocking_workflow_severities: z.array(z.string()),
    met: z.boolean(),
    blockers: z.array(z.string()),
  }),
  /** The readiness decision: each objective criterion, whether it was met, and which determined the status. */
  readiness: z.strictObject({
    criteria: z.array(z.strictObject({ criterion: z.enum(CRITERIA), requirement: z.string(), met: z.boolean(), blockers: z.array(z.string()) })),
    determined_by: z.array(z.enum(CRITERIA)),
  }),
  /** Advisory verification of CDAS's own scanner toolchain; anything but VERIFIED qualifies every scanner result. */
  toolchain_advisories: z.enum(["VERIFIED", "TOOLCHAIN_COMPROMISED", "ADVISORY_DATA_STALE", "INCONCLUSIVE"]),
  image: z.string().min(1),
  created_at: z.string().datetime(),
  release_authorization: z.literal(STAGE11_RELEASE_INVARIANT),
});
export type Stage11Receipt = z.infer<typeof Stage11ReceiptSchema>;

export function computeStage11ReceiptDigest(receipt: Stage11Receipt): string {
  const parsed = Stage11ReceiptSchema.parse(receipt);
  const { created_at: _ca, ...receiptBody } = parsed;
  return sha256Hex(canonicalJson(receiptBody));
}

/** Gate A's coverage dimension; a review without it (Gate A absent) is never reported complete. */
function dependencyCoverageOf(review: Stage11Review): { dependency_evidence_complete: boolean; dependency_gaps: { manifest: string; kind: (typeof DEPENDENCY_GAP_KINDS)[number] }[] } {
  const cov = review.evaluation.gateResults.find((g) => g.gate === "GateA_Inventory")?.dependencyCoverage;
  return { dependency_evidence_complete: cov?.complete === true, dependency_gaps: cov === undefined ? [] : cov.gaps.map((g) => ({ manifest: g.manifest, kind: g.kind })) };
}

/** Gate A's reference dimension; a review without it is never reported complete. */
function referenceCoverageOf(review: Stage11Review): Pick<Stage11Receipt, "reference_evidence_complete" | "reference_gaps"> {
  const cov = review.evaluation.gateResults.find((g) => g.gate === "GateA_Inventory")?.referenceCoverage;
  return { reference_evidence_complete: cov?.complete === true,
    reference_gaps: cov === undefined ? [] : cov.gaps.map((g) => ({ file: g.file, field: g.field, kind: g.kind, target: g.target, code: g.code, strict_blocking: g.strictBlocking })) };
}

/** The reference gap list as the review's own records and dependency evidence determine it (independently of Gate A). */
function referenceGapsOfReview(review: Stage11Review): Stage11Receipt["reference_gaps"] {
  return review.references.references.flatMap((r) => r.gaps.map((g) => ({ file: r.discovery.file, field: r.discovery.field, kind: r.kind, target: r.target,
    code: g.code, strict_blocking: referenceGapBlocksUnderStrictPolicy(g.code).blocks })));
}

/** Gate C's scanner-coverage dimension; a review without it (Gate C absent) is never reported complete. */
function vulnerabilityCoverageOf(review: Stage11Review): Pick<Stage11Receipt, "vulnerability_coverage_complete" | "vulnerability_coverage_gaps"> {
  const cov = review.evaluation.gateResults.find((g) => g.gate === "GateC_Vulnerabilities")?.vulnerabilityCoverage;
  return { vulnerability_coverage_complete: cov?.complete === true,
    vulnerability_coverage_gaps: cov === undefined ? [] : cov.gaps.map((g) => ({ tool: g.tool, kind: g.kind, subject: g.subject, ecosystem: g.ecosystem ?? null })) };
}

function policyOutcome(review: Stage11Review): Stage11Receipt["policy_outcome"] {
  const p = review.evaluation.appliedPolicy;
  const c = review.evaluation.readiness.criteria.find((x) => x.criterion === "CALLER_POLICY");
  return { policy_mode: p.policyMode, blocking_severities: [...p.blockingSeverities], require_stack_protection: p.requireStackProtection, min_scorecard_score: p.minScorecardScore,
    blocking_workflow_severities: [...p.blockingWorkflowSeverities], met: c?.met ?? false, blockers: c?.blockers ?? [] };
}

/**
 * Whether a receipt's parts agree with each other and with its review (directive section 13, item 15): source snapshot, execution
 * records, gate outcomes, analysis inventory, limitations and readiness. Empty when consistent.
 */
export function stage11ReceiptConsistencyProblems(receipt: Stage11Receipt, review: Stage11Review): string[] {
  const out: string[] = [];
  if (receipt.source_digest !== review.source_digest || receipt.review_sha256 !== review.review_sha256) out.push("the receipt does not describe its review (source digest or review hash)");
  for (const s of receipt.scanners)
    if (s.target_revision !== null && s.target_revision !== receipt.source_digest) out.push(`scanner ${s.tool}'s execution record is bound to ${s.target_revision}, not the receipt's source`);
  for (const r of review.runs)
    if (r.record !== null && r.record.recordSha256 !== receipt.scanners.find((s) => s.tool === r.tool)?.record_sha256) out.push(`scanner ${r.tool}'s record hash differs from the review's record`);
  const ids = receipt.analysis_inventory.map((e) => e.analysis_id);
  for (const r of STAGE11_ANALYSIS_REGISTRY) if (ids.filter((i) => i === r.analysis_id).length !== 1) out.push(`registered analysis ${r.analysis_id} is not reported exactly once`);
  for (const id of ids) if (!STAGE11_ANALYSIS_REGISTRY.some((r) => r.analysis_id === id)) out.push(`analysis ${id} is not registered`);
  for (const e of receipt.analysis_inventory) {
    if ((e.status === "PASS" || e.status === "FAIL") && !e.completed) out.push(`analysis ${e.analysis_id} reports ${e.status} without completing`);
    const g = receipt.gates.find((x) => x.gate === e.gate);
    if (!e.completed && e.status !== "NOT_APPLICABLE" && g?.status === "PASS" && ["SECRETS", "DEPENDENCY_VULNERABILITY", "CI_WORKFLOW", "SOURCE_CODE"].includes(e.analysis_class))
      out.push(`${e.gate} reports PASS over ${e.analysis_id}, which did not complete`);
    if ((e.status === "NOT_PERFORMED" || e.status === "INCONCLUSIVE") && ["SOURCE_CODE", "CI_POSTURE", "NATIVE_SUPPLY_CHAIN"].includes(e.analysis_class)
      && !receipt.limitations.some((l) => l.includes(e.analysis_id))) out.push(`analysis ${e.analysis_id} is ${e.status} but is not listed as a limitation`);
  }
  const substantive = receipt.analysis_inventory.some((e) => e.analysis_class === "SOURCE_CODE" && e.source_level === "A" && e.completed && e.binding?.bound_to_review === true);
  const ready = receipt.status === "READY_FOR_REVIEW";
  if (ready !== (receipt.readiness.determined_by.length === 0)) out.push(`status ${receipt.status} disagrees with the readiness criteria (not met: ${receipt.readiness.determined_by.join(", ") || "none"})`);
  if (ready && !substantive) out.push("READY_FOR_REVIEW without a completed, source-bound Level A source analysis");
  for (const c of receipt.readiness.criteria) if (c.met !== (c.blockers.length === 0)) out.push(`readiness criterion ${c.criterion} is marked ${c.met ? "met" : "not met"} against its blockers`);
  // An enabled completeness policy with incomplete coverage cannot leave the review READY (and is a caller-policy outcome).
  if (ready && receipt.require_complete_dependency_evidence && !receipt.dependency_evidence_complete) out.push("READY_FOR_REVIEW with incomplete dependency evidence although requireCompleteDependencyEvidence is set");
  if (ready && receipt.require_complete_vulnerability_coverage && !receipt.vulnerability_coverage_complete) out.push("READY_FOR_REVIEW with incomplete vulnerability-scanner coverage although requireCompleteVulnerabilityCoverage is set");
  if (receipt.vulnerability_coverage_complete !== (receipt.vulnerability_coverage_gaps.length === 0)) out.push("vulnerability_coverage_complete disagrees with vulnerability_coverage_gaps");
  // Reference evidence: the receipt's gap list and completeness are the review's, and strict policy cannot leave a blocking gap READY.
  if (review.evaluation.gateResults.find((g) => g.gate === "GateA_Inventory")?.referenceCoverage === undefined) out.push("the review's Gate A reports no reference evidence coverage");
  if (canonicalJson(receipt.reference_gaps) !== canonicalJson(referenceGapsOfReview(review))) out.push("reference_gaps differ from the review's reference records");
  const refComplete = review.references.references.every((r) => r.gaps.length === 0) && review.references.notes.length === 0;
  if (receipt.reference_evidence_complete !== refComplete) out.push(`reference_evidence_complete is ${String(receipt.reference_evidence_complete)} but the review's reference evidence is ${refComplete ? "complete" : "incomplete"}`);
  if (receipt.reference_evidence_complete && receipt.reference_gaps.length > 0) out.push("reference_evidence_complete with reference gaps listed");
  if (ready && receipt.require_complete_dependency_evidence && receipt.reference_gaps.some((g) => g.strict_blocking))
    out.push("READY_FOR_REVIEW with a strict-blocking reference gap although requireCompleteDependencyEvidence is set");
  for (const file of new Set(receipt.reference_gaps.filter((g) => redactUrlCredentials(g.target) !== g.target).map((g) => g.file)))
    out.push(`reference gap target in ${file} carries an unredacted credential`);
  return out;
}

/** The receipt for a completed review. Pure; the caller registers it. */
export function stage11ReceiptFor(review: Stage11Review, sourceMode: "GIT" | "LOCAL_SNAPSHOT", clock: Clock): Stage11Receipt {
  const createdAt = clock.nowIso();
  return Stage11ReceiptSchema.parse({
    schema: STAGE11_RECEIPT_SCHEMA,
    receipt_id: `S11-${hashJson({ review: review.review_sha256, source: review.source_digest }).slice(0, 24)}`,
    tool: STAGE11_TOOL_ID,
    source_mode: sourceMode,
    source_digest: review.source_digest,
    review_sha256: review.review_sha256,
    status: review.evaluation.isReady && review.evaluation.status === "READY_FOR_REVIEW" ? "READY_FOR_REVIEW" : "NOT_READY",
    reason: review.evaluation.reason,
    policy_hash: review.evaluation.appliedPolicy.policyHash,
    review_profile: `${review.evaluation.appliedPolicy.reviewProfile}@${review.evaluation.appliedPolicy.reviewProfileVersion}`,
    block_on_secret_findings: review.evaluation.appliedPolicy.blockOnSecretFindings,
    scanner_rulesets: review.runs.flatMap((r) => (r.ruleset !== null ? [{ tool: r.tool, ruleset: r.ruleset.name, sha256: r.ruleset.sha256 }] : [])),
    dependency_evidence: review.dependency_evidence.map((c) => ({ manifest: c.manifest, ecosystem: c.ecosystem, declaration: c.declaration.status,
      lockfile: c.lockfile, status: c.status, lock_parsed: c.lockParsed.status, graph: c.graph.status })),
    ...dependencyCoverageOf(review),
    require_complete_dependency_evidence: review.evaluation.appliedPolicy.requireCompleteDependencyEvidence,
    ...referenceCoverageOf(review),
    ...vulnerabilityCoverageOf(review),
    require_complete_vulnerability_coverage: review.evaluation.appliedPolicy.requireCompleteVulnerabilityCoverage,
    no_dependency_declarations: review.discovery.noDeclarations.map((n) => ({ manifest: n.manifest, ecosystem: n.ecosystem })),
    gates: review.evaluation.gateResults.map((g) => ({ gate: g.gate, status: g.status, limited: g.status === "NOT_PERFORMED" || g.status === "INCONCLUSIVE", summary: g.summary })),
    analysis_registry_version: review.analysis_registry_version,
    analysis_inventory: review.analyses,
    unexamined_source: review.unexamined_source,
    scanners: review.runs.map((r) => ({
      tool: r.tool, outcome: r.outcome, reason_code: r.reasonCode, record_sha256: r.record?.recordSha256 ?? null, target_revision: r.record?.targetRevision ?? null,
      exit_code: r.exitCode, output_validated: r.record?.execution.outputValidated ?? false, image: r.record?.imageDigest ?? null,
      database: r.record?.databaseIdentity !== undefined ? { name: r.record.databaseIdentity.dbName, stale: r.record.databaseIdentity.isStale } : null,
    })),
    scanner_findings: review.findings,
    limitations: review.evaluation.limitations,
    policy_outcome: policyOutcome(review),
    readiness: review.evaluation.readiness,
    toolchain_advisories: review.advisory.summary,
    image: review.image,
    created_at: createdAt,
    release_authorization: STAGE11_RELEASE_INVARIANT,
  });
}

// Non-global, private Symbol: only code holding this reference can register receipts.
export const STAGE11_REGISTRAR_TOKEN: symbol = Symbol("CDAS_STAGE11_REGISTRAR_TOKEN");

export interface Stage11ReceiptRecord { receiptId: string; receiptDigest: string; receipt: Stage11Receipt; review: Stage11Review; registeredAt: string }

export type Stage11ReceiptCode =
  | "UNKNOWN_STAGE11_RECEIPT"
  | "UNSUPPORTED_STAGE11_RECEIPT_SCHEMA"
  | "MALFORMED_STAGE11_RECEIPT"
  | "STAGE11_RECEIPT_INCONSISTENT"
  | "STAGE11_INTEGRITY_COMPROMISED"
  | "STAGE11_DIGEST_MISMATCH"
  | "STAGE11_SOURCE_MISMATCH"
  | "STAGE11_RECEIPT_EXPIRED"
  /** NOT_READY: no Level A source analysis completed (a discovery- or scanner-only review is not a code review). */
  | "STAGE11_NO_SUBSTANTIVE_ANALYSIS"
  /** NOT_READY: an explicitly enabled stricter caller policy rejected it (the evidence itself may be valid). */
  | "STAGE11_POLICY_REJECTED"
  /** NOT_READY: the review's own evidence could not be trusted (source binding, execution records, toolchain). */
  | "STAGE11_EVIDENCE_INVALID"
  | "STAGE11_NOT_READY";

export interface Stage11ValidateOptions {
  /** Required: the source digest the Stage 14 request is bound to. */
  expectedSourceDigest: string;
  clock: Clock;
  /** When given, the receipt's digest must equal it (the digest a candidate recorded). */
  expectedReceiptDigest?: string | undefined;
}

/**
 * ok: a trustworthy, qualified review. `coverage` says whether any analysis was limited (INCOMPLETE: valid review with incomplete
 * coverage, listed in the receipt) — never a reason to refuse.
 */
export type Stage11ValidateResult = { ok: true; record: Stage11ReceiptRecord; coverage: "COMPLETE" | "INCOMPLETE" } | { ok: false; code: Stage11ReceiptCode; reason: string };

const copy = (r: Stage11ReceiptRecord): Stage11ReceiptRecord => JSON.parse(JSON.stringify(r)) as Stage11ReceiptRecord;

export class Stage11ReceiptRegistry {
  private readonly receipts = new Map<string, Stage11ReceiptRecord>();
  constructor(private readonly authorityToken: symbol = STAGE11_REGISTRAR_TOKEN) {}

  register(receipt: Stage11Receipt, review: Stage11Review, authToken: symbol, clock: Clock): string {
    if (authToken !== this.authorityToken) throw new Error("UNAUTHORIZED_RECEIPT_REGISTRATION: the Stage 11 registrar token is required");
    const parsed = Stage11ReceiptSchema.parse(receipt);
    if (parsed.review_sha256 !== review.review_sha256 || parsed.source_digest !== review.source_digest)
      throw new Error("STAGE11_RECEIPT_REVIEW_MISMATCH: the receipt does not describe the review it is registered with");
    const problems = stage11ReceiptConsistencyProblems(parsed, review);
    if (problems.length > 0) throw new Error(`STAGE11_RECEIPT_INCONSISTENT: ${problems.join("; ")}`);
    const receiptDigest = computeStage11ReceiptDigest(parsed);
    this.receipts.set(parsed.receipt_id, { receiptId: parsed.receipt_id, receiptDigest, receipt: parsed, review: JSON.parse(JSON.stringify(review)) as Stage11Review, registeredAt: clock.nowIso() });
    return receiptDigest;
  }

  /** A deep copy: nothing a caller does to the returned object reaches the registered evidence. */
  get(receiptId: string): Stage11ReceiptRecord | undefined {
    const rec = this.receipts.get(receiptId);
    return rec === undefined ? undefined : copy(rec);
  }

  validate(receiptId: string | undefined, o: Stage11ValidateOptions): Stage11ValidateResult {
    if (receiptId === undefined || receiptId === "" || receiptId === "NONE")
      return { ok: false, code: "UNKNOWN_STAGE11_RECEIPT", reason: "a Stage 11 supply-chain review receipt (stage11_receipt_id from cdas_supply_chain_review) is required; it cannot be waived" };
    const rec = this.receipts.get(receiptId);
    if (rec === undefined) return { ok: false, code: "UNKNOWN_STAGE11_RECEIPT", reason: `Stage 11 receipt '${receiptId}' is not in this server's registry (run cdas_supply_chain_review)` };
    const schema = (rec.receipt as { schema?: unknown }).schema;
    if (schema !== STAGE11_RECEIPT_SCHEMA)
      return { ok: false, code: "UNSUPPORTED_STAGE11_RECEIPT_SCHEMA", reason: `Stage 11 receipt '${receiptId}' has schema ${String(schema)}; only ${STAGE11_RECEIPT_SCHEMA} carries the analysis inventory and readiness criteria this check requires${schema === STAGE11_RECEIPT_SCHEMA_V1 ? " (v1 is never read as v2)" : ""}` };
    const parsed = Stage11ReceiptSchema.safeParse(rec.receipt);
    if (!parsed.success) return { ok: false, code: "MALFORMED_STAGE11_RECEIPT", reason: `Stage 11 receipt '${receiptId}' is malformed: ${parsed.error.message}` };
    const digest = computeStage11ReceiptDigest(parsed.data);
    if (digest !== rec.receiptDigest) return { ok: false, code: "STAGE11_INTEGRITY_COMPROMISED", reason: `Stage 11 receipt '${receiptId}' changed after registration` };
    const { review_sha256: reviewHash, ...reviewBody } = rec.review;
    if (computeReviewSha256(reviewBody as Omit<Stage11Review, "review_sha256">) !== reviewHash || reviewHash !== rec.receipt.review_sha256)
      return { ok: false, code: "STAGE11_INTEGRITY_COMPROMISED", reason: `the review behind Stage 11 receipt '${receiptId}' changed after registration` };
    const inconsistent = stage11ReceiptConsistencyProblems(parsed.data, rec.review);
    if (inconsistent.length > 0) return { ok: false, code: "STAGE11_RECEIPT_INCONSISTENT", reason: `Stage 11 receipt '${receiptId}' is internally inconsistent: ${inconsistent.join("; ")}` };
    if (o.expectedReceiptDigest !== undefined && o.expectedReceiptDigest !== digest)
      return { ok: false, code: "STAGE11_DIGEST_MISMATCH", reason: `Stage 11 receipt '${receiptId}' has digest ${digest}, not the recorded ${o.expectedReceiptDigest}` };
    if (rec.receipt.source_digest !== o.expectedSourceDigest)
      return { ok: false, code: "STAGE11_SOURCE_MISMATCH", reason: `Stage 11 receipt '${receiptId}' reviewed source ${rec.receipt.source_digest}, not ${o.expectedSourceDigest}` };
    const age = Date.parse(o.clock.nowIso()) - Date.parse(rec.receipt.created_at);
    if (!(age >= 0) || age > STAGE11_RECEIPT_MAX_AGE_HOURS * 3_600_000)
      return { ok: false, code: "STAGE11_RECEIPT_EXPIRED", reason: `Stage 11 receipt '${receiptId}' was created ${rec.receipt.created_at}; it must be between 0 and ${STAGE11_RECEIPT_MAX_AGE_HOURS}h old` };
    if (rec.receipt.status !== "READY_FOR_REVIEW") {
      const by = rec.receipt.readiness.determined_by;
      const blockers = rec.receipt.readiness.criteria.filter((c) => !c.met).flatMap((c) => c.blockers).slice(0, 5).join("; ");
      // Untrustworthy evidence first: then neither the missing analysis nor the policy result can be relied on.
      const code: Stage11ReceiptCode = by.some((c) => c === "SOURCE_IDENTIFIED" || c === "EVIDENCE_INTEGRITY" || c === "ANALYSIS_INVENTORY_REPORTED") ? "STAGE11_EVIDENCE_INVALID"
        : by.includes("SUBSTANTIVE_SOURCE_ANALYSIS") ? "STAGE11_NO_SUBSTANTIVE_ANALYSIS" : by.includes("CALLER_POLICY") ? "STAGE11_POLICY_REJECTED" : "STAGE11_NOT_READY";
      return { ok: false, code, reason: `Stage 11 receipt '${receiptId}' is ${rec.receipt.status} (${rec.receipt.reason}; criteria not met: ${by.join(", ") || "none recorded"})${blockers ? `: ${blockers}` : ""}` };
    }
    const limited = rec.receipt.gates.some((g) => g.limited) || rec.receipt.analysis_inventory.some((e) => e.status === "NOT_PERFORMED" || e.status === "INCONCLUSIVE") || rec.receipt.unexamined_source.length > 0;
    // The consumer gets a copy of exactly what was just verified; later changes to it (or to anything else) cannot alter the registry.
    return { ok: true, record: copy(rec), coverage: limited ? "INCOMPLETE" : "COMPLETE" };
  }

  clear(): void {
    this.receipts.clear();
  }
}

export const stage11ReceiptRegistry = new Stage11ReceiptRegistry();
