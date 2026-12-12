import { isAbsolute, join } from "node:path";
import { existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { canonicalJson, systemClock, type Clock, logSwallowed } from "@cdas/core";
import { buildSourceManifest } from "@cdas/store";
import {
  STAGE11_REGISTRAR_TOKEN,
  runStage11Review,
  stage11ReceiptFor,
  stage11ReceiptRegistry,
  type Stage11ReviewDeps,
} from "@cdas/sensors";
import { detectSourceModeAndDigest, type Reply } from "./stage13.js";
import { scratchLocation } from "./sandbox.js";
import { cdasPolicy } from "./inventory.js";
import { DEFAULT_INVENTORY_SCOPE, REPO_INTEL_TOOL } from "@cdas/repo-intel";
import { currentDedeReview, dedePolicyIdentity } from "./dede.js";
import { logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";

/**
 * cdas_supply_chain_review (Stage 11): runs the production review (runStage11Review) against the reviewed tree and registers a
 * source-bound cdas.stage11_receipt.v2 (for a cdas.stage11_review.v2 review) in the in-memory Stage 11 registry. Stage 14 requests and submissions require a READY_FOR_REVIEW
 * receipt for the same source digest, at most 24h old; it cannot be waived. The review runs every registered, applicable analysis
 * (STAGE11_ANALYSIS_REGISTRY): the in-process source analyses (Node dataflow, Python structure, C# Roslyn syntax, C++ structure; no
 * Docker) and the containerized scanners. READY_FOR_REVIEW needs at least one completed, source-bound Level A source analysis;
 * discovery, ESLint/tsc, syntax-only checks and the scanners never substitute. A scanner or analysis that cannot run limits its own
 * conclusions (NOT_PERFORMED / INCONCLUSIVE, listed in receipt.analysis_inventory), never the review; NOT_READY means no substantive
 * source analysis, an integrity failure (source changed, records that disagree or were altered, a compromised toolchain) or an
 * explicit stricter policy (receipt.readiness names the unmet criteria). Executes no repository code: the scanners only read a copy
 * of the tree, offline, in the sandbox. Network: the database updaters (separate container, no repository mounted) and the advisory
 * lookups for CDAS's own pinned tools (docs/CONFIGURATION.md), unless offline is set.
 */
export const supplyChainReviewSpec = {
  root: z.string().min(1).describe("Absolute path of the repository root."),
  offline: z.boolean().optional().describe("Never contact the network. Previous scanner databases and advisory responses are not reused, so vulnerability scans that need a database are reported unavailable."),
  policy: z.strictObject({
    policyMode: z.enum(["DEFAULT_OBSERVATION", "EXPLICIT_POLICY"]).optional(),
    blockingSeverities: z.array(z.string()).optional(),
    requireStackProtection: z.boolean().optional(),
    minScorecardScore: z.number().nullable().optional(),
    blockingWorkflowSeverities: z.array(z.string()).optional(),
    reviewProfile: z.enum(["DEFAULT", "OFFLINE_LIMITED"]).optional().describe(
      "Predefined, versioned review profile (default DEFAULT). DEFAULT: the GitHub-API zizmor audits (impostor-commit, ref-confusion, " +
      "known-vulnerable-actions) belong to the expected coverage when workflows exist, so offline they make Gate E INCONCLUSIVE (CI " +
      "conclusions limited; the review is not blocked). OFFLINE_LIMITED: those audits are optional; they are still reported " +
      "NOT_PERFORMED with their coverage limitation, never as passed."),
    blockOnSecretFindings: z.boolean().optional().describe(
      "Default false: a completed scan with candidate secrets FAILs Gate B and lists them (values redacted) without blocking the review. true: " +
      "any finding blocks readiness as a policy decision (the scan is still reported completed). Cannot relax the fail-closed rules (incomplete " +
      "scan, invalid output, unredacted secret)."),
    requireCompleteDependencyEvidence: z.boolean().optional().describe(
      "Default false: dependency evidence gaps (no lockfile, unparsed lock, unresolved graph, uninventoried manifest) are listed in Gate A " +
      "and the receipt and make dependency-specific conclusions INCONCLUSIVE, but never stop the source review. true: any such gap blocks readiness. " +
      "Gate A dependency evidence only (declaration, lock link, lock parsed by a completed scanner, graph): a vulnerability scanner that did not complete " +
      "or an ecosystem it could not analyze is vulnerability coverage (requireCompleteVulnerabilityCoverage). Reference evidence gaps (submodules, " +
      "project, git, URL and path references, CMake downloads; review.references, receipt.reference_gaps) are non-blocking by default; true blocks only " +
      "on a target expected in the snapshot but absent (REF_TARGET_ABSENT) or a mutable reference (REF_MUTABLE; a lockfile's recorded " +
      "revision is not verified, so it does not excuse one), never merely because a reference is remote or unverified (cdas.stage11_reference_blocking.v1)."),
    requireCompleteVulnerabilityCoverage: z.boolean().optional().describe(
      "Default false: vulnerability-scanner coverage gaps (a vulnerability scanner that did not complete, an ecosystem a scanner parsed but did not " +
      "analyze) are listed in Gate C and the receipt and make vulnerability conclusions incomplete, but never stop the source review. true: any such " +
      "gap blocks readiness as a caller-policy decision; the scanner evidence and its findings are kept unchanged."),
  }).optional().describe("Stage 11 policy (cdas stage11 policy input). Absent: DEFAULT_OBSERVATION with the DEFAULT review profile."),
};
export type SupplyChainReviewArgs = z.infer<z.ZodObject<typeof supplyChainReviewSpec>>;

export interface SupplyChainReviewEnv {
  scratchDir?: string | null | undefined;
  /** Legacy compatibility only; Stage 11 stores no data here and never reuses previous review data. */
  cacheRoot?: string | undefined;
  clock?: Clock | undefined;
  deps?: Partial<Stage11ReviewDeps> | undefined;
}

export async function supplyChainReviewTool(args: SupplyChainReviewArgs, env: SupplyChainReviewEnv = {}): Promise<Reply> {
  if (!isAbsolute(args.root) || !existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an existing absolute path, got '${args.root}'` };
  const clock = env.clock ?? systemClock;
  const { mode, sourceDigest } = detectSourceModeAndDigest(args.root);
  const { manifest } = buildSourceManifest(args.root);
  const files = manifest.entries.flatMap((e) => (e.entryType === "FILE" ? [{ path: e.path, sha256: e.contentDigest }] : []));
  // Stage 11 receives DEDE's source-bound dependency records below. Stage 15
  // no longer creates or reuses CDAS-generated dependency lockfiles.
  const generatedLocks: Record<string, string> = {};
  let environmentDependencies: unknown = { status: "unavailable", reason: "No matching shared environment profile" };
  try {
    const stage0 = requireStage0Dede(args.root);
    logStage0DedeConsumption(stage0, "supply-chain-review", "source-bound dependency declarations and lock provenance");
    const shared = currentDedeReview();
    if (shared?.profile.inventory.binding === stage0.dede!.inventory.binding && shared.policyIdentity === dedePolicyIdentity()) {
      environmentDependencies = { status: "available", provider: "DEDE", sourceDigest: shared.profile.sourceDigest,
        discovery: stage0DiscoverySummary(stage0), limitations: shared.profile.limitations,
        projects: shared.profile.projects.map(project => ({ project: project.id, manifest: project.manifest, lock: project.lock, lockOrigin: project.lock.status === "available" ? "repository" : "absent", dependencies: project.dependencies })),
        overlays: [],
        authority: "Environment dependency discovery only; scanner coverage and review decisions remain CDAS-owned" };
    }
  } catch (e) { logSwallowed("stage11.dede_dependency_export_unavailable", e); /* scanner still runs with the ordinary source inventory */ }
  const stage11Temp = join(scratchLocation(env.scratchDir), "stage11");
  const reviewDataDir = join(stage11Temp, randomUUID());
  try { mkdirSync(stage11Temp, { recursive: true }); mkdirSync(reviewDataDir, { recursive: false }); }
  catch (e) { return { ok: false, text: `STAGE11_TEMP_UNAVAILABLE: could not create a fresh run directory: ${(e as Error).message}` }; }
  let untrackedTopDirs: string[] = [];
  try {
    untrackedTopDirs = readdirSync(args.root, { withFileTypes: true })
      .filter((ent) => ent.isDirectory() && ent.name !== ".git" && !files.some((f) => f.path.startsWith(`${ent.name}/`)))
      .map((ent) => `${ent.name}/`);
  } catch (e) { logSwallowed("stage11.untracked_dir_scan_failed", e); }
  const nonFilePaths = manifest.entries
    .filter((e) => e.entryType !== "FILE")
    .map((e) => e.path)
    .slice(0, 500);
  let review: Awaited<ReturnType<typeof runStage11Review>>;
  try {
    review = await runStage11Review({
      root: args.root, files, sourceDigest, currentSourceDigest: () => detectSourceModeAndDigest(args.root).sourceDigest,
      scratchParent: join(stage11Temp, "workspaces"), cacheRoot: reviewDataDir, clock, policy: args.policy, offline: args.offline, deps: env.deps, generatedLocks,
      inventoryOptions: { scope: { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...untrackedTopDirs, ...nonFilePaths], tools: [REPO_INTEL_TOOL] }, policy: cdasPolicy() },
    });
  } finally {
    try {
      rmSync(reviewDataDir, { recursive: true, force: true });
      if (existsSync(reviewDataDir)) throw new Error("Stage 11 run data remains after cleanup");
    } catch (e) { logSwallowed("stage11.run_data_cleanup_failed", e, { run_data_dir: reviewDataDir }, "ERROR"); }
  }
  const receipt = stage11ReceiptFor(review, mode, clock);
  const receiptDigest = stage11ReceiptRegistry.register(receipt, review, STAGE11_REGISTRAR_TOKEN, clock);
  const { started_at: _sa, completed_at: _ca, ...reviewDeterministic } = review;
  const deterministicReview = {
    ...reviewDeterministic,
    advisory: { ...review.advisory, checkedAt: undefined },
    runs: review.runs.map((r) => {
      if (!r.record) return r;
      const { targetRepository: _tr, execution, ...recRest } = r.record;
      const { startedAt: _st, completedAt: _ct, durationMs: _dur, ...execDet } = execution;
      return {
        ...r,
        record: {
          ...recRest,
          execution: execDet,
        },
      };
    }),
  };
  const sanitizedReview = JSON.parse(JSON.stringify(deterministicReview));
  return {
    ok: true,
    text: canonicalJson({
      schemaVersion: "cdas.operation_result.v1", operation: "cdas_supply_chain_review", status: receipt.status, reason: receipt.reason,
      stage11_receipt_id: receipt.receipt_id, stage11_receipt_digest: receiptDigest, receipt, review: sanitizedReview,
      environment_dependencies: environmentDependencies,
      evidence_collection: { status: receipt.status, analyses: receipt.analysis_inventory.length,
        completed: receipt.analysis_inventory.filter(analysis => analysis.completed).length, uncovered_files: receipt.unexamined_source.length },
      release_disposition: { status: "SIGNED_DECISION_REQUIRED", stage: "Stage 14", evidence_receipt_ready: receipt.status === "READY_FOR_REVIEW" },
      next: receipt.status === "READY_FOR_REVIEW"
        ? "Pass stage11_receipt_id to cdas_request_human_decision within 24h; any change to the source invalidates it. READY_FOR_REVIEW is a qualified code review, not proof that the code is safe: see receipt.analysis_inventory, receipt.unexamined_source and receipt.limitations for what was not examined. This is not release authorization."
        : "NOT_READY: receipt.readiness names the unmet criteria (no completed Level A source analysis, source not identified, evidence integrity, analysis inventory, or caller policy); validated results are still reported. Stage 14 will refuse this receipt. Resolve the blockers in review.evaluation and run cdas_supply_chain_review again.",
    }),
  };
}
