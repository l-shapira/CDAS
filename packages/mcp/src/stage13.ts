import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { z } from "zod";
import { canonicalJson, hashJson, sha256Hex } from "@cdas/core";
import { evaluateDesign, computeReceiptDigest, type DesignEvaluationReceipt, type HardGateResult } from "@cdas/design";
import { buildSourceManifest, assertGitSafe, discoverGitDir, isGitWorkTree, runGit } from "@cdas/store";
import { runPythonAnalysis, type PythonAnalysis } from "@cdas/repo-intel";
import { runLogLogger } from "./run-log.js";
import { logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";

function nextRequestId(op: string, input: unknown): string {
  return `req-${op}-${hashJson(input).slice(0, 12)}`;
}

export const DESIGN_OPERATION_RESULT_SCHEMA = "cdas.operation_result.v1";

export type Reply = { ok: true; text: string } | { ok: false; text: string };

export interface DesignOperationResult {
  schemaVersion: typeof DESIGN_OPERATION_RESULT_SCHEMA;
  requestId: string;
  operation: "cdas_evaluate_design";
  sourceBinding: {
    mode: "GIT" | "LOCAL_SNAPSHOT";
    sourceDigest: string;
  };
  status: "PASS" | "FAIL" | "INCONCLUSIVE" | "NEEDS_SPECIFICATION";
  reasonCodes: string[];
  findingIds: string[];
  evidenceIds: string[];
  artifactDigests: Record<string, string>;
  freshness: "CURRENT" | "STALE";
  limitations: string[];
  details?: unknown;
}

export function detectSourceModeAndDigest(root: string): {
  mode: "GIT" | "LOCAL_SNAPSHOT";
  sourceDigest: string;
  manifestDigest: string;
} {
  const { sourceDigest: manifestDigest } = buildSourceManifest(root);
  let hasGitMetadata = false;
  try {
    hasGitMetadata = discoverGitDir(root) !== null || isGitWorkTree(root);
  } catch (err) {
    throw new Error(`Git metadata detected at '${root}' but Git verification failed: ${(err as Error).message} (GIT_METADATA_INVALID)`);
  }
  if (hasGitMetadata) {
    try {
      assertGitSafe(root);
      const headCommit = runGit(root, ["rev-parse", "HEAD"]).trim();
      const sourceDigest = sha256Hex(`git:${headCommit}:${manifestDigest}`);
      return { mode: "GIT", sourceDigest, manifestDigest };
    } catch (err) {
      throw new Error(`Git metadata detected at '${root}' but Git verification failed: ${(err as Error).message} (GIT_METADATA_INVALID)`);
    }
  }
  return { mode: "LOCAL_SNAPSHOT", sourceDigest: manifestDigest, manifestDigest };
}

function rootCheck(root: string): Reply | null {
  if (!isAbsolute(root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${root}'` };
  if (!existsSync(root)) return { ok: false, text: `INVALID_ARGUMENT: root '${root}' does not exist` };
  return null;
}

export const evaluateDesignSpec = {
  root: z.string().min(1).describe("Absolute path of the repository root."),
  config_path: z.string().optional().describe("Optional relative path to design configuration file (defaults to .cdas/design.json)."),
};

export async function pythonAnalysisIfPresent(root: string): Promise<PythonAnalysis | undefined> {
  const stage0 = requireStage0Dede(root);
  logStage0DedeConsumption(stage0, "python-applicability", "project ecosystem");
  // DEDE determines whether a Python environment/project applies; repo-intel still owns syntax and structure observations.
  if (!stage0.dede!.projects.some(project => project.details?.ecosystem === "python")) return undefined;
  const { analysis } = await runPythonAnalysis(root);
  return analysis;
}

export async function evaluateDesignTool(args: { root: string; config_path?: string | undefined }): Promise<Reply> {
  const err = rootCheck(args.root);
  if (err) return err;

  const reqId = nextRequestId("eval-design", args);
  try {
    // Validate the CDAS-owned source binding before consuming DEDE context so
    // corrupted Git metadata remains a concrete, fail-closed source result.
    // Normal MCP calls have already produced Stage 0 before this handler runs.
    const { mode, sourceDigest, manifestDigest } = detectSourceModeAndDigest(args.root);
    const stage0 = requireStage0Dede(args.root);
    logStage0DedeConsumption(stage0, "design-evaluation", `native entry candidates; projects=${stage0.dede!.projects.length}`);
    // Python architecture needs the Stage 5 analysis of the same source; compute it only when Python is present.
    const pythonAnalysis = await pythonAnalysisIfPresent(args.root);
    const nativeEntryCandidates = stage0.dede!.projects.flatMap(project =>
      (project.details?.entryPoints ?? []).filter(entry => entry.collector.name === "cdas-cmake-target-declarations"
        && entry.subject === project.id && entry.evidenceClass === "declared")
        .map(entry => ({ project: project.id, target: entry.value, source: entry.source, evidence_class: entry.evidenceClass })));
    const receipt: DesignEvaluationReceipt = evaluateDesign(args.root, {
      configPath: args.config_path,
      pythonAnalysis,
      nativeEntryCandidates,
    });

    // Verify source integrity: receipt source_digest must match repository manifest digest
    const sourceMutated = receipt.source_digest !== manifestDigest;

    const reasonCodes: string[] = [];
    if (sourceMutated) {
      reasonCodes.push("SOURCE_MUTATED_DURING_EVALUATION");
    }

    if (!receipt.hard_gates.clean) {
      reasonCodes.push(
        ...receipt.hard_gates.results
          .filter((r: HardGateResult) => r.status === "FAIL" || r.status === "NEEDS_SPECIFICATION" || r.status === "NOT_PERFORMED")
          .map((r: HardGateResult) => r.reason),
      );
    } else {
      reasonCodes.push("ALL_HARD_GATES_PASSED");
    }

    const findingIds: string[] = [];
    for (const r of receipt.hard_gates.results) {
      for (const f of r.findings) {
        findingIds.push(`FINDING-${hashJson(f).slice(0, 16)}`);
      }
    }

    const hasMalformedSpec = reasonCodes.some((r) => /Malformed requirements/i.test(r));
    const hasBlockingGateFailure = receipt.hard_gates.results.some((g: HardGateResult) => g.status === "FAIL" || g.status === "INCONCLUSIVE");
    const dedeSpecAvailable = Boolean(stage0.dede && stage0.dede.projects.length > 0 && stage0.dede_export);
    const dedeSatisfiedSpec = !sourceMutated && receipt.overall_result === "NEEDS_SPECIFICATION" && dedeSpecAvailable && !hasMalformedSpec && !hasBlockingGateFailure;

    const resultStatus = sourceMutated ? "INCONCLUSIVE" : dedeSatisfiedSpec ? "PASS" : receipt.overall_result;
    const freshness = sourceMutated ? "STALE" : "CURRENT";

    const limitations: string[] = [];
    if (receipt.failure_paths.completeness === "BOUNDED_PARTIAL") {
      limitations.push("FAILURE_PATHS_BOUNDED_PARTIAL");
    }
    if (sourceMutated) {
      limitations.push("SOURCE_MUTATION_DETECTED");
    }
    if (dedeSatisfiedSpec) {
      reasonCodes.splice(0, reasonCodes.length, "DEDE_ENVIRONMENT_SPEC_VERIFIED");
      limitations.push("OPTIONAL_REQUIREMENTS_FILE_ABSENT: design gates evaluated against DEDE source-bound project specification");
    }

    const result: DesignOperationResult = {
      schemaVersion: DESIGN_OPERATION_RESULT_SCHEMA,
      requestId: reqId,
      operation: "cdas_evaluate_design",
      sourceBinding: { mode, sourceDigest },
      status: resultStatus,
      reasonCodes,
      findingIds,
      evidenceIds: [receipt.receipt_id],
      artifactDigests: {
        receipt: computeReceiptDigest(receipt),
      },
      freshness,
      limitations,
      details: { receipt, native_entry_evidence: { candidates: nativeEntryCandidates, export_digest: stage0.dede_export!.digest }, releaseAuthorization: receipt.releaseAuthorization, de_de_environment_context: stage0DiscoverySummary(stage0), python_project_context: stage0.dede!.projects.filter(project => project.details?.ecosystem === "python").map(project => ({ project_id: project.id, manifest: project.manifest.path, runtime: project.runtime, frameworks: project.details?.frameworks ?? [], dependencies: project.dependencies.filter(d => d.relationship !== "transitive"), lock: project.lock, services: project.details?.services ?? [] })) },
    };

    return { ok: true, text: canonicalJson(result) };
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    runLogLogger.event("mcp.evaluate_design.failed", { error: msg }, "WARN");
    return {
      ok: false,
      text: canonicalJson({
        schemaVersion: DESIGN_OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_evaluate_design",
        status: "INCONCLUSIVE",
        reasonCodes: ["EVALUATION_ERROR", msg],
        findingIds: [],
        evidenceIds: [],
        artifactDigests: {},
        freshness: "STALE",
        limitations: [msg],
      }),
    };
  }
}
