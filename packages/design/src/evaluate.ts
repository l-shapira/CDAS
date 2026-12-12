import { existsSync, lstatSync, realpathSync, readFileSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import { hashJson, systemClock, type Clock, logSwallowed, readJsonBounded, readTextBounded } from "@cdas/core";
import { buildSourceManifest } from "@cdas/store";
import { runInventory, type InventoryCapture, type RunInventoryOptions, type ModuleGraph, type PythonAnalysis } from "@cdas/repo-intel";
import { evaluatePythonArchitecture } from "./python-architecture.js";
import type { RequirementsFile } from "@cdas/requirements";
import {
  DESIGN_CONFIG_SCHEMA,
  DESIGN_EVALUATION_RECEIPT_SCHEMA,
  DESIGN_TOOL_ID,
  STAGE_14_RELEASE_GATE_INVARIANT,
  DesignConfigSchema,
  DesignEvaluationReceiptSchema,
  type DesignConfig,
  type DesignEvaluationReceipt,
  type HardGateResult,
} from "./schemas.js";
import { evaluateArchitectureConstraints } from "./constraints.js";
import { computeStructuralMetrics } from "./metrics.js";
import { extractCodebaseFacts, evaluateComplexityBudgets } from "./budget.js";
import { enumerateFailurePaths } from "./failure-paths.js";
import { computeAttackSurfaceComplexity } from "./attack-surface.js";
import { reconcileExpectedOutcomes } from "./outcomes.js";
import { computeArchitectureFitness } from "./fitness.js";
import { compareDesignAlternatives } from "./alternatives.js";
import { evaluateDesignHardGates } from "./gates.js";

export const DEFAULT_DESIGN_CONFIG: DesignConfig = {
  schema: DESIGN_CONFIG_SCHEMA,
  version: 1,
  architecture_constraints: [],
  complexity_budgets: [],
  failure_path_config: {
    max_depth: 10,
    max_paths_per_entry: 100,
    required_categories: [
      "timeout",
      "null_missing_data",
      "malformed_input",
      "dependency_failure",
      "partial_write",
      "duplicate_request",
      "retry",
      "concurrency",
      "stale_data",
      "network_partition",
      "resource_exhaustion",
      "process_restart",
    ],
  },
  fitness_weights: {
    correctness: 0.25,
    security: 0.20,
    reliability: 0.15,
    changeability: 0.15,
    complexity: 0.10,
    performance: 0.10,
    consistency: 0.05,
  },
  min_fitness_threshold: null,
  alternatives: [],
};

export interface EvaluateDesignOptions {
  configPath?: string | undefined;
  clock?: Clock | undefined;
  inventoryOpts?: RunInventoryOptions | undefined;
  observedOutcomes?: Set<string> | string[] | undefined;
  verifiedEndpoints?: Set<string> | string[] | undefined;
  evidencePath?: string | undefined;
  /** Stage 5 Python analysis of the SAME source. When Python is present and this is absent the Python gate is NOT_PERFORMED. */
  pythonAnalysis?: PythonAnalysis | undefined;
  nativeEntryCandidates?: readonly { project: string; target: string }[] | undefined;
}

/** Validates that a path is strictly confined within root and checks intermediate path segments for symlinks. */
export function assertSafeConfigPath(root: string, relPath: string): string {
  // Absolute on any platform: POSIX absolute, a Windows drive ("C:\" or "C:/") or a UNC path ("\\server"). On Linux isAbsolute() alone does not see the last two.
  if (isAbsolute(relPath) || /^[A-Za-z]:[\\/]/.test(relPath) || relPath.startsWith("\\\\")) {
    throw new Error(`config_path must be relative to repository root, got absolute path: '${relPath}'`);
  }
  // A backslash separates folders on Windows but is an ordinary file-name character on Linux, so "..\..\evil.json" meant different things on each. It is refused everywhere; use '/'.
  if (relPath.includes("\\")) {
    throw new Error(`Path traversal denied: config_path '${relPath}' contains a backslash; use '/' as the separator`);
  }

  const canonicalRoot = realpathSync(root);
  const resolved = resolve(canonicalRoot, relPath);

  if (!resolved.startsWith(canonicalRoot + sep) && resolved !== canonicalRoot) {
    throw new Error(`Path traversal denied: config_path '${relPath}' escapes repository root '${root}'`);
  }

  // Check intermediate directory components for symlinks
  let current = canonicalRoot;
  const relSegments = relPath.split(/[/\\]/).filter((s) => s !== "" && s !== ".");
  for (const seg of relSegments) {
    current = join(current, seg);
    if (existsSync(current)) {
      const st = lstatSync(current);
      if (st.isSymbolicLink()) {
        throw new Error(`Design config path component cannot be a symbolic link: '${seg}' in '${relPath}'`);
      }
    }
  }

  return resolved;
}

export function loadDesignConfig(root: string, configPath?: string): DesignConfig {
  const rel = configPath ?? ".cdas/design.json";
  const abs = assertSafeConfigPath(root, rel);

  if (!existsSync(abs)) {
    return DEFAULT_DESIGN_CONFIG;
  }

  const st = lstatSync(abs);
  if (st.isSymbolicLink()) {
    throw new Error(`Design config cannot be a symbolic link: ${rel}`);
  }
  if (st.size > 256 * 1024) {
    throw new Error(`Design config exceeds 256 KiB size limit: ${st.size} bytes`);
  }

  const raw = readFileSync(abs, "utf-8");
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch (e) {
    logSwallowed("evaluate.design_config_not_json", e, { file: abs }, "ERROR");
    throw new Error(`Design config ${abs} is not valid JSON (${(e as Error).message}). Fix the JSON syntax in that file and run the evaluation again.`);
  }
  return DesignConfigSchema.parse(parsed);
}

function countTrustBoundaryCrossingsAndUnresolvedFlows(graph: ModuleGraph): {
  crossings: number;
  unresolved: number;
} {
  let crossings = 0;
  let unresolved = 0;

  for (const m of graph.modules) {
    const srcPackage = m.path.split("/")[0] ?? "";

    for (const imp of m.imports.values()) {
      const resolved = graph.resolve(m, imp.module);
      if (resolved === undefined) {
        unresolved++;
      } else if (resolved !== null) {
        const targetPackage = resolved.path.split("/")[0] ?? "";
        if (srcPackage !== targetPackage && srcPackage !== "" && targetPackage !== "") {
          crossings++;
        }
      }
    }
  }

  return { crossings, unresolved };
}

export function evaluateDesign(
  root: string,
  opts: EvaluateDesignOptions = {},
): DesignEvaluationReceipt {
  const clock = opts.clock ?? systemClock;

  // 1. Source binding & digest
  const { sourceDigest } = buildSourceManifest(root);

  // 2. Load configuration with strict root confinement
  const config = loadDesignConfig(root, opts.configPath);

  // 3. Run Inventory to acquire ModuleGraph and endpoint inventory
  let cap: InventoryCapture | null = null;
  const { inventory } = runInventory(root, opts.inventoryOpts ?? {}, (c) => {
    cap = c;
  });

  if (!cap) {
    throw new Error("Repository inventory failed to produce AST capture");
  }
  const graph = (cap as InventoryCapture).graph;

  // 4. Compute structural metrics (with Tarjan cycle handling)
  const structuralMetrics = computeStructuralMetrics(graph);

  // 5. Evaluate architecture constraints (both ALLOWED and FORBIDDEN)
  const { violations, gateResult: archGateResult } = evaluateArchitectureConstraints(
    graph,
    config.architecture_constraints,
  );

  // 6. Evaluate complexity budgets (both PER_REPOSITORY and PER_COMPONENT scopes)
  const codebaseFacts = extractCodebaseFacts(graph);
  const { evaluations: budgetEvals, gateResult: budgetGateResult } = evaluateComplexityBudgets(
    codebaseFacts,
    config.complexity_budgets,
  );

  // 7. Enumerate failure paths with AST-level control-flow evidence and depth enforcement
  const failurePathResult = enumerateFailurePaths(graph, config.failure_path_config, opts.nativeEntryCandidates);

  // 8. Reconcile evidence & expected outcomes
  const observedOutcomes = new Set<string>(
    Array.isArray(opts.observedOutcomes) ? opts.observedOutcomes : opts.observedOutcomes ?? [],
  );
  const verifiedEndpoints = new Set<string>(
    Array.isArray(opts.verifiedEndpoints) ? opts.verifiedEndpoints : opts.verifiedEndpoints ?? [],
  );

  // Check evidence files if not passed directly
  const evidenceFile = opts.evidencePath ?? join(root, ".cdas", "evidence.json");
  if (existsSync(evidenceFile)) {
    try {
      const rawEv = readJsonBounded(evidenceFile);
      if (Array.isArray(rawEv.verified_outcomes)) {
        for (const id of rawEv.verified_outcomes) observedOutcomes.add(id);
      }
      if (Array.isArray(rawEv.verified_endpoints)) {
        for (const ep of rawEv.verified_endpoints) verifiedEndpoints.add(ep);
      }
    } catch (e) { logSwallowed("evaluate.graph_failed", e, {}, "INFO");
      // Evidence parse failure
    }
  }

  // Load requirements file, distinguishing absent from malformed
  let reqFile: RequirementsFile | null = null;
  let reqMalformedError: string | null = null;
  const reqAbs = join(root, ".cdas", "requirements.json");
  const rootReqAbs = join(root, "requirements.json");

  const targetReqFile = existsSync(reqAbs) ? reqAbs : existsSync(rootReqAbs) ? rootReqAbs : null;
  if (targetReqFile) {
    try {
      const raw = readTextBounded(targetReqFile, 16 * 1024 * 1024);
      reqFile = JSON.parse(raw);
    } catch (err) { logSwallowed("evaluate.graph_failed_2", err, {}, "INFO");
      reqMalformedError = (err as Error).message;
    }
  }

  const outcomeResult = reconcileExpectedOutcomes(reqFile, observedOutcomes, {
    malformedError: reqMalformedError,
  });

  // 9. Compute attack surface complexity with observed trust boundary crossings and unresolved flows
  const { crossings: trustBoundaryCrossings, unresolved: unresolvedFlows } =
    countTrustBoundaryCrossingsAndUnresolvedFlows(graph);
  const attackSurface = computeAttackSurfaceComplexity(
    inventory,
    trustBoundaryCrossings,
    unresolvedFlows,
    verifiedEndpoints,
  );

  // 10. Initial Hard Gates evaluation with explicit evidence binding (Item 2 of 13harden.txt)
  const configDigest = hashJson(config);
  const rawGateList: HardGateResult[] = [
    archGateResult,
    budgetGateResult,
    failurePathResult.gateResult,
    outcomeResult.gateResult,
  ];

  // Python source is inventoried today, but its modules are not part of the Stage 13 graph.
  // Keep that missing architecture evidence visible in the mandatory gate set so an otherwise
  // clean Node graph cannot produce a clean design receipt for a mixed/Python repository.
  const pythonAnalysis = inventory.analyses.find((a) => a.analysis_id === "python.source-analysis");
  if (pythonAnalysis !== undefined && opts.pythonAnalysis !== undefined) {
    // The caller supplied the Stage 5 Python analysis for this same source: evaluate the Python module/import architecture for real.
    rawGateList.push(evaluatePythonArchitecture(opts.pythonAnalysis, pythonAnalysis.units, config.architecture_constraints));
  } else if (pythonAnalysis !== undefined) {
    rawGateList.push({
      gate_id: "GATE_PYTHON_ARCHITECTURE_COVERAGE",
      status: "NOT_PERFORMED",
      reason: "Python source is present but Python architecture, entry-point, import and flow analysis is NOT_PERFORMED; architecture fitness is incomplete",
      findings: pythonAnalysis.units.map((unit) => ({
        location: null,
        message: `Python architecture analysis NOT_PERFORMED for ${unit}`,
        severity: "BLOCKING",
      })),
    });
  }

  const gateList: HardGateResult[] = rawGateList.map((g) => ({
    ...g,
    target_id: "DESIGN-A-PROPOSED",
    source_digest: sourceDigest,
    config_digest: configDigest,
    evaluator_identity: DESIGN_TOOL_ID,
  }));

  let hardGates = evaluateDesignHardGates(gateList);

  // 11. Compute Weighted Architecture Fitness
  const fitnessScores = computeArchitectureFitness(
    config.fitness_weights,
    structuralMetrics,
    attackSurface,
    failurePathResult,
    outcomeResult,
    violations.length > 0,
  );

  // 12. Evaluate min_fitness_threshold if configured
  if (config.min_fitness_threshold !== null) {
    const minPass = fitnessScores.weighted_total >= config.min_fitness_threshold;
    const minFitnessGate: HardGateResult = {
      gate_id: "GATE_MIN_FITNESS",
      target_id: "DESIGN-A-PROPOSED",
      source_digest: sourceDigest,
      config_digest: configDigest,
      evaluator_identity: DESIGN_TOOL_ID,
      status: minPass ? "PASS" : "FAIL",
      reason: minPass
        ? `Weighted fitness total ${fitnessScores.weighted_total.toFixed(2)} meets configured minimum threshold ${config.min_fitness_threshold}`
        : `Weighted fitness total ${fitnessScores.weighted_total.toFixed(2)} is below configured minimum threshold ${config.min_fitness_threshold}`,
      findings: minPass
        ? []
        : [
            {
              location: null,
              message: `Weighted fitness score ${fitnessScores.weighted_total.toFixed(2)} failed to reach threshold ${config.min_fitness_threshold}`,
              severity: "BLOCKING",
            },
          ],
    };
    gateList.push(minFitnessGate);
    hardGates = evaluateDesignHardGates(gateList);
  }

  // 13. Compare Alternatives with strict hard-gate evaluation and evidence resolution
  const altComparison = compareDesignAlternatives(
    fitnessScores,
    hardGates.clean,
    config.alternatives,
    config.fitness_weights,
    {
      sourceDigest,
      configDigest,
    },
  );

  // 14. Derived receipt identity binding full evaluation inputs
  const evaluationInputDigest = hashJson({
    sourceDigest,
    config,
    hardGateResults: hardGates.results,
    fitnessScores,
    rawMetricsOverall: structuralMetrics.overall,
    budgetEvals,
    failurePaths: {
      clean: failurePathResult.clean,
      completeness: failurePathResult.completeness,
      paths_enumerated: failurePathResult.paths_enumerated,
      unhandled_critical_paths: failurePathResult.unhandled_critical_paths,
    },
    altComparison: {
      status: altComparison.status,
      selected_alternative: altComparison.selected_alternative,
    },
  });

  const receiptBody = {
    schema: DESIGN_EVALUATION_RECEIPT_SCHEMA,
    receipt_id: `REC-DES-${evaluationInputDigest.slice(0, 16)}`,
    created_at: clock.nowIso(),
    source_digest: sourceDigest,
    tool: DESIGN_TOOL_ID,
    hard_gates: {
      clean: hardGates.clean,
      results: hardGates.results,
    },
    raw_metrics: {
      modules: structuralMetrics.modules,
      overall: {
        total_modules: structuralMetrics.overall.total_modules,
        avg_instability: structuralMetrics.overall.avg_instability,
        max_cyclomatic_complexity: structuralMetrics.overall.max_cyclomatic_complexity,
        avg_change_amplification: structuralMetrics.overall.avg_change_amplification,
        dependency_depth: structuralMetrics.overall.dependency_depth,
        attack_surface: attackSurface,
      },
    },
    complexity_budgets: {
      clean: budgetEvals.every((e) => e.status === "PASS" || e.severity === "ADVISORY"),
      evaluations: budgetEvals,
    },
    failure_paths: {
      clean: failurePathResult.clean,
      completeness: failurePathResult.completeness,
      paths_enumerated: failurePathResult.paths_enumerated,
      unhandled_critical_paths: failurePathResult.unhandled_critical_paths,
      category_coverage: failurePathResult.category_coverage,
    },
    alternatives_comparison: altComparison,
    fitness: {
      scores: fitnessScores,
      status: hardGates.clean ? ("PASS" as const) : ("FAIL" as const),
    },
    overall_result: hardGates.overallStatus,
    releaseAuthorization: STAGE_14_RELEASE_GATE_INVARIANT,
  };

  return DesignEvaluationReceiptSchema.parse(receiptBody);
}
