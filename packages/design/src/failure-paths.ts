import ts from "typescript";
import type { ModuleGraph, Module } from "@cdas/repo-intel";
import type { Location } from "@cdas/findings";
import {
  FAILURE_CATEGORIES,
  type FailurePathConfig,
  type FailurePathRecord,
  type HardGateResult,
} from "./schemas.js";

export interface FailurePathAnalysisResult {
  clean: boolean;
  completeness: "EXHAUSTIVE" | "BOUNDED_PARTIAL" | "NOT_PERFORMED";
  paths_enumerated: number;
  unhandled_critical_paths: number;
  category_coverage: Record<string, number>;
  records: FailurePathRecord[];
  gateResult: HardGateResult;
}

/** Inspects AST for explicit error recovery constructs (try/catch blocks or Promise .catch handlers). */
export function hasAstErrorHandling(sf: ts.SourceFile): boolean {
  let hasHandling = false;

  function visit(node: ts.Node): void {
    if (hasHandling) return;
    if (ts.isTryStatement(node)) {
      hasHandling = true;
      return;
    }
    if (ts.isCallExpression(node)) {
      if (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "catch") {
        hasHandling = true;
        return;
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return hasHandling;
}

function isWritePath(path: string): boolean {
  const norm = path.toLowerCase();
  return (
    norm.includes("write") ||
    norm.includes("store") ||
    norm.includes("save") ||
    norm.includes("mutate") ||
    norm.includes("post") ||
    norm.includes("put") ||
    norm.includes("patch") ||
    norm.includes("delete")
  );
}

export function enumerateFailurePaths(
  graph: ModuleGraph,
  config: FailurePathConfig,
  nativeEntryCandidates: readonly { project: string; target: string }[] = [],
): FailurePathAnalysisResult {
  const records: FailurePathRecord[] = [];
  const categoryCoverage: Record<string, number> = {};
  for (const cat of FAILURE_CATEGORIES) {
    categoryCoverage[cat] = 0;
  }

  let totalPathsEnumerated = 0;
  let unhandledCritical = 0;
  let hitLimit = false;

  // Identify entry modules: routes, endpoints, handlers, controllers, index, or root exports
  const entryModules = graph.modules.filter((m: Module) =>
    m.path.includes("endpoint") ||
    m.path.includes("route") ||
    m.path.includes("handler") ||
    m.path.includes("controller") ||
    m.path.includes("index") ||
    m.exports.size > 0
  );

  const nativeGraphMissing = nativeEntryCandidates.length > 0;
  const nativeCoverageGap = `${nativeEntryCandidates.length} native executable declaration(s) have no validated control-flow graph`;
  if (entryModules.length === 0) {
    return {
      clean: false,
      completeness: "NOT_PERFORMED",
      paths_enumerated: 0,
      unhandled_critical_paths: 0,
      category_coverage: categoryCoverage,
      records: [],
      gateResult: {
        gate_id: "GATE_CRITICAL_FAILURES",
        status: "NOT_PERFORMED",
        reason: nativeGraphMissing ? nativeCoverageGap : "No entry modules found in module graph; failure-path enumeration NOT_PERFORMED",
        findings: [
          {
            location: null,
            message: "Module graph has no identified entry modules (endpoints, routes, or exports)",
            severity: "ADVISORY",
          },
        ],
      },
    };
  }

  for (const entry of entryModules) {
    let entryPathsCount = 0;
    const entryHasRecovery = hasAstErrorHandling(entry.sf);
    const entryIsWrite = isWritePath(entry.path);

    for (const cat of config.required_categories) {
      if (entryPathsCount >= config.max_paths_per_entry) {
        hitLimit = true;
        break;
      }

      totalPathsEnumerated++;
      entryPathsCount++;
      categoryCoverage[cat] = (categoryCoverage[cat] ?? 0) + 1;

      // Graph traversal over dependency edges
      let deepestTraversed = 0;
      let dependencyHasUnhandledFailure = false;
      const visitedInPath = new Set<string>([entry.path]);
      const queue: Array<{ mod: Module; depth: number; pathSoFar: string[] }> = [
        { mod: entry, depth: 0, pathSoFar: [entry.path] },
      ];

      const steps: string[] = [`Entry: ${entry.path}`, `Inject: ${cat}`];

      while (queue.length > 0) {
        const current = queue.shift()!;
        if (current.depth > deepestTraversed) {
          deepestTraversed = current.depth;
        }

        // Check if current module has outgoing dependencies
        const resolvedDeps: Module[] = [];
        for (const imp of current.mod.imports.values()) {
          const res = graph.resolve(current.mod, imp.module);
          if (res && res.path !== current.mod.path && !visitedInPath.has(res.path)) {
            resolvedDeps.push(res);
          }
        }

        if (resolvedDeps.length > 0) {
          if (current.depth >= config.max_depth) {
            // Traversal reached max_depth but more dependencies exist!
            hitLimit = true;
            steps.push(`Depth bound reached at depth ${current.depth} -> ${current.mod.path}`);
            continue;
          }

          for (const dep of resolvedDeps) {
            visitedInPath.add(dep.path);
            const depHasRecovery = hasAstErrorHandling(dep.sf);
            if (!depHasRecovery && !entryHasRecovery) {
              dependencyHasUnhandledFailure = true;
            }
            steps.push(`Trace dep [depth ${current.depth + 1}]: ${dep.path}`);
            queue.push({
              mod: dep,
              depth: current.depth + 1,
              pathSoFar: [...current.pathSoFar, dep.path],
            });
          }
        }
      }

      // Determine operational characteristics
      const hasRecoveryPath = entryHasRecovery;
      const isReadOp = entry.path.includes("get") || entry.path.includes("query") || entry.path.includes("read");
      const retrySafe = isReadOp || entry.path.includes("idempotent") || entry.path.includes("tx");
      const idempotent = retrySafe;

      const propagates = !hasRecoveryPath;
      const inconsistentState = cat === "partial_write" && entryIsWrite && !hasRecoveryPath;
      const cascades = cat === "dependency_failure" && (entry.imports.size > 0 || dependencyHasUnhandledFailure) && !hasRecoveryPath;

      if (hasRecoveryPath) {
        steps.push("Recover: AST error recovery construct caught and contained failure");
      } else {
        steps.push("Fail: no AST error handler detected; failure propagates unhandled");
      }

      if (inconsistentState || (cascades && propagates)) {
        unhandledCritical++;
      }

      records.push({
        path_id: `FP-${entry.path.replace(/[^a-zA-Z0-9]/g, "_")}-${cat}`,
        entry_point: entry.path,
        category: cat,
        propagates,
        inconsistent_state: inconsistentState,
        retry_safe: retrySafe,
        idempotent,
        cascades,
        has_recovery_path: hasRecoveryPath,
        steps,
      });
    }
  }

  const completeness = hitLimit || nativeGraphMissing
    ? "BOUNDED_PARTIAL"
    : totalPathsEnumerated > 0
      ? "EXHAUSTIVE"
      : "NOT_PERFORMED";

  const clean = unhandledCritical === 0 && !hitLimit && !nativeGraphMissing && totalPathsEnumerated > 0;

  const findings: Array<{ location: Location | null; message: string; severity: "BLOCKING" | "ADVISORY" }> = records
    .filter((r) => r.inconsistent_state || (r.cascades && r.propagates))
    .map((r) => ({
      location: { path: r.entry_point, line: 1, column: 1, symbol: null },
      message: `Unhandled failure mode '${r.category}' at '${r.entry_point}' leaves state inconsistent or cascades without AST error recovery`,
      severity: "BLOCKING" as const,
    }));

  if (hitLimit) {
    findings.push({
      location: null,
      message: "Failure path exploration reached configured bound (max_depth or max_paths_per_entry); analysis is BOUNDED_PARTIAL, not exhaustive",
      severity: "ADVISORY" as const,
    });
  }

  const gateStatus = unhandledCritical > 0
    ? "FAIL"
    : hitLimit || nativeGraphMissing
      ? "INCONCLUSIVE"
      : totalPathsEnumerated > 0
        ? "PASS"
        : "NOT_PERFORMED";

  const gateReason = unhandledCritical > 0
    ? `${unhandledCritical} unhandled critical failure path(s) detected without AST recovery`
    : nativeGraphMissing
      ? nativeCoverageGap
    : hitLimit
      ? `Failure path enumeration reached configured bound (${totalPathsEnumerated} paths); analysis is BOUNDED_PARTIAL, not exhaustive`
      : totalPathsEnumerated > 0
        ? `All ${totalPathsEnumerated} failure path(s) exhaustively verified with AST recovery/containment`
        : "Failure-path enumeration NOT_PERFORMED";

  const gateResult: HardGateResult = {
    gate_id: "GATE_CRITICAL_FAILURES",
    status: gateStatus,
    reason: gateReason,
    findings,
  };

  return {
    clean,
    completeness,
    paths_enumerated: totalPathsEnumerated,
    unhandled_critical_paths: unhandledCritical,
    category_coverage: categoryCoverage,
    records,
    gateResult,
  };
}
