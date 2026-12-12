import ts from "typescript";
import type { ModuleGraph } from "@cdas/repo-intel";
import type { ModuleMetric } from "./schemas.js";

/** Counts cyclomatic decision points in a TypeScript AST subtree. */
export function countCyclomaticComplexity(rootNode: ts.Node): number {
  let complexity = 1;

  function visit(node: ts.Node): void {
    switch (node.kind) {
      case ts.SyntaxKind.IfStatement:
      case ts.SyntaxKind.ForStatement:
      case ts.SyntaxKind.ForInStatement:
      case ts.SyntaxKind.ForOfStatement:
      case ts.SyntaxKind.WhileStatement:
      case ts.SyntaxKind.DoStatement:
      case ts.SyntaxKind.CaseClause:
      case ts.SyntaxKind.CatchClause:
      case ts.SyntaxKind.ConditionalExpression:
        complexity++;
        break;
      case ts.SyntaxKind.BinaryExpression: {
        const binExpr = node as ts.BinaryExpression;
        const op = binExpr.operatorToken.kind;
        if (
          op === ts.SyntaxKind.AmpersandAmpersandToken ||
          op === ts.SyntaxKind.BarBarToken ||
          op === ts.SyntaxKind.QuestionQuestionToken
        ) {
          complexity++;
        }
        break;
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(rootNode);
  return complexity;
}

/** Tarjan's Strongly Connected Components algorithm for deterministic cycle detection. */
export function findStronglyConnectedComponents(
  nodes: string[],
  outgoing: Map<string, Set<string>>,
): string[][] {
  let index = 0;
  const indices = new Map<string, number>();
  const lowlinks = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccs: string[][] = [];

  function strongConnect(v: string) {
    indices.set(v, index);
    lowlinks.set(v, index);
    index++;
    stack.push(v);
    onStack.add(v);

    const neighbors = outgoing.get(v) ?? new Set();
    for (const w of neighbors) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlinks.set(v, Math.min(lowlinks.get(v)!, lowlinks.get(w)!));
      } else if (onStack.has(w)) {
        lowlinks.set(v, Math.min(lowlinks.get(v)!, indices.get(w)!));
      }
    }

    if (lowlinks.get(v) === indices.get(v)) {
      const scc: string[] = [];
      let w: string;
      do {
        w = stack.pop()!;
        onStack.delete(w);
        scc.push(w);
      } while (w !== v);
      sccs.push(scc);
    }
  }

  for (const node of nodes) {
    if (!indices.has(node)) {
      strongConnect(node);
    }
  }

  return sccs;
}

export interface MetricComputationResult {
  modules: ModuleMetric[];
  overall: {
    total_modules: number;
    avg_instability: number;
    max_cyclomatic_complexity: number;
    avg_change_amplification: number;
    dependency_depth: number;
    has_cycles: boolean;
    cycles: string[][];
  };
}

export function computeStructuralMetrics(graph: ModuleGraph): MetricComputationResult {
  const outgoing = new Map<string, Set<string>>();
  const incoming = new Map<string, Set<string>>();

  for (const m of graph.modules) {
    outgoing.set(m.path, new Set());
    if (!incoming.has(m.path)) incoming.set(m.path, new Set());
  }

  for (const m of graph.modules) {
    const outs = outgoing.get(m.path)!;
    for (const imp of m.imports.values()) {
      const resolved = graph.resolve(m, imp.module);
      if (resolved && resolved.path !== m.path) {
        outs.add(resolved.path);
        const ins = incoming.get(resolved.path) ?? new Set();
        ins.add(m.path);
        incoming.set(resolved.path, ins);
      }
    }
  }

  // Change Amplification: BFS over reverse dependencies (incoming edges)
  const changeAmplification = new Map<string, number>();
  for (const m of graph.modules) {
    const visited = new Set<string>();
    const queue: string[] = [m.path];
    while (queue.length > 0) {
      const curr = queue.shift()!;
      const dependents = incoming.get(curr);
      if (dependents) {
        for (const dep of dependents) {
          if (!visited.has(dep) && dep !== m.path) {
            visited.add(dep);
            queue.push(dep);
          }
        }
      }
    }
    changeAmplification.set(m.path, visited.size);
  }

  // Detect Strongly Connected Components / Cycles
  const modulePaths = graph.modules.map((m) => m.path);
  const allSccs = findStronglyConnectedComponents(modulePaths, outgoing);
  const cycles = allSccs.filter((scc) => {
    if (scc.length > 1) return true;
    const single = scc[0]!;
    return outgoing.get(single)?.has(single) ?? false;
  });
  const hasCycles = cycles.length > 0;

  // Build condensed DAG of SCCs to compute depth reliably in cyclic or acyclic graphs
  const nodeToSccId = new Map<string, number>();
  allSccs.forEach((scc, id) => {
    for (const p of scc) {
      nodeToSccId.set(p, id);
    }
  });

  const sccOutgoing = new Map<number, Set<number>>();
  allSccs.forEach((_, id) => sccOutgoing.set(id, new Set()));

  for (const [src, targets] of outgoing.entries()) {
    const srcScc = nodeToSccId.get(src)!;
    for (const tgt of targets) {
      const tgtScc = nodeToSccId.get(tgt)!;
      if (srcScc !== tgtScc) {
        sccOutgoing.get(srcScc)!.add(tgtScc);
      }
    }
  }

  // Longest path in condensed DAG
  const sccDepthMemo = new Map<number, number>();
  function getSccDepth(sccId: number): number {
    if (sccDepthMemo.has(sccId)) return sccDepthMemo.get(sccId)!;
    let maxChildDepth = 0;
    const children = sccOutgoing.get(sccId) ?? new Set();
    for (const childId of children) {
      const d = getSccDepth(childId);
      if (d > maxChildDepth) {
        maxChildDepth = d;
      }
    }
    const result = (children.size > 0 ? 1 : 0) + maxChildDepth;
    sccDepthMemo.set(sccId, result);
    return result;
  }

  let maxDepth = 0;
  for (let sccId = 0; sccId < allSccs.length; sccId++) {
    const d = getSccDepth(sccId);
    if (d > maxDepth) {
      maxDepth = d;
    }
  }

  const moduleMetrics: ModuleMetric[] = [];
  let totalInstability = 0;
  let maxComplexity = 0;
  let totalChangeAmp = 0;

  for (const m of graph.modules) {
    const ca = incoming.get(m.path)?.size ?? 0;
    const ce = outgoing.get(m.path)?.size ?? 0;
    const instability = ca + ce === 0 ? 0 : Number((ce / (ca + ce)).toFixed(4));
    const cyclomatic = countCyclomaticComplexity(m.sf);
    const amp = changeAmplification.get(m.path) ?? 0;
    const ifaceSize = m.exports.size;

    totalInstability += instability;
    totalChangeAmp += amp;
    if (cyclomatic > maxComplexity) maxComplexity = cyclomatic;

    moduleMetrics.push({
      path: m.path,
      ca,
      ce,
      instability,
      cyclomatic_complexity: cyclomatic,
      change_amplification: amp,
      interface_size: ifaceSize,
    });
  }

  const totalMods = graph.modules.length;
  const avgInstability = totalMods > 0 ? Number((totalInstability / totalMods).toFixed(4)) : 0;
  const avgChangeAmp = totalMods > 0 ? Number((totalChangeAmp / totalMods).toFixed(2)) : 0;

  return {
    modules: moduleMetrics,
    overall: {
      total_modules: totalMods,
      avg_instability: avgInstability,
      max_cyclomatic_complexity: maxComplexity,
      avg_change_amplification: avgChangeAmp,
      dependency_depth: maxDepth,
      has_cycles: hasCycles,
      cycles,
    },
  };
}
