import ts from "typescript";
import type { ModuleGraph, Module } from "@cdas/repo-intel";
import type { ComplexityBudget, BudgetEvaluation, HardGateResult } from "./schemas.js";

export interface ComponentFacts {
  path: string;
  abstractions: number;
  interfaces: number;
  dependencies: number;
  async_boundaries: number;
  serialization_boundaries: number;
  failure_modes: number;
}

export interface CodebaseFacts {
  repository: {
    abstractions: number;
    interfaces: number;
    dependencies: number;
    services: number;
    configuration: number;
    data_stores: number;
    async_boundaries: number;
    serialization_boundaries: number;
    deployment_units: number;
    failure_modes: number;
  };
  components: ComponentFacts[];
}

export function extractCodebaseFacts(graph: ModuleGraph): CodebaseFacts {
  let totalAbstractions = 0;
  let totalInterfaces = 0;
  let totalAsync = 0;
  let totalSerialization = 0;
  let totalFailureModes = 0;
  const externalDeps = new Set<string>();
  const componentFactsList: ComponentFacts[] = [];

  for (const m of graph.modules) {
    let modAbstractions = 0;
    let modAsync = 0;
    const modDeps = new Set<string>();

    for (const imp of m.imports.values()) {
      if (!imp.module.startsWith("./") && !imp.module.startsWith("../")) {
        const pkgName = imp.module.split("/")[0]!;
        externalDeps.add(pkgName);
        modDeps.add(pkgName);
      }
    }

    for (const fn of m.functions.values()) {
      modAbstractions++;
      totalAbstractions++;
      if (fn.modifiers?.some((mod: ts.ModifierLike) => mod.kind === ts.SyntaxKind.AsyncKeyword)) {
        modAsync++;
        totalAsync++;
      }
    }

    const modInterfaces = m.exports.size;
    totalInterfaces += modInterfaces;

    const modSerialization =
      m.path.includes("serialize") || m.path.includes("json") || m.path.includes("schema") ? 1 : 0;
    totalSerialization += modSerialization;

    const modFailure =
      m.path.includes("error") || m.path.includes("catch") || m.path.includes("fail") ? 1 : 0;
    totalFailureModes += modFailure;

    componentFactsList.push({
      path: m.path,
      abstractions: modAbstractions,
      interfaces: modInterfaces,
      dependencies: modDeps.size,
      async_boundaries: modAsync,
      serialization_boundaries: modSerialization,
      failure_modes: modFailure,
    });
  }

  return {
    repository: {
      abstractions: totalAbstractions,
      interfaces: totalInterfaces,
      dependencies: externalDeps.size,
      services: graph.modules.filter((m: Module) =>
        m.path.includes("service") || m.path.includes("controller") || m.path.includes("endpoint"),
      ).length,
      configuration: graph.modules.filter((m: Module) => m.path.includes("config")).length,
      data_stores: graph.modules.filter((m: Module) =>
        m.path.includes("store") || m.path.includes("db") || m.path.includes("repo"),
      ).length,
      async_boundaries: totalAsync,
      serialization_boundaries: totalSerialization,
      deployment_units: 1,
      failure_modes: totalFailureModes,
    },
    components: componentFactsList,
  };
}

export function evaluateComplexityBudgets(
  facts: CodebaseFacts,
  budgets: ComplexityBudget[],
): { clean: boolean; evaluations: BudgetEvaluation[]; gateResult: HardGateResult } {
  const evaluations: BudgetEvaluation[] = [];
  let hasBlockingFailure = false;

  for (const b of budgets) {
    let observed = 0;
    let worstComponent: string | null = null;

    if (b.scope === "PER_COMPONENT") {
      // Find maximum observed across individual components
      for (const comp of facts.components) {
        let val = 0;
        if (b.dimension === "abstractions") val = comp.abstractions;
        else if (b.dimension === "interfaces") val = comp.interfaces;
        else if (b.dimension === "dependencies") val = comp.dependencies;
        else if (b.dimension === "async_boundaries") val = comp.async_boundaries;
        else if (b.dimension === "serialization_boundaries") val = comp.serialization_boundaries;
        else if (b.dimension === "failure_modes") val = comp.failure_modes;
        else {
          // Repository-level dimensions not applicable per-component fall back to 0
          val = 0;
        }

        if (val > observed) {
          observed = val;
          worstComponent = comp.path;
        }
      }
    } else {
      // PER_REPOSITORY scope
      observed = facts.repository[b.dimension] ?? 0;
    }

    const passed = observed <= b.limit;
    if (!passed && b.severity === "BLOCKING") {
      hasBlockingFailure = true;
    }

    const scopeDesc = b.scope === "PER_COMPONENT"
      ? `per component${worstComponent ? ` (max in '${worstComponent}')` : ""}`
      : "per repository";

    evaluations.push({
      dimension: b.dimension,
      observed,
      limit: b.limit,
      status: passed ? "PASS" : "FAIL",
      severity: b.severity,
      message: passed
        ? `Budget '${b.dimension}' within limit ${scopeDesc} (${observed} <= ${b.limit})`
        : `Budget '${b.dimension}' exceeded ${scopeDesc} (${observed} > ${b.limit}, severity: ${b.severity})`,
    });
  }

  const blockingFailures = evaluations.filter((e) => e.status === "FAIL" && e.severity === "BLOCKING");

  const gateResult: HardGateResult = {
    gate_id: "GATE_COMPLEXITY_BUDGET",
    status: hasBlockingFailure ? "FAIL" : "PASS",
    reason: hasBlockingFailure
      ? `${blockingFailures.length} blocking complexity budget limit(s) exceeded`
      : "All complexity budgets satisfied",
    findings: blockingFailures.map((e) => ({
      location: null,
      message: e.message,
      severity: e.severity,
    })),
  };

  return {
    clean: !hasBlockingFailure,
    evaluations,
    gateResult,
  };
}
