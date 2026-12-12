import type { PythonAnalysis } from "@cdas/repo-intel";
import { evaluateArchitectureConstraints } from "./constraints.js";
import type { ArchitectureConstraint, HardGateResult } from "./schemas.js";

/**
 * Stage 13 Python architecture adapter. It builds the Python module/import graph from the Stage 5 tree-sitter structures
 * (`import` / `from ... import` statements per parsed file), resolves each import to a bound repository file where it can,
 * runs the configured architecture constraints (ALLOWED / FORBIDDEN) over that graph, and reports import cycles and
 * unresolved relative imports. It does not execute code and does not model Python semantics; data-flow stays the separate
 * `python.dataflow` analysis. The gate is PASS only when every Python unit was parsed and no blocking violation exists.
 */

export const PYTHON_ARCHITECTURE_GATE_ID = "GATE_PYTHON_ARCHITECTURE_COVERAGE";

interface PyModule { path: string; imports: Map<string, { module: string }> }

/** Source roots tried when resolving an absolute import: the repository root and a conventional `src/` layout. */
const SOURCE_ROOTS = ["", "src/"] as const;

/** Module specs named by one import statement. Relative imports keep their leading dots. */
export function importSpecs(statement: string): string[] {
  const text = statement.replace(/\\\r?\n/g, " ").replace(/\s+/g, " ").trim();
  const imp = /^import\s+(.+)$/s.exec(text);
  if (imp) {
    return imp[1]!.split(",").map((part) => part.trim().split(/\s+as\s+/)[0]!.trim()).filter((m) => /^[A-Za-z_][\w.]*$/.test(m));
  }
  const from = /^from\s+(\.*)([A-Za-z_][\w.]*)?\s+import\s+(.*)$/s.exec(text);
  if (!from) return [];
  const dots = from[1]!, mod = from[2] ?? "";
  if (mod !== "") return [`${dots}${mod}`];
  // `from . import a, b`: each name may be a sibling module; the bare package is the fallback (resolved later).
  const names = from[3]!.replace(/[()]/g, "").split(",").map((n) => n.trim().split(/\s+as\s+/)[0]!.trim()).filter((n) => /^[A-Za-z_]\w*$/.test(n));
  return names.length ? names.map((n) => `${dots}${n}`) : [dots];
}

function dirOf(path: string): string {
  const i = path.lastIndexOf("/");
  return i < 0 ? "" : path.slice(0, i);
}

export function buildPythonGraph(analysis: PythonAnalysis): { modules: PyModule[]; resolve: (from: PyModule, spec: string) => { path: string } | null | undefined } {
  const known = new Set(analysis.files.filter((f) => f.status !== "NOT_PARSED").map((f) => f.path));
  const byFile = new Map<string, PyModule>();
  for (const f of [...analysis.files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    if (f.status !== "NOT_PARSED") byFile.set(f.path, { path: f.path, imports: new Map() });
  }
  for (const s of analysis.structures) {
    if (s.kind !== "import" && s.kind !== "from_import") continue;
    const mod = byFile.get(s.location.path);
    if (!mod) continue;
    importSpecs(s.name).forEach((spec, i) => mod.imports.set(`${spec}@${s.location.line}:${s.location.column}#${i}`, { module: spec }));
  }
  const candidates = (base: string, dotted: string): string[] => {
    const rel = dotted.split(".").filter((p) => p !== "").join("/");
    const stem = [base, rel].filter((p) => p !== "").join("/");
    return rel === "" ? [`${stem === "" ? "" : stem + "/"}__init__.py`] : [`${stem}.py`, `${stem}.pyi`, `${stem}/__init__.py`];
  };
  const resolve = (from: PyModule, spec: string): { path: string } | null | undefined => {
    const dots = /^\.*/.exec(spec)![0].length;
    const name = spec.slice(dots);
    if (dots > 0) {
      let base = dirOf(from.path);
      for (let i = 1; i < dots; i++) base = dirOf(base);
      const hit = candidates(base, name).find((c) => known.has(c));
      if (hit) return { path: hit };
      // `from . import name` where `name` is an attribute of the package, not a module: the package itself.
      if (dots > 0 && name.indexOf(".") < 0 && name !== "") {
        const pkg = candidates(base, "").find((c) => known.has(c));
        if (pkg) return { path: pkg };
      }
      return undefined;
    }
    const parts = name.split(".");
    for (let n = parts.length; n >= 1; n--) {
      const dotted = parts.slice(0, n).join(".");
      for (const root of SOURCE_ROOTS) {
        const hit = candidates(root.replace(/\/$/, ""), dotted).find((c) => known.has(c));
        if (hit) return { path: hit };
      }
    }
    return null; // not a bound repository module: standard library or third party
  };
  return { modules: [...byFile.values()], resolve };
}

/** Strongly connected components of size > 1 (or a self import) over internal edges; deterministic order. */
function importCycles(g: ReturnType<typeof buildPythonGraph>): string[][] {
  const adj = new Map<string, Set<string>>();
  for (const m of g.modules) {
    const out = new Set<string>();
    for (const imp of m.imports.values()) { const r = g.resolve(m, imp.module); if (r) out.add(r.path); }
    adj.set(m.path, out);
  }
  let index = 0;
  const idx = new Map<string, number>(), low = new Map<string, number>(), onStack = new Set<string>(), stack: string[] = [];
  const sccs: string[][] = [];
  const visit = (v: string): void => {
    idx.set(v, index); low.set(v, index); index++; stack.push(v); onStack.add(v);
    for (const w of [...(adj.get(v) ?? [])].sort()) {
      if (!adj.has(w)) continue;
      if (!idx.has(w)) { visit(w); low.set(v, Math.min(low.get(v)!, low.get(w)!)); }
      else if (onStack.has(w)) low.set(v, Math.min(low.get(v)!, idx.get(w)!));
    }
    if (low.get(v) === idx.get(v)) {
      const comp: string[] = [];
      for (;;) { const w = stack.pop()!; onStack.delete(w); comp.push(w); if (w === v) break; }
      if (comp.length > 1 || (adj.get(v)?.has(v) ?? false)) sccs.push(comp.sort());
    }
  };
  for (const v of [...adj.keys()].sort()) if (!idx.has(v)) visit(v);
  return sccs.sort((a, b) => (a[0]! < b[0]! ? -1 : 1));
}

export function evaluatePythonArchitecture(analysis: PythonAnalysis, inventoryUnits: readonly string[], constraints: ArchitectureConstraint[]): HardGateResult {
  const findings: HardGateResult["findings"] = [];
  const blocking: string[] = [];
  const notPerformed: string[] = [];

  if (analysis.parser === null) {
    for (const u of inventoryUnits) notPerformed.push(`Python parser unavailable, so ${u} was not analysed`);
  }
  const fileByPath = new Map(analysis.files.map((f) => [f.path, f]));
  for (const unit of inventoryUnits) {
    const f = fileByPath.get(unit);
    if (!f) { if (analysis.parser !== null) notPerformed.push(`${unit} is in the Python inventory but absent from the Stage 5 analysis`); continue; }
    if (f.status === "NOT_PARSED") notPerformed.push(`${unit} was not parsed (${f.reason ?? "no reason recorded"})`);
    else if (f.status === "PARSED_WITH_ERRORS") {
      const msg = `${unit} has ${f.error_count} syntax error(s); the import graph for this file is incomplete`;
      if (f.origin === "production") { blocking.push(msg); findings.push({ location: f.first_error ? { path: f.first_error.path, line: f.first_error.line, column: f.first_error.column, symbol: null } : null, message: msg, severity: "BLOCKING" }); }
      else findings.push({ location: f.first_error ? { path: f.first_error.path, line: f.first_error.line, column: f.first_error.column, symbol: null } : null, message: `${msg} (test file, not blocking)`, severity: "ADVISORY" });
    }
  }

  const graph = buildPythonGraph(analysis);
  const { violations, gateResult } = evaluateArchitectureConstraints(graph, constraints, PYTHON_ARCHITECTURE_GATE_ID);
  for (const f of gateResult.findings) findings.push(f);
  const blockingViolations = violations.filter((v) => v.severity === "BLOCKING").length;

  for (const cycle of importCycles(graph)) {
    findings.push({ location: { path: cycle[0]!, line: 1, column: 1, symbol: null }, message: `Import cycle among ${cycle.length} Python module(s): ${cycle.join(" -> ")}`, severity: "ADVISORY" });
  }
  let internalEdges = 0, externalEdges = 0, unresolvedEdges = 0;
  for (const m of graph.modules) for (const imp of m.imports.values()) {
    const r = graph.resolve(m, imp.module);
    if (r === undefined) { unresolvedEdges++; findings.push({ location: { path: m.path, line: 1, column: 1, symbol: null }, message: `Unresolved relative import '${imp.module}' in ${m.path}`, severity: "ADVISORY" }); }
    else if (r === null) externalEdges++; else internalEdges++;
  }
  findings.sort((a, b) => (a.message < b.message ? -1 : a.message > b.message ? 1 : 0));

  const summary = `${graph.modules.length} module(s), ${internalEdges} internal / ${externalEdges} external / ${unresolvedEdges} unresolved import(s)`;
  if (blocking.length > 0 || blockingViolations > 0) {
    return { gate_id: PYTHON_ARCHITECTURE_GATE_ID, status: "FAIL", reason: `Python architecture check failed: ${blocking.length} syntax-error file(s), ${blockingViolations} blocking constraint violation(s); ${summary}`, findings };
  }
  if (notPerformed.length > 0) {
    for (const n of notPerformed) findings.push({ location: null, message: `Python architecture analysis NOT_PERFORMED: ${n}`, severity: "BLOCKING" });
    return { gate_id: PYTHON_ARCHITECTURE_GATE_ID, status: "NOT_PERFORMED", reason: `Python architecture analysis incomplete for ${notPerformed.length} unit(s); ${summary}`, findings };
  }
  return { gate_id: PYTHON_ARCHITECTURE_GATE_ID, status: "PASS", reason: `Python module and import architecture evaluated and satisfied: ${summary}. Python data-flow is reported separately as python.dataflow.`, findings };
}
