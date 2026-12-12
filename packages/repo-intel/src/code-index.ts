import ts from "typescript";
import { isScript, type Module, type ModuleGraph } from "./ast.js";
import { byCodeUnit } from "./source.js";

/**
 * Parse-only symbol table and call/import graph over the bound Node/JS/TS modules (Stage 4b).
 * Resolution is by identifier name plus relative imports that resolve to bound files (the Stage 4a `ModuleGraph`
 * rules). There is no type information: calls through property access (`obj.method()`), dynamic dispatch, bare
 * package imports and `tsconfig` path aliases are NOT resolved, and are counted, never guessed.
 */

export const CODE_INDEX_EXTRACTOR = { name: "cdas.repo-intel.code-index", version: "1" } as const;

export interface SymbolDef {
  symbol_id: string;
  path: string;
  name: string;
  kind: "function" | "class" | "method" | "variable";
  line_start: number;
  line_end: number;
  exported: boolean;
}

export interface CallEdge {
  from: string | null; // symbol_id (null = module top level)
  from_path: string;
  to: string | null; // symbol_id when resolved
  to_path: string | null;
  callee: string;
  line: number;
  status: "CONFIRMED" | "UNRESOLVED";
  reason: string | null;
}

export interface ImportEdge {
  from_path: string;
  specifier: string;
  to_path: string | null;
  kind: "internal" | "external" | "unresolved";
}

export interface CodeIndex {
  symbols: SymbolDef[];
  calls: CallEdge[];
  imports: ImportEdge[];
  /** Per module: calls through property access or dynamic expressions that were not resolved. */
  unresolved_dynamic_calls: Record<string, number>;
  parse_errors: Record<string, number>;
}

const line = (sf: ts.SourceFile, pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1;

interface Internal extends SymbolDef { node: ts.Node }

function moduleSymbols(m: Module): Internal[] {
  const sf = m.sf, out: Internal[] = [];
  const exported = (name: string, n: ts.Node): boolean =>
    m.exports.has(name) || (ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some((x) => x.kind === ts.SyntaxKind.ExportKeyword));
  const add = (name: string, kind: SymbolDef["kind"], decl: ts.Node, node: ts.Node, exp: boolean): void => {
    out.push({
      symbol_id: `${m.path}#${name}`, path: m.path, name, kind, exported: exp, node,
      line_start: line(sf, decl.getStart(sf)), line_end: line(sf, decl.getEnd()),
    });
  };
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) add(st.name.text, "function", st, st, exported(st.name.text, st));
    else if (ts.isClassDeclaration(st) && st.name) {
      add(st.name.text, "class", st, st, exported(st.name.text, st));
      for (const mem of st.members)
        if (ts.isMethodDeclaration(mem) && mem.name && (ts.isIdentifier(mem.name) || ts.isStringLiteral(mem.name)))
          add(`${st.name.text}.${mem.name.text}`, "method", mem, mem, exported(st.name.text, st));
    } else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) continue;
        const init = d.initializer;
        const fnInit = init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) ? init : null;
        add(d.name.text, fnInit ? "function" : "variable", d, fnInit ?? d, exported(d.name.text, st));
      }
    }
  }
  return out.sort((a, b) => a.line_start - b.line_start || byCodeUnit(a.symbol_id, b.symbol_id));
}

export function buildCodeIndex(graph: ModuleGraph): CodeIndex & { internal: Map<string, Internal[]> } {
  const internal = new Map<string, Internal[]>();
  const symbols: SymbolDef[] = [], calls: CallEdge[] = [], imports: ImportEdge[] = [];
  const unresolved_dynamic_calls: Record<string, number> = {};
  const parse_errors: Record<string, number> = {};
  const mods = graph.modules.filter((m) => isScript(m.path)).sort((a, b) => byCodeUnit(a.path, b.path));

  for (const m of mods) {
    const syms = moduleSymbols(m);
    internal.set(m.path, syms);
    for (const s of syms) { const { node: _n, ...pub } = s; void _n; symbols.push(pub); }
    if (m.parse_errors > 0) parse_errors[m.path] = m.parse_errors;
  }
  const byNode = new Map<ts.Node, Internal>();
  for (const syms of internal.values()) for (const s of syms) byNode.set(s.node, s);

  for (const m of mods) {
    const syms = internal.get(m.path)!;
    for (const [, b] of [...m.imports.entries()].sort((a, c) => byCodeUnit(a[0], c[0]))) {
      const r = graph.resolve(m, b.module);
      imports.push({ from_path: m.path, specifier: b.module, to_path: r ? r.path : null, kind: r === null ? "external" : r === undefined ? "unresolved" : "internal" });
    }
    const enclosing = (ln: number): Internal | null => {
      let best: Internal | null = null;
      for (const s of syms) if ((s.kind === "function" || s.kind === "method") && s.line_start <= ln && ln <= s.line_end && (!best || s.line_end - s.line_start <= best.line_end - best.line_start)) best = s;
      return best;
    };
    let dyn = 0;
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n)) {
        const ln = line(m.sf, n.getStart(m.sf));
        const from = enclosing(ln);
        const c = n.expression;
        if (ts.isIdentifier(c)) {
          const r = graph.functionOf(m, c);
          const target = r ? byNode.get(r.fn) ?? null : null;
          if (r && target) calls.push({ from: from?.symbol_id ?? null, from_path: m.path, to: target.symbol_id, to_path: target.path, callee: c.text, line: ln, status: "CONFIRMED", reason: null });
          else if (r === undefined) calls.push({ from: from?.symbol_id ?? null, from_path: m.path, to: null, to_path: null, callee: c.text, line: ln, status: "UNRESOLVED", reason: "relative import or reference did not resolve to a bound function" });
          // r === null: global/builtin/external package function: not part of the repository graph.
        } else if (ts.isPropertyAccessExpression(c) || ts.isElementAccessExpression(c) || ts.isCallExpression(c)) dyn++;
      }
      ts.forEachChild(n, visit);
    };
    visit(m.sf);
    if (dyn) unresolved_dynamic_calls[m.path] = dyn;
  }
  return {
    symbols, calls: calls.sort((a, b) => byCodeUnit(a.from_path, b.from_path) || a.line - b.line || byCodeUnit(a.callee, b.callee)),
    imports, unresolved_dynamic_calls, parse_errors, internal,
  };
}
