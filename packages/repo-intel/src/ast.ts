import ts from "typescript";
import type { Location } from "@cdas/findings";

/**
 * Parse-only TypeScript/JavaScript analysis (Stage 4a). `ts.createSourceFile` builds a syntax tree from text:
 * no program, no module resolution through node_modules, no type checking, nothing imported or executed.
 * Cross-file links are followed only through relative imports that resolve to bound files.
 */

export interface ImportBinding { module: string; name: string /* "default" | "*" | exported name */ }

export interface Module {
  path: string;
  text: string;
  sf: ts.SourceFile;
  parse_errors: number;
  imports: Map<string, ImportBinding>;
  /** exported name ("default" for default) → local node (identifier's declaration or expression). */
  exports: Map<string, ts.Node>;
  /** Top-level (and nested) named function-like declarations, by name, first declaration wins. */
  functions: Map<string, ts.FunctionLikeDeclaration>;
  /** const/let/var name → initializer, file-wide (first wins; shadowing is not modelled). */
  vars: Map<string, ts.Expression>;
  is_test: boolean;
  /** Path evidence for the test classification (files.testEvidence); null for production sources. */
  test_evidence: string | null;
}

const KIND: Record<string, ts.ScriptKind> = {
  ts: ts.ScriptKind.TS, mts: ts.ScriptKind.TS, cts: ts.ScriptKind.TS, tsx: ts.ScriptKind.TSX,
  js: ts.ScriptKind.JS, mjs: ts.ScriptKind.JS, cjs: ts.ScriptKind.JS, jsx: ts.ScriptKind.JSX,
};

export const isScript = (p: string): boolean => /\.(ts|mts|cts|tsx|js|mjs|cjs|jsx)$/i.test(p) && !/\.d\.[cm]?ts$/i.test(p);

export function parseModule(path: string, text: string, test_evidence: string | null): Module {
  const is_test = test_evidence !== null;
  const ext = path.slice(path.lastIndexOf(".") + 1).toLowerCase();
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, KIND[ext] ?? ts.ScriptKind.JS);
  // parseDiagnostics is not on the public type but is populated by createSourceFile.
  const parse_errors = ((sf as unknown as { parseDiagnostics?: unknown[] }).parseDiagnostics ?? []).length;
  const m: Module = { path, text, sf, parse_errors, imports: new Map(), exports: new Map(), functions: new Map(), vars: new Map(), is_test, test_evidence };
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.importClause) {
      const mod = n.moduleSpecifier.text;
      const c = n.importClause;
      if (c.name) m.imports.set(c.name.text, { module: mod, name: "default" });
      const nb = c.namedBindings;
      if (nb && ts.isNamespaceImport(nb)) m.imports.set(nb.name.text, { module: mod, name: "*" });
      if (nb && ts.isNamedImports(nb)) for (const e of nb.elements) m.imports.set(e.name.text, { module: mod, name: (e.propertyName ?? e.name).text });
    }
    if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference) && ts.isStringLiteral(n.moduleReference.expression))
      m.imports.set(n.name.text, { module: n.moduleReference.expression.text, name: "*" });
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const req = requireOf(n.initializer);
      if (req !== null && ts.isIdentifier(n.name)) m.imports.set(n.name.text, { module: req, name: "*" });
      else if (req !== null && ts.isObjectBindingPattern(n.name)) {
        for (const e of n.name.elements) if (ts.isIdentifier(e.name))
          m.imports.set(e.name.text, { module: req, name: e.propertyName && ts.isIdentifier(e.propertyName) ? e.propertyName.text : e.name.text });
      } else if (ts.isIdentifier(n.name) && !m.vars.has(n.name.text)) m.vars.set(n.name.text, n.initializer);
      if (ts.isIdentifier(n.name) && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer)) && !m.functions.has(n.name.text))
        m.functions.set(n.name.text, n.initializer);
      if (ts.isIdentifier(n.name) && hasExport(n.parent?.parent)) m.exports.set(n.name.text, n.initializer);
    }
    if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name) {
      if (ts.isFunctionDeclaration(n) && !m.functions.has(n.name.text)) m.functions.set(n.name.text, n);
      if (hasExport(n)) m.exports.set(isDefault(n) ? "default" : n.name.text, n);
    }
    if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && !n.name && hasExport(n) && isDefault(n)) m.exports.set("default", n);
    if (ts.isExportAssignment(n)) m.exports.set("default", n.expression);
    if (ts.isExportDeclaration(n) && !n.moduleSpecifier && n.exportClause && ts.isNamedExports(n.exportClause))
      for (const e of n.exportClause.elements) m.exports.set(e.name.text, (e.propertyName ?? e.name));
    // CommonJS: module.exports = x; module.exports.y = z; exports.y = z
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const l = chain(n.left);
      if (l === "module.exports") { m.exports.set("default", n.right); m.exports.set("*", n.right); }
      else if (l?.startsWith("module.exports.") || l?.startsWith("exports.")) m.exports.set(l.split(".").pop()!, n.right);
      if (ts.isIdentifier(n.left) && !m.vars.has(n.left.text)) m.vars.set(n.left.text, n.right);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return m;
}

const hasExport = (n: ts.Node | undefined): boolean =>
  !!n && ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some((x) => x.kind === ts.SyntaxKind.ExportKeyword);
const isDefault = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some((x) => x.kind === ts.SyntaxKind.DefaultKeyword);

/** `require('x')` → 'x' (also `require('x').y` is NOT matched: only the bare call). */
export function requireOf(e: ts.Expression): string | null {
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "require" && e.arguments.length === 1) {
    const a = e.arguments[0]!;
    if (ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a)) return a.text;
  }
  return null;
}

/** Dotted text of an identifier/property-access chain (`a.b.c`), or null for anything else. */
export function chain(e: ts.Node): string | null {
  if (ts.isIdentifier(e)) return e.text;
  if (e.kind === ts.SyntaxKind.ThisKeyword) return "this";
  if (ts.isPropertyAccessExpression(e)) { const l = chain(e.expression); return l === null ? null : `${l}.${e.name.text}`; }
  if (ts.isCallExpression(e)) { const l = chain(e.expression); return l === null ? null : `${l}()`; }
  if (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e)) return chain(e.expression);
  return null;
}

export function loc(m: Module, n: ts.Node, symbol: string | null = null): Location {
  const p = m.sf.getLineAndCharacterOfPosition(n.getStart(m.sf));
  return { path: m.path, line: p.line + 1, column: p.character + 1, symbol };
}

/** A string value known statically: literal, no-substitution template, or a file-level const bound to one. */
export function staticString(m: Module, e: ts.Expression | undefined, depth = 0): string | null {
  if (!e || depth > 4) return null;
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text;
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e)) return staticString(m, e.expression, depth + 1);
  if (ts.isIdentifier(e)) { const v = m.vars.get(e.text); return v ? staticString(m, v, depth + 1) : null; }
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const a = staticString(m, e.left, depth + 1), b = staticString(m, e.right, depth + 1);
    return a !== null && b !== null ? a + b : null;
  }
  return null;
}

/** Template with substitutions → path pattern with `{}` per substitution (for references), else null. */
export function templatePattern(e: ts.Expression): string | null {
  if (!ts.isTemplateExpression(e)) return null;
  return e.head.text + e.templateSpans.map((s) => `{}${s.literal.text}`).join("");
}

export const isFunctionLike = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n);

export function walk(n: ts.Node, f: (x: ts.Node) => void): void {
  f(n);
  ts.forEachChild(n, (c) => walk(c, f));
}

/* ---------- module graph ---------- */

export class ModuleGraph {
  readonly byPath: Map<string, Module>;
  constructor(readonly modules: Module[]) { this.byPath = new Map(modules.map((m) => [m.path, m])); }

  /** Resolve a relative specifier to a bound module; null when not relative; undefined when relative but unresolved. */
  resolve(from: Module, spec: string): Module | null | undefined {
    if (!spec.startsWith("./") && !spec.startsWith("../")) return null;
    const dir = from.path.includes("/") ? from.path.slice(0, from.path.lastIndexOf("/")) : "";
    const parts = (dir ? `${dir}/${spec}` : spec).split("/");
    const out: string[] = [];
    for (const s of parts) { if (s === "..") out.pop(); else if (s !== "." && s !== "") out.push(s); }
    const base = out.join("/");
    const stem = base.replace(/\.(js|mjs|cjs|jsx)$/, "");
    const cands = [base, ...["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"].flatMap((e) => [`${stem}.${e}`, `${base}/index.${e}`])];
    for (const c of cands) { const m = this.byPath.get(c); if (m) return m; }
    return undefined;
  }

  /** Follow an imported identifier to the exporting module's node. */
  importTarget(m: Module, local: string): { module: Module; node: ts.Node } | null | undefined {
    const b = m.imports.get(local);
    if (!b) return null;
    const target = this.resolve(m, b.module);
    if (!target) return target;
    const key = b.name === "*" ? (target.exports.has("*") ? "*" : "default") : b.name;
    const node = target.exports.get(key);
    if (!node) return undefined;
    return { module: target, node: deref(target, node) };
  }

  /** Resolve an identifier to a function body in this module or (via relative import) another. */
  functionOf(m: Module, e: ts.Expression, depth = 0): { module: Module; fn: ts.FunctionLikeDeclaration } | null | undefined {
    if (depth > 8) return undefined;
    if (isFunctionLike(e)) return { module: m, fn: e };
    if (ts.isParenthesizedExpression(e)) return this.functionOf(m, e.expression, depth + 1);
    const req = requireOf(e);
    if (req !== null) {
      const t = this.resolve(m, req);
      if (!t) return t;
      const node = t.exports.get("*") ?? t.exports.get("default");
      if (!node) return undefined;
      const d = deref(t, node);
      if (isFunctionLike(d)) return { module: t, fn: d };
      return ts.isExpression(d) ? this.functionOf(t, d, depth + 1) : undefined;
    }
    if (!ts.isIdentifier(e)) return null;
    const local = m.functions.get(e.text);
    if (local) return { module: m, fn: local };
    const imp = this.importTarget(m, e.text);
    if (imp === null) return null;
    if (imp === undefined) return undefined;
    if (isFunctionLike(imp.node)) return { module: imp.module, fn: imp.node };
    if (ts.isIdentifier(imp.node)) return this.functionOf(imp.module, imp.node, depth + 1);
    return undefined;
  }
}

/** An exported identifier → its declaration (function/var initializer) in the same module. */
function deref(m: Module, n: ts.Node): ts.Node {
  if (ts.isIdentifier(n)) return m.functions.get(n.text) ?? m.vars.get(n.text) ?? n;
  return n;
}
