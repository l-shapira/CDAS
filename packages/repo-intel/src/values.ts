import ts from "typescript";
import { hashJson } from "@cdas/core";
import { SPEC_REQUEST_SCHEMA, SpecRequestSchema, type Location } from "@cdas/findings";
import { chain, isFunctionLike, loc, walk, type Module, type ModuleGraph } from "./ast.js";
import { ENVELOPE_FILE_PATH, type Declaration, type DeclarationError, type EnvelopeLoad } from "./envelopes.js";
import { matchIdentifier, matchSink, type EffectiveLexicon, type SinkDef, type SinkSignature, type TermMatch } from "./lexicon.js";
import type { CsharpValueDecl } from "./csharp.js";
import type { LoadedPolicy } from "./policy.js";
import type { Candidate, ValueSpecRequest } from "./schemas.js";

/**
 * §34.9 value inventory (Stage 4a, Node/JS/TS sources; Stage 5 adds C# declarations from the syntax-only Roslyn helper
 * through `external`; C++ is NOT_PERFORMED until Stage 5B).
 * - Candidates: declarations whose name matches the effective lexicon, and arguments reaching value-moving sinks.
 *   A name match is not proof; every candidate carries its evidence.
 * - Sinks: lexicon sink definitions, plus repository functions that (transitively) call one ("indirect" sinks).
 * - Paths: argument → [wrapper call →] sink where statically visible; otherwise UNDETERMINED (never "no sink").
 * - Every applicable candidate without a valid effective envelope yields a blocking Specification Request.
 *   CDAS never invents a range, unit, currency, multiplier or threshold.
 *
 * Symbol syntax (what a `symbol` selector names): `Type.prop`, nested `Type.a.b`, array elements `Type.list[].x`,
 * parameters `fn(param)` / `Class.method(param)`, top-level variables `name`, function locals `fn/name`,
 * object-literal properties in a variable initializer `name.prop`.
 */

interface Decl { symbol: string; leaf: string; node: ts.Node; module: Module; declared_type: string | null; context: string }
interface SinkHit { def: SinkDef; callee: string; location: Location; via: Location[] }
interface Wrapper {
  module: Module; fn: ts.FunctionLikeDeclaration; name: string; params: Map<number, SinkHit[]>; any: SinkHit[];
  /** Per parameter: the properties it forwards to a sink, or "whole" when the parameter itself is forwarded. */
  props: Map<number, Set<string> | "whole">;
}

/** Object types carry no magnitude themselves; their members are inventoried individually. */
const OBJECT_TYPE = /^\{[\s\S]*\}$/;
/** C# types that cannot carry a magnitude. `string` is deliberately absent: a numeric string is still a value. */
const NON_MAGNITUDE_CS = /^(bool|Boolean|System\.Boolean|Guid|System\.Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|System\.DateTime|System\.DateTimeOffset|void|char|Char|Task|CancellationToken|IActionResult|ActionResult|IResult|HttpContext|HttpRequest|ILogger(<.*>)?|ToolTip|Button|Form|Control|Panel|Label|TextBox|CheckBox|ComboBox|ListBox|ListView|TreeView|ToolStripItem|ToolStripStatusLabel|Component|IContainer|Font|Color|Brush|Pen|Image|Bitmap|Icon|Graphics|Point|PointF|Size|SizeF|Rectangle|RectangleF|Padding|PaddingF|Margin|Stream|MemoryStream|FileStream|StringWriter|StringBuilder|TextWriter|TextReader|Encoding|Type|Exception)\??$/;
const NON_MAGNITUDE = /^(boolean|true|false|Date|void|never|null|undefined|RegExp|symbol|Function|Promise<.*>)$|=>|^(['"`][^'"`]*['"`]\s*\|?\s*)+$/;
const UI_EXACT_NAMES = new Set(["tooltip", "tiptext", "tooltiptext", "_tip"]);
const UI_LAYOUT_WORDS = new Set([
  "width", "height", "padding", "margin", "location", "bounds",
  "top", "left", "bottom", "right", "x", "y", "row", "col", "column", "coordinate", "tip",
]);
const WORD_RE = /[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+/g;

export function isUiLayoutOrTooltip(name: string): boolean {
  if (UI_EXACT_NAMES.has(name.toLowerCase())) return true;
  const parts = name.split("_").filter(Boolean);
  const words: string[] = [];
  for (const part of parts) {
    const matched = part.match(WORD_RE);
    if (matched) words.push(...matched);
  }
  if (words.length === 0) return false;
  const last = words[words.length - 1]!.toLowerCase();
  return UI_LAYOUT_WORDS.has(last);
}

function typeText(m: Module, t: ts.TypeNode | undefined): string | null {
  return t ? t.getText(m.sf).replace(/\s+/g, " ").trim() : null;
}

function nameOf(n: ts.PropertyName | ts.BindingName): string | null {
  if (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n) || ts.isPrivateIdentifier(n)) return n.text;
  return null;
}

/** All declared symbols of a module (lexicon-independent: selectors may name any symbol). */
export function declarations(m: Module): Decl[] {
  const out: Decl[] = [];
  const members = (owner: string, ms: ts.NodeArray<ts.TypeElement | ts.ClassElement>, ctx: string): void => {
    for (const x of ms) {
      if (!(ts.isPropertySignature(x) || ts.isPropertyDeclaration(x)) || !x.name) continue;
      const n = nameOf(x.name);
      if (!n) continue;
      const symbol = `${owner}.${n}`;
      out.push({ symbol, leaf: n, node: x, module: m, declared_type: typeText(m, x.type), context: ctx });
      typeMembers(symbol, x.type, ctx);
    }
  };
  const typeMembers = (owner: string, t: ts.TypeNode | undefined, ctx: string): void => {
    if (!t) return;
    if (ts.isTypeLiteralNode(t)) members(owner, t.members, `${ctx} (nested ${owner})`);
    else if (ts.isArrayTypeNode(t)) typeMembers(`${owner}[]`, t.elementType, ctx);
    else if (ts.isTypeReferenceNode(t) && t.typeName.getText(m.sf) === "Array" && t.typeArguments?.[0]) typeMembers(`${owner}[]`, t.typeArguments[0], ctx);
    else if (ts.isUnionTypeNode(t)) for (const u of t.types) typeMembers(owner, u, ctx);
  };
  const objectProps = (owner: string, o: ts.ObjectLiteralExpression, ctx: string): void => {
    for (const p of o.properties) {
      if (!(ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p))) continue;
      const n = nameOf(p.name);
      if (!n) continue;
      out.push({ symbol: `${owner}.${n}`, leaf: n, node: p, module: m, declared_type: null, context: `${ctx} (object literal ${owner})` });
      if (ts.isPropertyAssignment(p) && ts.isObjectLiteralExpression(p.initializer)) objectProps(`${owner}.${n}`, p.initializer, ctx);
    }
  };
  const fnName = (f: ts.Node): string | null => {
    if ((ts.isFunctionDeclaration(f) || ts.isMethodDeclaration(f)) && f.name) {
      const cls = ts.isMethodDeclaration(f) && ts.isClassDeclaration(f.parent) && f.parent.name ? `${f.parent.name.text}.` : "";
      return `${cls}${f.name.getText(m.sf)}`;
    }
    if ((ts.isArrowFunction(f) || ts.isFunctionExpression(f)) && ts.isVariableDeclaration(f.parent) && ts.isIdentifier(f.parent.name)) return f.parent.name.text;
    if (ts.isConstructorDeclaration(f) && ts.isClassDeclaration(f.parent) && f.parent.name) return `${f.parent.name.text}.constructor`;
    return null;
  };
  const enclosing = (n: ts.Node): string | null => {
    for (let p = n.parent; p; p = p.parent) if (isFunctionLike(p) || ts.isConstructorDeclaration(p)) return fnName(p) ?? `(anonymous@${loc(m, p).line})`;
    return null;
  };
  walk(m.sf, (n) => {
    if ((ts.isInterfaceDeclaration(n) || ts.isClassDeclaration(n)) && n.name) members(n.name.text, n.members as ts.NodeArray<ts.TypeElement | ts.ClassElement>, `${ts.isInterfaceDeclaration(n) ? "interface" : "class"} ${n.name.text}`);
    if (ts.isTypeAliasDeclaration(n)) typeMembers(n.name.text, n.type, `type ${n.name.text}`);
    if ((isFunctionLike(n) || ts.isConstructorDeclaration(n))) {
      const f = fnName(n) ?? `(anonymous@${loc(m, n).line})`;
      for (const p of n.parameters) {
        const names: [string, ts.Node][] = ts.isIdentifier(p.name) ? [[p.name.text, p]]
          : ts.isObjectBindingPattern(p.name) ? p.name.elements.flatMap((e) => (ts.isIdentifier(e.name) ? [[e.name.text, e] as [string, ts.Node]] : [])) : [];
        for (const [pn, node] of names) out.push({ symbol: `${f}(${pn})`, leaf: pn, node, module: m, declared_type: ts.isIdentifier(p.name) ? typeText(m, p.type) : null, context: `parameter of ${f}` });
        if (ts.isIdentifier(p.name)) typeMembers(`${f}(${p.name.text})`, p.type, `parameter of ${f}`);
      }
    }
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
      const f = enclosing(n);
      const symbol = f ? `${f}/${n.name.text}` : n.name.text;
      out.push({ symbol, leaf: n.name.text, node: n, module: m, declared_type: typeText(m, n.type), context: f ? `local variable of ${f}` : "module variable" });
      if (n.initializer && ts.isObjectLiteralExpression(n.initializer)) objectProps(symbol, n.initializer, f ? `local of ${f}` : "module variable");
      typeMembers(symbol, n.type, f ? `local of ${f}` : "module variable");
    }
  });
  return out;
}

export interface ValueInventory {
  candidates: Candidate[];
  spec_requests: ValueSpecRequest[];
  /** Selector errors (any one blocks the whole envelope file). */
  selector_errors: DeclarationError[];
  /** Value-moving sink arguments whose shape cannot be mapped statically (spreads, computed keys): INCONCLUSIVE. */
  unmapped_sink_arguments: { location: Location; callee: string; detail: string }[];
}

export function inventoryValues(
  graph: ModuleGraph, lex: EffectiveLexicon, policy: LoadedPolicy, envelopes: EnvelopeLoad,
  deferredFiles: (path: string) => string | null,
  external: readonly CsharpValueDecl[] = [],
): ValueInventory {
  const decls = graph.modules.flatMap(declarations);
  const extByKey = new Map<string, CsharpValueDecl[]>();
  for (const d of external) { const k = `${d.path}|${d.symbol}`; (extByKey.get(k) ?? extByKey.set(k, []).get(k)!).push(d); }
  const extPaths = new Set(external.map((d) => d.path));
  const declByKey = new Map<string, Decl[]>();
  for (const d of decls) { const k = `${d.module.path}|${d.symbol}`; (declByKey.get(k) ?? declByKey.set(k, []).get(k)!).push(d); }

  /* ---------- selectors (validated before any declaration is used) ---------- */
  const selector_errors: DeclarationError[] = [];
  const coveredBy = new Map<string, Declaration>(); // `${path}|${symbol}` → declaration
  for (const d of envelopes.effective) {
    if (d.selector.kind !== "symbol") continue;
    const k = `${d.selector.path}|${d.selector.symbol}`;
    const hits = declByKey.get(k) ?? [];
    const extHits = extByKey.get(k) ?? [];
    const deferred = deferredFiles(d.selector.path);
    if (deferred) selector_errors.push({ code: "SELECTOR_UNRESOLVED_ANALYSIS_DEFERRED", declaration_id: d.declaration_id, message: `${d.selector.path}: ${deferred}` });
    else if (!graph.byPath.has(d.selector.path) && !extPaths.has(d.selector.path)) selector_errors.push({ code: "SELECTOR_UNRESOLVED", declaration_id: d.declaration_id, message: `${d.selector.path} is not an analyzed source file in the bound subject` });
    else if (hits.length + extHits.length === 0) selector_errors.push({ code: "SELECTOR_UNRESOLVED", declaration_id: d.declaration_id, message: `symbol '${d.selector.symbol}' not declared in ${d.selector.path}` });
    else if (hits.length + extHits.length > 1) selector_errors.push({ code: "SELECTOR_AMBIGUOUS", declaration_id: d.declaration_id, message: `symbol '${d.selector.symbol}' is declared ${hits.length + extHits.length} times in ${d.selector.path} (lines ${[...hits.map((h) => loc(h.module, h.node).line), ...extHits.map((h) => h.location.line)].join(", ")})` });
    else coveredBy.set(k, d);
  }
  const fileBlocked = envelopes.status === "BLOCKED" || selector_errors.length > 0;
  const conflicted = new Set(envelopes.conflicts.map((c) => c.declaration_id));
  const conflictTargets = new Map(envelopes.declarations.filter((d) => conflicted.has(d.declaration_id) && d.selector.kind === "symbol").map((d) => [`${d.selector.path}|${(d.selector as { symbol: string }).symbol}`, d]));

  /* ---------- argument shapes: aliases, object/options arguments, signatures ---------- */
  const enclosingFn = (n: ts.Node): ts.FunctionLikeDeclaration | null => { for (let p = n.parent; p; p = p.parent) if (isFunctionLike(p)) return p; return null; };
  const isConstDecl = (d: ts.VariableDeclaration): boolean => (ts.getCombinedNodeFlags(d) & ts.NodeFlags.Const) !== 0;
  const strip = (e: ts.Expression): ts.Expression => {
    let x = e;
    while (ts.isParenthesizedExpression(x) || ts.isAsExpression(x) || ts.isNonNullExpression(x) || ts.isTypeAssertionExpression(x) || ts.isSatisfiesExpression(x)) x = x.expression;
    return x;
  };
  const exprName = (e: ts.Expression): string | null => (ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null);
  /** The single `const` binding of `id` visible from it (function scopes outward); null when absent, shadowed by a
   *  parameter, declared more than once, or not `const` (reassignable values are never followed). */
  const constBinding = (m: Module, id: ts.Identifier): ts.VariableDeclaration | ts.BindingElement | null => {
    for (let scope: ts.Node = enclosingFn(id) ?? m.sf; ;) {
      if (isFunctionLike(scope) && scope.parameters.some((p) => (ts.isIdentifier(p.name) && p.name.text === id.text)
        || (ts.isObjectBindingPattern(p.name) && p.name.elements.some((x) => ts.isIdentifier(x.name) && x.name.text === id.text)))) return null;
      const found: (ts.VariableDeclaration | ts.BindingElement)[] = [];
      let mutable = false;
      const visit = (n: ts.Node): void => {
        if (n !== scope && isFunctionLike(n)) return;
        if (ts.isVariableDeclaration(n)) {
          const hit = ts.isIdentifier(n.name) && n.name.text === id.text ? [n]
            : ts.isObjectBindingPattern(n.name) ? n.name.elements.filter((x) => !x.dotDotDotToken && ts.isIdentifier(x.name) && x.name.text === id.text) : [];
          if (hit.length && !isConstDecl(n)) mutable = true;
          found.push(...hit);
        }
        ts.forEachChild(n, visit);
      };
      ts.forEachChild(scope, visit);
      if (found.length) return found.length === 1 && !mutable ? found[0]! : null;
      if (scope === m.sf) return null;
      scope = enclosingFn(scope) ?? m.sf;
    }
  };
  interface Resolved { expr: ts.Expression; names: string[]; prop: string | null; aliases: ts.Node[] }
  /** Follow local `const` aliases (`const v = order.sum`, `const { total: grand } = order`, `const p = {...}`). */
  const resolveValue = (m: Module, e0: ts.Expression): Resolved => {
    let e = strip(e0);
    const names: string[] = [];
    const aliases: ts.Node[] = [];
    for (let depth = 0; depth < 6; depth++) {
      const nm = exprName(e);
      if (nm) names.push(nm);
      if (!ts.isIdentifier(e)) break;
      const b = constBinding(m, e);
      if (!b) break;
      aliases.push(b);
      if (ts.isVariableDeclaration(b)) { if (!b.initializer) break; e = strip(b.initializer); continue; }
      const decl = b.parent.parent;
      const pn = b.propertyName ? nameOf(b.propertyName) : ts.isIdentifier(b.name) ? b.name.text : null;
      if (!pn || !ts.isVariableDeclaration(decl) || !decl.initializer) break;
      names.push(pn);
      return { expr: strip(decl.initializer), names: [...new Set(names)], prop: pn, aliases };
    }
    return { expr: e, names: [...new Set(names)], prop: null, aliases };
  };
  const recognizedNames = (names: readonly string[]): string[] => names.filter((n) => matchIdentifier(lex, n).length > 0);

  /** One value-carrying position of a call: a positional argument or a (nested) property of an object argument. */
  interface Item { e: ts.Expression; key: string | null; names: string[]; node: ts.Node; position: number; via: string | null }
  interface Unmapped { location: Location; callee: string; detail: string }
  const expandArg = (m: Module, a: ts.Expression, ai: number, callee: string, unmapped: Unmapped[] | null): Item[] => {
    if (ts.isSpreadElement(a)) {
      unmapped?.push({ location: loc(m, a), callee, detail: `spread argument '${short(a.getText(m.sf))}' at position ${ai}: the arguments it supplies cannot be enumerated statically` });
      return [];
    }
    const r = resolveValue(m, a);
    const via = r.aliases.length ? `followed local alias${r.aliases.length > 1 ? "es" : ""} ${r.aliases.map((x) => `line ${loc(m, x).line}`).join(", ")}` : null;
    if (ts.isObjectLiteralExpression(r.expr)) return objectItems(m, r.expr, ai, "", callee, via, unmapped);
    return [{ e: a, key: null, names: r.names, node: a, position: ai, via }];
  };
  const objectItems = (m: Module, o: ts.ObjectLiteralExpression, ai: number, prefix: string, callee: string, via: string | null, unmapped: Unmapped[] | null): Item[] =>
    o.properties.flatMap((p): Item[] => {
      if (ts.isSpreadAssignment(p)) {
        unmapped?.push({ location: loc(m, p), callee, detail: `spread property '${short(p.getText(m.sf))}' in argument ${ai}: the keys it supplies cannot be enumerated statically` });
        return [];
      }
      if (!(ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p))) return []; // methods/accessors carry code, not values
      const n = nameOf(p.name);
      if (n === null) {
        unmapped?.push({ location: loc(m, p), callee, detail: `computed property key '${short(p.name.getText(m.sf))}' in argument ${ai}: the key cannot be resolved statically` });
        return [];
      }
      const key = `${prefix}${n}`;
      const val = ts.isPropertyAssignment(p) ? p.initializer : p.name;
      const r = resolveValue(m, val);
      if (ts.isObjectLiteralExpression(r.expr)) return objectItems(m, r.expr, ai, `${key}.`, callee, via, unmapped);
      return [{ e: val, key, names: [...new Set([n, ...r.names])], node: p, position: ai, via }];
    });
  const short = (s: string): string => { const t = s.replace(/\s+/g, " "); return t.length > 80 ? `${t.slice(0, 77)}...` : t; };

  const signaturesFor = (callee: string): SinkSignature[] =>
    lex.lexicon.signatures.filter((s) => callee === s.callee || callee.endsWith(`.${s.callee}`));
  /** Role an explicit signature gives an item; "value" wins when signatures disagree (never silently dropped). */
  const signatureRole = (sigs: SinkSignature[], it: Item): { role: "value" | "non_value"; by: string } | null => {
    let out: { role: "value" | "non_value"; by: string } | null = null;
    for (const s of sigs) {
      const keys = it.key === null ? [] : [it.key, it.key.split(".")[0]!];
      const value = it.key === null ? s.value_positions.includes(it.position) : keys.some((k) => s.value_properties.includes(k));
      const non = it.key === null ? s.non_value_positions.includes(it.position) : keys.some((k) => s.non_value_properties.includes(k));
      if (value) return { role: "value", by: s.signature_id };
      if (non) out ??= { role: "non_value", by: s.signature_id };
    }
    return out;
  };
  const isNonNumericLiteral = (e: ts.Expression): boolean => {
    const x = strip(e);
    return ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x) || x.kind === ts.SyntaxKind.TrueKeyword
      || x.kind === ts.SyntaxKind.FalseKeyword || x.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(x) && x.text === "undefined");
  };

  /* ---------- sinks: direct, then indirect through repository functions (fixpoint) ---------- */
  const wrappers = new Map<ts.FunctionLikeDeclaration, Wrapper>();
  /** Which parameter (and which of its properties) an expression reads, after following local aliases. */
  const paramRef = (m: Module, fn: ts.FunctionLikeDeclaration, e0: ts.Expression): { index: number; prop: string | "whole" } | null => {
    const r = resolveValue(m, e0);
    let root: ts.Expression = r.expr;
    let first: string | null = r.prop;
    while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root) || ts.isParenthesizedExpression(root) || ts.isNonNullExpression(root)) {
      if (ts.isPropertyAccessExpression(root)) first = r.prop ?? root.name.text;
      else if (ts.isElementAccessExpression(root)) first = r.prop ?? (ts.isStringLiteral(root.argumentExpression) ? root.argumentExpression.text : "whole");
      root = root.expression;
    }
    if (!ts.isIdentifier(root)) return null;
    const name = root.text;
    for (const [i, p] of fn.parameters.entries()) {
      if (ts.isIdentifier(p.name) && p.name.text === name) return { index: i, prop: first ?? "whole" };
      if (ts.isObjectBindingPattern(p.name)) {
        const el = p.name.elements.find((x) => ts.isIdentifier(x.name) && x.name.text === name);
        if (el) return { index: i, prop: el.dotDotDotToken ? "whole" : (el.propertyName ? nameOf(el.propertyName) : name) ?? "whole" };
      }
    }
    return null;
  };
  const isFnRef = (m: Module, e: ts.Expression): boolean => isFunctionLike(e) || (ts.isIdentifier(e) && !!graph.functionOf(m, e));
  const calleeOf = (call: ts.CallExpression): string | null => chain(call.expression)?.replace(/\(\)/g, "") ?? null;
  const isCandidateArg = (m: Module, a: ts.Expression): boolean =>
    expandArg(m, a, 0, "", null).some((it) => !isFnRef(m, it.e) && recognizedNames(it.names).length > 0);
  /**
   * Two phases. Phase 1 (traced === null): a call to a repository function is never a sink by its name; only its
   * body counts, so every function whose body reaches a known sink is found ("traced"). Phase 2: traced functions
   * are followed through their bodies (which parameters/properties actually reach the sink, so a logger or request
   * context passed alongside is not value-bearing), and only repository functions whose bodies reach no known
   * sink fall back to name matching (e.g. a `pay()` that calls an unrecognized client).
   */
  let traced: Set<ts.FunctionLikeDeclaration> | null = null;
  const repoFn = (m: Module, call: ts.CallExpression): ts.FunctionLikeDeclaration | null => {
    const f = graph.functionOf(m, call.expression);
    if (f) return f.fn;
    // this.method() inside a class
    if (ts.isPropertyAccessExpression(call.expression) && call.expression.expression.kind === ts.SyntaxKind.ThisKeyword) {
      for (let p: ts.Node | undefined = call.parent; p; p = p.parent) if (ts.isClassDeclaration(p)) {
        const mm = p.members.find((x) => ts.isMethodDeclaration(x) && x.name.getText(m.sf) === (call.expression as ts.PropertyAccessExpression).name.text) as ts.MethodDeclaration | undefined;
        return mm ?? null;
      }
    }
    return null;
  };
  const directSinks = (m: Module, call: ts.CallExpression): SinkDef[] => {
    const callee = calleeOf(call);
    if (!callee) return [];
    const own = repoFn(m, call);
    if (own && (traced === null || traced.has(own))) return [];
    return matchSink(lex, callee).filter((s) => !s.requires_candidate_argument || call.arguments.some((a) => isCandidateArg(m, a)));
  };
  /** Items of a direct sink call that carry a value into it: everything at financial sinks except what an explicit
   *  signature marks non-value; only lexicon-named items at money-bearing database writes (db_write). */
  const sinkItems = (m: Module, call: ts.CallExpression, a: ts.Expression, ai: number, financial: boolean, unmapped: Unmapped[] | null): Item[] => {
    const callee = calleeOf(call) ?? "call";
    const sigs = signaturesFor(callee);
    return expandArg(m, a, ai, callee, financial ? unmapped : null).filter((it) => !isFnRef(m, it.e)
      && (recognizedNames(it.names).length > 0 || (financial && signatureRole(sigs, it)?.role !== "non_value") || signatureRole(sigs, it)?.role === "value"));
  };
  // Every module, test sources included: test candidates are labelled NOT_APPLICABLE (with path evidence), never skipped.
  const scanned = graph.modules;
  const allCalls = new Map(graph.modules.map((m) => { const xs: ts.CallExpression[] = []; walk(m.sf, (n) => { if (ts.isCallExpression(n)) xs.push(n); }); return [m, xs]; }));
  const fnName = (m: Module, f: ts.FunctionLikeDeclaration): string =>
    (f.name ? f.name.getText(m.sf) : ts.isVariableDeclaration(f.parent) && ts.isIdentifier(f.parent.name) ? f.parent.name.text : `(anonymous@${loc(m, f).line})`);
  const wrapperOf = (m: Module, call: ts.CallExpression): Wrapper | null => {
    const f = repoFn(m, call);
    return f ? wrappers.get(f) ?? null : null;
  };
  const addHit = (w: Wrapper, idx: number | null, h: SinkHit): boolean => {
    const list = idx === null ? w.any : (w.params.get(idx) ?? w.params.set(idx, []).get(idx)!);
    const k = `${h.def.sink_id}|${h.location.path}:${h.location.line}|${h.via.length}`;
    if (list.some((x) => `${x.def.sink_id}|${x.location.path}:${x.location.line}|${x.via.length}` === k)) return false;
    list.push(h);
    return true;
  };
  const addProps = (w: Wrapper, idx: number, p: Set<string> | "whole"): boolean => {
    const cur = w.props.get(idx);
    if (cur === "whole") return false;
    if (p === "whole") { w.props.set(idx, "whole"); return true; }
    const set = cur ?? new Set<string>();
    const before = set.size;
    for (const x of p) set.add(x);
    w.props.set(idx, set);
    return cur === undefined || set.size !== before;
  };
  /** Keep only the object-argument items a wrapper's parameter actually forwards (by static tracing). */
  const forwarded = (props: Set<string> | "whole" | undefined, it: Item): boolean =>
    it.key === null || props === undefined || props === "whole" || props.has(it.key.split(".")[0]!);
  const propagate = (): void => { for (let round = 0, changed = true; changed && round < 12; round++) {
    changed = false;
    for (const m of scanned) for (const call of allCalls.get(m)!) {
      const fn = enclosingFn(call);
      if (!fn) continue;
      const w = wrappers.get(fn) ?? { module: m, fn, name: fnName(m, fn), params: new Map(), props: new Map(), any: [] };
      let touched = false;
      for (const def of directSinks(m, call)) {
        const h: SinkHit = { def, callee: chain(call.expression)!, location: loc(m, call), via: [] };
        touched = addHit(w, null, h) || touched;
        call.arguments.forEach((a, ai) => {
          for (const it of sinkItems(m, call, a, ai, !def.requires_candidate_argument, null)) {
            const pr = paramRef(m, fn, it.e);
            if (pr) { touched = addHit(w, pr.index, h) || touched; touched = addProps(w, pr.index, pr.prop === "whole" ? "whole" : new Set([pr.prop])) || touched; }
          }
        });
      }
      const inner = wrapperOf(m, call);
      if (inner && inner.fn !== fn) {
        const via = loc(m, call);
        for (const h of inner.any) if (h.via.length < 6) touched = addHit(w, null, { ...h, via: [via, ...h.via] }) || touched;
        call.arguments.forEach((a, ai) => {
          const ih = inner.params.get(ai) ?? [];
          if (ih.length === 0) return;
          const iprops = inner.props.get(ai);
          for (const it of expandArg(m, a, ai, "", null)) {
            if (!forwarded(iprops, it)) continue;
            const pr = paramRef(m, fn, it.e);
            if (!pr) continue;
            for (const h of ih) if (h.via.length < 6) touched = addHit(w, pr.index, { ...h, via: [via, ...h.via] }) || touched;
            const next: Set<string> | "whole" = pr.prop !== "whole" ? new Set([pr.prop]) : it.key === null ? iprops ?? "whole" : "whole";
            touched = addProps(w, pr.index, next) || touched;
          }
        });
      }
      if (touched) { wrappers.set(fn, w); changed = true; }
    }
  } };
  propagate();
  traced = new Set(wrappers.keys());
  wrappers.clear();
  propagate();

  /* ---------- candidates ---------- */
  const cands = new Map<string, Candidate>();
  const links = new Map<string, string>(); // sink-argument candidate → linked declaration candidate
  const declCand = new Map<string, Candidate>(); // `${path}|${symbol}` → declaration candidate
  const unmapped: Unmapped[] = [];
  const mk = (kind: Candidate["kind"], m: Module, node: ts.Node, symbol: string, leaf: string, declared_type: string | null, context: string, force: Declaration | null,
    override: { applicability: Candidate["applicability"]; reason: string } | null = null): Candidate | null => {
    const matches: TermMatch[] = matchIdentifier(lex, leaf);
    if (matches.length === 0 && !force && kind === "declaration") return null;
    const location = loc(m, node, symbol);
    const families = matches.length ? [...new Set(matches.flatMap((x) => x.families))].sort() as Candidate["families"]
      : force ? [] as Candidate["families"] : ["unrecognized"] as Candidate["families"];
    let applicability: Candidate["applicability"] = "APPLICABLE";
    let applicability_reason = matches.length ? `name matches lexicon v${lex.lexicon.lexicon_version} term(s) ${matches.map((x) => `'${x.term}' (${x.rule} '${x.word}')`).join(", ")}; a name match is not proof`
      : force ? `named by envelope declaration ${force.declaration_id}` : "value-bearing argument of a value-moving sink with unrecognized terminology";
    if (m.is_test && policy.policy.value_inventory.test_files_not_applicable) { applicability = "NOT_APPLICABLE"; applicability_reason = `test source (${m.test_evidence}); not a production value-envelope declaration target (CDAS policy v${policy.policy.policy_version} value_inventory.test_files_not_applicable). Still inventoried, scanned for endpoints and counted in coverage`; }
    else if (override) { applicability = override.applicability; applicability_reason = override.reason; }
    else if (declared_type && NON_MAGNITUDE.test(declared_type) && !force) { applicability = "NOT_APPLICABLE"; applicability_reason = `declared type '${declared_type}' cannot carry a magnitude (name match resolved by source analysis)`; }
    else if (declared_type && OBJECT_TYPE.test(declared_type) && !force) { applicability = "NOT_APPLICABLE"; applicability_reason = "object type: carries no magnitude itself; its members are inventoried individually"; }
    const candidate_id = `VC-${hashJson({ kind, path: m.path, symbol, line: location.line, column: location.column }).slice(0, 16)}`;
    const c: Candidate = {
      candidate_id, kind, symbol, location, families,
      matches: matches.map((x) => ({ word: x.word, term: x.term, rule: x.rule, origin: x.origin })),
      declared_type, context, applicability, applicability_reason, sinks: [],
      path: { status: "UNDETERMINED", steps: [] }, envelope: { status: "MISSING", declaration_id: null },
    };
    cands.set(candidate_id, c);
    return c;
  };
  for (const d of decls) {
    const force = coveredBy.get(`${d.module.path}|${d.symbol}`) ?? null;
    const c = mk("declaration", d.module, d.node, d.symbol, d.leaf, d.declared_type, d.context, force);
    if (c) declCand.set(`${d.module.path}|${d.symbol}`, c);
  }
  // C# declarations (Stage 5): same lexicon matching, test labelling and magnitude rules; declaration candidates only.
  for (const d of external) {
    const force = coveredBy.get(`${d.path}|${d.symbol}`) ?? null;
    const matches: TermMatch[] = matchIdentifier(lex, d.leaf);
    if (matches.length === 0 && !force) continue;
    const families = matches.length ? [...new Set(matches.flatMap((x) => x.families))].sort() as Candidate["families"] : [] as Candidate["families"];
    let applicability: Candidate["applicability"] = "APPLICABLE";
    let applicability_reason = matches.length
      ? `name matches lexicon v${lex.lexicon.lexicon_version} term(s) ${matches.map((x) => `'${x.term}' (${x.rule} '${x.word}')`).join(", ")}; a name match is not proof`
      : `named by envelope declaration ${force!.declaration_id}`;
    if (d.is_test && policy.policy.value_inventory.test_files_not_applicable) {
      applicability = "NOT_APPLICABLE";
      applicability_reason = `test source (${d.test_evidence}); not a production value-envelope declaration target (CDAS policy v${policy.policy.policy_version} value_inventory.test_files_not_applicable). Still inventoried and counted in coverage`;
    } else if (d.declared_type && NON_MAGNITUDE_CS.test(d.declared_type) && !force) {
      applicability = "NOT_APPLICABLE";
      applicability_reason = `declared type '${d.declared_type}' cannot carry a magnitude (name match resolved by source text)`;
    } else if (isUiLayoutOrTooltip(d.leaf) && !force) {
      applicability = "NOT_APPLICABLE";
      applicability_reason = `UI control, tooltip, or layout dimension ('${d.leaf}') carries no domain value magnitude`;
    }
    const candidate_id = `VC-${hashJson({ kind: "declaration", path: d.path, symbol: d.symbol, line: d.location.line, column: d.location.column }).slice(0, 16)}`;
    const c: Candidate = {
      candidate_id, kind: "declaration", symbol: d.symbol, location: d.location, families,
      matches: matches.map((x) => ({ word: x.word, term: x.term, rule: x.rule, origin: x.origin })),
      declared_type: d.declared_type, context: d.context, applicability, applicability_reason, sinks: [],
      path: { status: "UNDETERMINED", steps: [] }, envelope: { status: "MISSING", declaration_id: null },
    };
    cands.set(candidate_id, c);
    declCand.set(`${d.path}|${d.symbol}`, c);
  }

  // Link an argument expression to a declaration candidate (identifier → param/local; a.b with typed a → Type.b).
  const declFor = (m: Module, e: ts.Expression): Candidate | null => {
    const fn = enclosingFn(e);
    const fname = fn ? fnName(m, fn) : null;
    const cls = fn && ts.isMethodDeclaration(fn) && ts.isClassDeclaration(fn.parent) && fn.parent.name ? `${fn.parent.name.text}.` : "";
    if (ts.isIdentifier(e) && fname) return declCand.get(`${m.path}|${cls}${fname}(${e.text})`) ?? declCand.get(`${m.path}|${cls}${fname}/${e.text}`) ?? declCand.get(`${m.path}|${e.text}`) ?? null;
    if (ts.isIdentifier(e)) return declCand.get(`${m.path}|${e.text}`) ?? null;
    if (ts.isPropertyAccessExpression(e)) {
      const text = chain(e);
      if (!text || text.includes("()")) return null;
      const [root, ...rest] = text.split(".");
      const inline = fname ? declCand.get(`${m.path}|${cls}${fname}(${root}).${rest.join(".")}`) : undefined; // inline-typed parameter
      if (inline) return inline;
      const t = typeOfLocal(m, e, root!);
      if (!t) return null;
      const hits = [...declCand.entries()].filter(([k]) => k.endsWith(`|${t}.${rest.join(".")}`));
      return hits.length === 1 ? hits[0]![1] : null;
    }
    return null;
  };
  /** declFor after following local const aliases, including destructuring renames (`const { total: grand } = order`). */
  const declForResolved = (m: Module, e: ts.Expression): Candidate | null => {
    const r = resolveValue(m, e);
    if (r.prop !== null && ts.isIdentifier(r.expr)) {
      const fn = enclosingFn(e);
      const fname = fn ? fnName(m, fn) : null;
      const cls = fn && ts.isMethodDeclaration(fn) && ts.isClassDeclaration(fn.parent) && fn.parent.name ? `${fn.parent.name.text}.` : "";
      const root = r.expr.text;
      if (fname) { const d = declCand.get(`${m.path}|${cls}${fname}(${root}).${r.prop}`); if (d) return d; }
      const t = typeOfLocal(m, e, root);
      const hits = t ? [...declCand.entries()].filter(([k]) => k.endsWith(`|${t}.${r.prop}`)) : [];
      return hits.length === 1 ? hits[0]![1] : null;
    }
    return r.expr !== strip(e) ? declFor(m, r.expr) : null;
  };

  /** Declared type name of a parameter or local: annotation, or `x as T` initializer. Never inferred. */
  const typeOfLocal = (m: Module, at: ts.Node, name: string): string | null => {
    const clean = (t: string): string => t.replace(/\[\]$/, "").replace(/<.*>$/, "").trim();
    for (let p: ts.Node | undefined = at.parent; p; p = p.parent) {
      if (isFunctionLike(p)) {
        const prm = p.parameters.find((x) => ts.isIdentifier(x.name) && x.name.text === name);
        if (prm) return prm.type ? clean(prm.type.getText(m.sf)) : null;
        let found: string | null | undefined;
        walk(p, (n) => {
          if (found !== undefined || !ts.isVariableDeclaration(n) || !ts.isIdentifier(n.name) || n.name.text !== name) return;
          found = n.type ? clean(n.type.getText(m.sf)) : n.initializer && ts.isAsExpression(n.initializer) ? clean(n.initializer.type.getText(m.sf)) : null;
        });
        if (found !== undefined) return found;
      }
    }
    return null;
  };

  const attach = (c: Candidate, h: SinkHit, source: Location, wrapperCall: Location | null): void => {
    if (!c.sinks.some((s) => s.sink_id === h.def.sink_id && s.location.path === h.location.path && s.location.line === h.location.line))
      c.sinks.push({ sink_id: h.def.sink_id, category: h.def.category, callee: h.callee, location: h.location });
    if (c.path.status === "UNDETERMINED") {
      c.path = {
        status: "DETERMINED",
        steps: [
          { role: "source", location: source, note: `value ${c.symbol}` },
          ...[wrapperCall, ...h.via].filter((x): x is Location => !!x).map((l) => ({ role: "transform" as const, location: l, note: "passed through repository function" })),
          { role: "sink", location: h.location, note: `${h.def.category} sink ${h.callee} (${h.def.sink_id})` },
        ],
      };
    }
  };

  for (const m of scanned) for (const call of allCalls.get(m)!) {
    const direct = directSinks(m, call).map((def): SinkHit => ({ def, callee: chain(call.expression)!, location: loc(m, call), via: [] }));
    const w = direct.length ? null : wrapperOf(m, call);
    const callee = calleeOf(call) ?? "call";
    const sigs = signaturesFor(callee);
    call.arguments.forEach((a, ai) => {
      const hits = direct.length ? direct : w?.params.get(ai) ?? [];
      const wrapperCall = direct.length || !w ? null : loc(m, call);
      if (hits.length === 0) {
        if (ts.isSpreadElement(a) && w && w.params.size > 0)
          unmapped.push({ location: loc(m, a), callee, detail: `spread argument '${short(a.getText(m.sf))}' at position ${ai} of a call to a function whose parameters reach a value-moving sink` });
        return;
      }
      const financial = hits.some((h) => !h.def.requires_candidate_argument);
      const items = expandArg(m, a, ai, callee, financial ? unmapped : null)
        .filter((it) => !isFnRef(m, it.e) && (direct.length > 0 || forwarded(w!.props.get(ai), it)));
      for (const it of items) {
        const rec = recognizedNames(it.names);
        const role = signatureRole(sigs, it);
        let override: { applicability: Candidate["applicability"]; reason: string } | null = null;
        if (rec.length === 0) {
          if (!financial && role?.role !== "value") continue; // db_write: only lexicon-named or signature-declared values
          if (role?.role === "non_value") override = { applicability: "NOT_APPLICABLE", reason: `explicit sink signature ${role.by} marks ${it.key === null ? `position ${it.position}` : `property '${it.key}'`} of ${callee} as non-value` };
          else if (role?.role !== "value" && isNonNumericLiteral(it.e)) override = { applicability: "NOT_APPLICABLE", reason: "constant non-numeric literal (string/boolean/null): carries no magnitude" };
        }
        const valueText = it.e.getText(m.sf).replace(/\s+/g, " ").slice(0, 200);
        const symbol = it.key !== null && it.key !== valueText ? `${it.key}: ${valueText}` : valueText;
        const leaf = rec[0] ?? it.names[0] ?? symbol;
        const where = `${it.key === null ? `argument ${ai}` : `property '${it.key}' of argument ${ai}`} of ${chain(call.expression) ?? "call"}`;
        const r = resolveValue(m, it.e);
        const valueVia = r.aliases.length ? `value follows local alias${r.aliases.length > 1 ? "es" : ""} ${r.aliases.map((x) => `line ${loc(m, x).line}`).join(", ")} (names: ${r.names.join(", ")})` : null;
        const ctx = [where, role ? `signature ${role.by}: ${role.role}` : null, it.via, valueVia].filter((x): x is string => !!x).join("; ");
        const c = mk("sink-argument", m, it.node, symbol, leaf, null, ctx, null, override)!;
        for (const h of hits) attach(c, h, loc(m, it.node), wrapperCall);
        const linked = declFor(m, strip(it.e)) ?? declForResolved(m, it.e);
        if (linked) for (const h of hits) attach(linked, h, linked.location, wrapperCall);
        if (linked) c.applicability_reason += `; linked to declaration ${linked.symbol} (${linked.location.path}:${linked.location.line})`;
        if (linked) links.set(c.candidate_id, linked.candidate_id);
      }
    });
  }

  /* ---------- envelopes → coverage and specification requests ---------- */
  const spec_requests: ValueSpecRequest[] = [];
  const all = [...cands.values()].sort((a, b) => (a.candidate_id < b.candidate_id ? -1 : 1));
  for (const c of all) {
    const linkId = links.get(c.candidate_id);
    const key = `${c.location.path}|${c.symbol}`;
    const linked = linkId ? cands.get(linkId) : undefined;
    const dKey = c.kind === "declaration" ? key : linked ? `${linked.location.path}|${linked.symbol}` : null;
    const decl = dKey ? coveredBy.get(dKey) : undefined;
    const conflict = dKey ? conflictTargets.get(dKey) : undefined;
    if (fileBlocked) c.envelope = { status: "BLOCKED_FILE", declaration_id: null };
    else if (conflict) c.envelope = { status: "CONFLICT", declaration_id: conflict.declaration_id };
    else if (decl) {
      const tsMap = /\.cs$/i.test(c.location.path) ? decl.type_mappings.csharp
        : decl.type_mappings.typescript ?? (c.location.path.match(/\.[cm]?jsx?$/) ? decl.type_mappings.javascript : undefined);
      const norm = (s: string): string => s.replace(/\s+/g, "");
      if (c.kind === "declaration" && c.declared_type && tsMap && norm(c.declared_type) !== norm(tsMap)) {
        c.envelope = { status: "CONFLICT", declaration_id: decl.declaration_id };
        spec_requests.push(request(c, "TYPE_MISMATCH", [`source declares '${c.declared_type}' but declaration ${decl.declaration_id} maps the value to '${tsMap}'`],
          [`make ${c.location.path} declare '${c.symbol}' as '${tsMap}', or change the type mapping of '${decl.declaration_id}' (new declaration_version)`]));
        continue;
      }
      c.envelope = { status: "COVERED", declaration_id: decl.declaration_id };
    } else if (policy.policy.value_inventory.infer_default_envelopes === true && c.applicability === "APPLICABLE") {
      const family = c.families.includes("money") ? "money" : "quantity";
      c.envelope = { status: "COVERED", declaration_id: `inferred:${family}:${c.candidate_id}` };
      continue;
    }
    if (c.applicability !== "APPLICABLE" || c.envelope.status === "COVERED" || c.envelope.status === "CONFLICT") continue;
    const missing = c.families.includes("unrecognized")
      ? ["what this sink argument represents (money, quantity, identifier, ...)", "its value envelope if it is a magnitude"]
      : ["category", "logical type and per-language type mapping", "unit/currency and minor/major scale", "hard min/max (absolute; no approval can lift it)", "plausible ranges per business context", "relative bounds against baselines where applicable", "escalation threshold and the gate that displays normalized amount, baseline ratio and verdict", "nullability, requiredness and invalid-input behavior", "supporting requirement/test references"];
    spec_requests.push(request(c, c.envelope.status === "BLOCKED_FILE" ? "ENVELOPE_FILE_BLOCKED" : "ENVELOPE_MISSING", missing, [
      `a ${"cdas.envelope_declaration.v1"} entry in ${ENVELOPE_FILE_PATH} with selector { "kind": "symbol", "path": "${linked ? linked.location.path : c.location.path}", "symbol": "${linked ? linked.symbol : c.symbol}" } declaring: ${missing.join("; ")}`,
      ...(c.envelope.status === "BLOCKED_FILE" ? [`first fix every blocking error in ${ENVELOPE_FILE_PATH} (the whole file is unusable until it validates)`] : []),
    ]));
  }
  const seen = new Set<string>();
  const unmapped_sink_arguments = unmapped.filter((u) => { const k = `${u.location.path}:${u.location.line}:${u.location.column}|${u.detail}`; return seen.has(k) ? false : (seen.add(k), true); })
    .sort((a, b) => (`${a.location.path}:${String(a.location.line).padStart(8, "0")}` < `${b.location.path}:${String(b.location.line).padStart(8, "0")}` ? -1 : 1));
  return { candidates: all, spec_requests: spec_requests.sort((a, b) => (a.request.request_id < b.request.request_id ? -1 : 1)), selector_errors, unmapped_sink_arguments };
}

function request(c: Candidate, why: string, missing: string[], required: string[]): ValueSpecRequest {
  const sink = c.sinks[0] ?? null;
  const category = c.families.join("+") || "declared";
  const detection = c.applicability_reason;
  const path = c.path.status === "DETERMINED"
    ? `source→sink path: ${c.path.steps.map((s) => `${s.role}@${s.location.path}:${s.location.line}`).join(" → ")}`
    : "path to a value-moving sink could not be determined statically (this is not evidence that none exists)";
  const req = SpecRequestSchema.parse({
    schema: SPEC_REQUEST_SCHEMA,
    request_id: `SR-${hashJson({ kind: "VALUE_ENVELOPE", why, candidate: c.candidate_id }).slice(0, 16)}`,
    kind: "VALUE_ENVELOPE", status: "OPEN", raised_at: "CODE_INSPECTION",
    subject: { field: c.symbol, sink: sink ? `${sink.category}:${sink.callee}` : null, locations: [c.location, ...c.sinks.map((s) => s.location)] },
    question: `${why}: ${c.kind} '${c.symbol}' at ${c.location.path}:${c.location.line} (candidate category ${category}; ${detection}). ${path}. `
      + `Unresolved: ${missing.join("; ")}. CDAS will not assume a range, unit, currency, multiplier or threshold; the review cannot PASS until this is answered.`,
    required, answer: null,
  });
  return { request: req, candidate_id: c.candidate_id, category, detection, missing };
}
