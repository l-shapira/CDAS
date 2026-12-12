import ts from "typescript";
import { hashJson, logSwallowed } from "@cdas/core";
import { compareDecimal, type Location } from "@cdas/findings";
import { chain, isFunctionLike, loc, type Module, type ModuleGraph } from "./ast.js";
import type { HandlerRef } from "./endpoints.js";
import type { Declaration } from "./envelopes.js";
import { FLOW_RULES } from "./flow-vocab.js";
import type { Constraint, Flow, FlowOrigin, FlowRuleResult, Guard, GuardVerdict } from "./flow-schema.js";
import { identifierWords, matchIdentifier, type EffectiveLexicon } from "./lexicon.js";
import type { Analysis, Candidate, Consumer, Endpoint, ValueSpecRequest } from "./schemas.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 6 Node/JS/TS source→sink dataflow (syntax-only; buildplan Stage 6, §0A.4, §34.9).
 *
 * Direction: backward from every value-bearing sink argument found by the Stage 4a value inventory to its origins
 * (request channel, message payload, constant, configuration, external call, unresolved). The tracer follows local
 * aliases/destructuring, coercions, arithmetic, repository functions (parameters to their resolved callers, return
 * values to their return expressions) and relative imports. It has no type information: property-call receivers,
 * class instances, dynamic dispatch and package code are never guessed; they are explicit EXTERNAL_CALL /
 * UNRESOLVED origins and appear in the coverage ledger.
 *
 * Guard dominance: a guard counts only if it is a (a) preceding terminating `if` whose condition bounds the tracked
 * value, (b) enclosing `if`/ternary/`&&` branch whose condition bounds it, or (c) a preceding call to an assertion or a
 * repository guard function. A check that falls through (no return/throw) is reported as NOT_DOMINATING, never
 * accepted. A guard must bound both sides of the declared hard envelope; an approval-conditional check is
 * APPROVAL_BYPASS. No verdict here is a PASS.
 */

export const DATAFLOW_EXTRACTOR = { name: "cdas.repo-intel.dataflow", version: "1" } as const;

const MAX_DEPTH = 14;
const MAX_ORIGINS = 48;
const MAX_STEPS = 20000;
const MAX_CALLERS = 8;

export type OriginKind = "REQUEST" | "MESSAGE" | "CONSTANT" | "CONFIGURATION" | "EXTERNAL_CALL" | "UNRESOLVED";
type Step = { role: "source" | "transform" | "validation" | "authorization" | "sink" | "side-effect"; location: Location; note: string };

interface Site { module: Module; fn: ts.Node | null; expr: ts.Expression; at: ts.Node }
interface RootInfo { endpoint_ids: Set<string>; consumer_ids: Set<string>; kind: "request" | "channel" | "message"; channel: string | null }
interface Origin {
  kind: OriginKind; detail: string; channel: string | null; property: string | null;
  endpoint_ids: string[]; consumer_ids: string[]; location: Location;
  steps: Step[]; sites: Site[]; direct: boolean; hops: number; limit: boolean;
}
interface StackFrame { fn: ts.Node; call: ts.CallExpression; module: Module }
interface Ctx { depth: number; stack: StackFrame[]; seen: Set<string>; budget: { n: number } }
interface CallSite { module: Module; call: ts.CallExpression }

export interface DataflowInput {
  graph: ModuleGraph;
  endpoints: readonly Endpoint[];
  consumers: readonly Consumer[];
  scan: ReadonlyMap<string, HandlerRef>;
  candidates: readonly Candidate[];
  effective: readonly Declaration[];
  spec_requests: readonly ValueSpecRequest[];
  lexicon: EffectiveLexicon;
  /** Languages whose dataflow is deferred (paths of their sources), reported in the ledger. */
  deferred: { csharp: string[]; cpp: string[]; python: string[] };
}

export interface DataflowAnalysis {
  flows: Flow[];
  rules: FlowRuleResult[];
  analyses: Analysis[];
  /** Endpoint/consumer id → authorization indicators found in its middlewares/handler (static, lexical). */
  authorization: Map<string, { indicator: string; location: Location | null }[]>;
}

/* ---------- small AST helpers ---------- */

const strip = (e: ts.Expression): ts.Expression => {
  let x = e;
  while (ts.isParenthesizedExpression(x) || ts.isAsExpression(x) || ts.isNonNullExpression(x) || ts.isTypeAssertionExpression(x)
    || ts.isSatisfiesExpression(x) || ts.isAwaitExpression(x)) x = x.expression;
  return x;
};
const fnOf = (n: ts.Node): ts.FunctionLikeDeclaration | null => {
  for (let p = n.parent; p; p = p.parent) if (isFunctionLike(p) || ts.isConstructorDeclaration(p)) return p as ts.FunctionLikeDeclaration;
  return null;
};
const nameText = (n: ts.PropertyName | ts.BindingName): string | null =>
  ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n) || ts.isPrivateIdentifier(n) ? n.text : null;
const short = (s: string, n = 90): string => { const t = s.replace(/\s+/g, " "); return t.length > n ? `${t.slice(0, n - 3)}...` : t; };
const lastSeg = (s: string): string => (s.split(".").pop() ?? s).replace(/\(\)$/, "");

/* ---------- exact decimals (BigInt-scaled) for static bounds ---------- */

interface Dec { int: bigint; scale: number }
const decStr = (d: Dec): string => {
  const neg = d.int < 0n;
  const digits = (neg ? -d.int : d.int).toString().padStart(d.scale + 1, "0");
  const s = d.scale === 0 ? digits : `${digits.slice(0, -d.scale)}.${digits.slice(-d.scale)}`;
  const t = s.includes(".") ? s.replace(/0+$/, "").replace(/\.$/, "") : s;
  return neg && t !== "0" ? `-${t}` : t;
};
const decAlign = (a: Dec, b: Dec): [bigint, bigint, number] => {
  const sc = Math.max(a.scale, b.scale);
  return [a.int * 10n ** BigInt(sc - a.scale), b.int * 10n ** BigInt(sc - b.scale), sc];
};

/* ---------- the analysis ---------- */

/** Inputs of the request tracer: the module graph and the handler roots of the scanned endpoints / message consumers. */
export interface TracerInput {
  graph: ModuleGraph;
  endpoints: readonly Endpoint[];
  consumers: readonly Consumer[];
  scan: ReadonlyMap<string, HandlerRef>;
}

/* ---------- request tracer core (shared by analyzeDataflow and makeRequestTracer; Stage 9c extraction, behaviour unchanged) ---------- */

function tracerCore(input: TracerInput) {
  const { graph } = input;
  const channels = new Set<string>(FLOW_RULES.channels);
  const coercions = new Set<string>(FLOW_RULES.coercions);
  const validatorCalls = new Set<string>(FLOW_RULES.validator_calls);
  const decoratorChannel = new Map<string, string>(Object.entries(FLOW_RULES.decorators));

  /* ----- request / message roots ----- */
  const roots = new Map<ts.Node, RootInfo>();
  const addRoot = (node: ts.Node, kind: RootInfo["kind"], channel: string | null, endpoint: string | null, consumer: string | null): void => {
    const r = roots.get(node) ?? { endpoint_ids: new Set(), consumer_ids: new Set(), kind, channel };
    if (endpoint) r.endpoint_ids.add(endpoint);
    if (consumer) r.consumer_ids.add(consumer);
    roots.set(node, r);
  };
  const registerHandler = (fn: ts.Node, endpoint: string | null, consumer: string | null, message: boolean): void => {
    if (!(isFunctionLike(fn) || ts.isConstructorDeclaration(fn))) return;
    const params = (fn as ts.FunctionLikeDeclaration).parameters;
    const decorated = params.filter((p) => (ts.getDecorators(p) ?? []).some((d) => decoratorName(d) !== null && decoratorChannel.has(decoratorName(d)!)));
    if (decorated.length) {
      for (const p of decorated) {
        const dn = (ts.getDecorators(p) ?? []).map(decoratorName).find((x): x is string => x !== null && decoratorChannel.has(x))!;
        const ch = decoratorChannel.get(dn)!;
        addRoot(p, ch === "request" ? "request" : ch === "message" ? "message" : "channel", ch === "request" || ch === "message" ? null : ch, endpoint, consumer);
      }
      return;
    }
    const p0 = params[0];
    if (!p0) return;
    if (ts.isIdentifier(p0.name)) addRoot(p0, message ? "message" : "request", null, endpoint, consumer);
    else if (ts.isObjectBindingPattern(p0.name)) {
      for (const el of p0.name.elements) {
        const nm = el.propertyName ? nameText(el.propertyName) : ts.isIdentifier(el.name) ? el.name.text : null;
        if (nm && channels.has(nm)) addRoot(el, message ? "message" : "channel", message ? null : nm, endpoint, consumer);
      }
    }
  };
  const decoratorName = (d: ts.Decorator): string | null => {
    const e = d.expression;
    if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) return e.expression.text;
    return ts.isIdentifier(e) ? e.text : null;
  };
  const entryOf = new Map<string, Endpoint>(input.endpoints.map((e) => [e.endpoint_id, e]));
  const handlerFns = new Map<ts.Node, { endpoint_ids: Set<string>; consumer_ids: Set<string> }>();
  for (const [id, ref] of [...input.scan.entries()].sort((a, b) => byCodeUnit(a[0], b[0]))) {
    const base = id.endsWith(":mw") ? id.slice(0, -3) : id;
    const isConsumer = !entryOf.has(base) && input.consumers.some((c) => c.consumer_id === base);
    for (const n of ref.nodes) registerHandler(n, isConsumer ? null : base, isConsumer ? base : null, isConsumer);
    // handler / route-middleware functions (Stage 9c handler attribution): inline functions, or references resolved by the module graph
    for (const n of ref.nodes) {
      const fn = isFunctionLike(n) || ts.isConstructorDeclaration(n) ? n as ts.FunctionLikeDeclaration : ts.isExpression(n) ? graph.functionOf(ref.module, n)?.fn ?? null : null;
      if (!fn) continue;
      const h = handlerFns.get(fn) ?? handlerFns.set(fn, { endpoint_ids: new Set(), consumer_ids: new Set() }).get(fn)!;
      (isConsumer ? h.consumer_ids : h.endpoint_ids).add(base);
    }
  }

  /* ----- call resolution ----- */
  const callsByModule = new Map<Module, ts.CallExpression[]>();
  for (const m of graph.modules) {
    const xs: ts.CallExpression[] = [];
    const visit = (n: ts.Node): void => { if (ts.isCallExpression(n)) xs.push(n); ts.forEachChild(n, visit); };
    visit(m.sf);
    callsByModule.set(m, xs);
  }
  const resolveFn = (m: Module, call: ts.CallExpression): { module: Module; fn: ts.FunctionLikeDeclaration } | null => {
    const f = graph.functionOf(m, call.expression);
    if (f) return f;
    const c = call.expression;
    if (ts.isPropertyAccessExpression(c) && c.expression.kind === ts.SyntaxKind.ThisKeyword) {
      for (let p: ts.Node | undefined = call.parent; p; p = p.parent) if (ts.isClassDeclaration(p)) {
        const mm = p.members.find((x) => ts.isMethodDeclaration(x) && nameText(x.name) === c.name.text) as ts.MethodDeclaration | undefined;
        return mm ? { module: m, fn: mm } : null;
      }
    }
    return null;
  };
  const callersOf = new Map<ts.Node, CallSite[]>();
  for (const m of graph.modules) for (const call of callsByModule.get(m)!) {
    const r = resolveFn(m, call);
    if (r) (callersOf.get(r.fn) ?? callersOf.set(r.fn, []).get(r.fn)!).push({ module: m, call });
  }

  /* ----- static numbers ----- */
  const numeric = (m: Module, e0: ts.Expression, depth = 0): Dec | null => {
    if (depth > 6) return null;
    const e = strip(e0);
    if (ts.isNumericLiteral(e)) {
      const t = e.text.replace(/_/g, "");
      if (!/^\d+(\.\d+)?$/.test(t)) return null;
      const [i, f = ""] = t.split(".") as [string, string?];
      return { int: BigInt(i + f), scale: f.length };
    }
    if (ts.isPrefixUnaryExpression(e) && (e.operator === ts.SyntaxKind.MinusToken || e.operator === ts.SyntaxKind.PlusToken)) {
      const v = numeric(m, e.operand, depth + 1);
      return v === null ? null : e.operator === ts.SyntaxKind.MinusToken ? { int: -v.int, scale: v.scale } : v;
    }
    if (ts.isBinaryExpression(e)) {
      const a = numeric(m, e.left, depth + 1), b = numeric(m, e.right, depth + 1);
      if (a === null || b === null) return null;
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.AsteriskToken) return { int: a.int * b.int, scale: a.scale + b.scale };
      if (op === ts.SyntaxKind.PlusToken || op === ts.SyntaxKind.MinusToken) {
        const [x, y, sc] = decAlign(a, b);
        return { int: op === ts.SyntaxKind.PlusToken ? x + y : x - y, scale: sc };
      }
      return null;
    }
    if (ts.isIdentifier(e)) {
      const own = m.vars.get(e.text);
      if (own) return numeric(m, own, depth + 1);
      const imp = graph.importTarget(m, e.text);
      if (imp && ts.isExpression(imp.node)) return numeric(imp.module, imp.node, depth + 1);
      return null;
    }
    if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression)) {
      let obj: ts.Expression | undefined = m.vars.get(e.expression.text);
      let om = m;
      if (!obj) { const imp = graph.importTarget(m, e.expression.text); if (imp && ts.isExpression(imp.node)) { obj = imp.node; om = imp.module; } }
      if (!obj) return null;
      let o = strip(obj);
      if (ts.isCallExpression(o) && chain(o.expression) === "Object.freeze" && o.arguments[0]) o = strip(o.arguments[0]);
      if (!ts.isObjectLiteralExpression(o)) return null;
      const p = o.properties.find((x) => ts.isPropertyAssignment(x) && nameText(x.name) === e.name.text) as ts.PropertyAssignment | undefined;
      return p ? numeric(om, p.initializer, depth + 1) : null;
    }
    return null;
  };

  /* ----- keys: stable text for "the same value" ----- */
  const unwrapCoercion = (e0: ts.Expression): ts.Expression => {
    let e = strip(e0);
    for (let i = 0; i < 6; i++) {
      if (ts.isCallExpression(e)) {
        const c = strip(e.expression);
        const name = ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : "";
        if (ts.isIdentifier(c) && coercions.has(name) && e.arguments[0]) { e = strip(e.arguments[0]); continue; }
        if (ts.isPropertyAccessExpression(c) && /^(parseFloat|parseInt|isFinite)$/.test(name) && ts.isIdentifier(c.expression) && c.expression.text === "Number" && e.arguments[0]) { e = strip(e.arguments[0]); continue; }
        if (ts.isPropertyAccessExpression(c) && coercions.has(name) && e.arguments.length <= 1 && name !== "Number") { e = strip(c.expression); continue; }
      }
      if (ts.isCallExpression(e) && e.arguments[0] && !ts.isSpreadElement(e.arguments[0])) {
        // schema validators return the validated value: `schema.parse(x)` carries x
        const c = strip(e.expression);
        const vn = ts.isPropertyAccessExpression(c) ? c.name.text.toLowerCase() : "";
        if (validatorCalls.has(vn) && vn !== "check" && vn !== "validate") { e = strip(e.arguments[0]); continue; }
      }
      if (ts.isNewExpression(e) && ts.isIdentifier(e.expression) && coercions.has(e.expression.text) && e.arguments?.[0]) { e = strip(e.arguments[0]); continue; }
      if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.PlusToken) { e = strip(e.operand); continue; }
      break;
    }
    return e;
  };
  const keyOf = (e0: ts.Expression): string | null => {
    const e = unwrapCoercion(e0);
    if (ts.isIdentifier(e)) return e.text;
    if (ts.isPropertyAccessExpression(e)) { const l = keyOf(e.expression); return l === null ? null : `${l}.${e.name.text}`; }
    if (ts.isElementAccessExpression(e) && (ts.isStringLiteral(e.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(e.argumentExpression))) {
      const l = keyOf(e.expression);
      return l === null ? null : `${l}.${e.argumentExpression.text}`;
    }
    if (e.kind === ts.SyntaxKind.ThisKeyword) return "this";
    return null;
  };
  const isArithmetic = (e0: ts.Expression): boolean => {
    const e = strip(e0);
    if (ts.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      return k === ts.SyntaxKind.AsteriskToken || k === ts.SyntaxKind.SlashToken || k === ts.SyntaxKind.PlusToken || k === ts.SyntaxKind.MinusToken
        || k === ts.SyntaxKind.PercentToken || k === ts.SyntaxKind.AsteriskAsteriskToken;
    }
    return ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.MinusToken;
  };

  /* ----- bindings ----- */
  interface VarDecl { init: ts.Expression | null; path: string[]; forOf: ts.Expression | null; node: ts.Node }
  type Binding =
    | { kind: "param"; fn: ts.FunctionLikeDeclaration; index: number; param: ts.ParameterDeclaration; element: ts.BindingElement | null; path: string[]; rest: boolean }
    | { kind: "var"; decls: VarDecl[]; assigns: ts.Expression[]; scope: ts.Node }
    | { kind: "function" | "class" | "catch" };
  const patternPath = (name: ts.BindingName, target: string, trail: string[] = []): { path: string[]; element: ts.BindingElement | null; rest: boolean } | null => {
    if (ts.isIdentifier(name)) return name.text === target ? { path: trail, element: null, rest: false } : null;
    for (const [i, el] of name.elements.entries()) {
      if (ts.isOmittedExpression(el)) continue;
      if (ts.isObjectBindingPattern(name)) {
        const key = el.propertyName ? nameText(el.propertyName) : ts.isIdentifier(el.name) ? el.name.text : null;
        if (el.dotDotDotToken && ts.isIdentifier(el.name) && el.name.text === target) return { path: trail, element: el, rest: true };
        const sub = patternPath(el.name, target, key === null ? [...trail, "*"] : [...trail, key]);
        if (sub) return { ...sub, element: sub.element ?? el };
      } else {
        const sub = patternPath(el.name, target, [...trail, String(i)]);
        if (sub) return { ...sub, element: sub.element ?? el };
      }
    }
    return null;
  };
  const findBinding = (id: ts.Identifier): Binding | null => {
    const name = id.text;
    for (let scope: ts.Node | null = fnOf(id) ?? id.getSourceFile(); scope; scope = scope.kind === ts.SyntaxKind.SourceFile ? null : fnOf(scope) ?? scope.getSourceFile()) {
      if (isFunctionLike(scope) || ts.isConstructorDeclaration(scope)) {
        const fn = scope as ts.FunctionLikeDeclaration;
        for (const [index, param] of fn.parameters.entries()) {
          const pp = patternPath(param.name, name);
          if (pp) return { kind: "param", fn, index, param, element: pp.element, path: pp.path, rest: pp.rest || !!param.dotDotDotToken };
        }
        if (ts.isFunctionExpression(fn) && fn.name?.text === name) return { kind: "function" };
      }
      const decls: VarDecl[] = [];
      const assigns: ts.Expression[] = [];
      let other: Binding | null = null;
      const visit = (n: ts.Node, top: boolean): void => {
        if (!top && (isFunctionLike(n) || ts.isConstructorDeclaration(n))) {
          if (ts.isFunctionDeclaration(n) && n.name?.text === name) other = { kind: "function" };
          // assignments inside nested functions still count (closures)
          const inner = (x: ts.Node): void => { collectAssign(x); ts.forEachChild(x, inner); };
          ts.forEachChild(n, inner);
          return;
        }
        if (ts.isVariableDeclaration(n)) {
          const pp = patternPath(n.name, name);
          if (pp) {
            const forOf = ts.isVariableDeclarationList(n.parent) && (ts.isForOfStatement(n.parent.parent) || ts.isForInStatement(n.parent.parent)) ? n.parent.parent.expression : null;
            decls.push({ init: n.initializer ?? null, path: pp.path, forOf, node: n });
          }
        }
        if (ts.isClassDeclaration(n) && n.name?.text === name) other = { kind: "class" };
        if (ts.isCatchClause(n) && n.variableDeclaration && patternPath(n.variableDeclaration.name, name)) other = { kind: "catch" };
        collectAssign(n);
        ts.forEachChild(n, (c) => visit(c, false));
      };
      const collectAssign = (n: ts.Node): void => {
        if (ts.isBinaryExpression(n) && ts.isIdentifier(n.left) && n.left.text === name
          && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) assigns.push(n.right);
      };
      visit(scope, true);
      if (decls.length || assigns.length) return { kind: "var", decls, assigns, scope };
      if (other) return other;
    }
    return null;
  };

  /* ----- origin construction ----- */
  const mkOrigin = (kind: OriginKind, detail: string, location: Location, over: Partial<Origin> = {}): Origin => ({
    kind, detail, channel: null, property: null, endpoint_ids: [], consumer_ids: [], location, steps: [], sites: [], direct: true, hops: 0, limit: false, ...over,
  });
  const unresolved = (m: Module, n: ts.Node, why: string, limit = false): Origin => mkOrigin("UNRESOLVED", why, loc(m, n), { limit, direct: false });
  const withStep = (os: Origin[], step: Step, direct = true): Origin[] => os.map((o) => ({ ...o, steps: [...o.steps, step], direct: o.direct && direct }));
  const cap = (os: Origin[], m: Module, n: ts.Node): Origin[] =>
    os.length <= MAX_ORIGINS ? os : [...os.slice(0, MAX_ORIGINS), unresolved(m, n, `more than ${MAX_ORIGINS} origins: remainder not listed (LIMIT_EXCEEDED)`, true)];

  const requestOrigin = (m: Module, at: ts.Node, info: RootInfo, path: string[]): Origin => {
    let p = path;
    let channel: string | null;
    if (info.kind === "message") channel = "message";
    else if (info.kind === "channel") channel = info.channel;
    else {
      if (p[0] === "request" && p.length > 1) p = p.slice(1);
      if (p[0] !== undefined && channels.has(p[0])) { channel = p[0]; p = p.slice(1); } else channel = "request";
    }
    const property = p.length ? p.join(".") : null;
    const ids = [...info.endpoint_ids].sort(byCodeUnit);
    const cids = [...info.consumer_ids].sort(byCodeUnit);
    const label = ids.length ? `endpoint ${ids.join(", ")}` : `consumer ${cids.join(", ")}`;
    const here = loc(m, at);
    return mkOrigin(info.kind === "message" ? "MESSAGE" : "REQUEST", `${channel}${property ? `.${property}` : ""} of ${label}`, here, {
      channel, property, endpoint_ids: ids, consumer_ids: cids,
      steps: [{ role: "source", location: here, note: `${info.kind === "message" ? "message payload" : "request"} ${channel}${property ? `.${property}` : ""} (${label})` }],
    });
  };

  const returnsOf = (fn: ts.FunctionLikeDeclaration): { expr: ts.Expression; at: ts.Node }[] => {
    const out: { expr: ts.Expression; at: ts.Node }[] = [];
    if (!fn.body) return out;
    if (!ts.isBlock(fn.body)) return [{ expr: fn.body, at: fn.body }];
    const visit = (n: ts.Node): void => {
      if (n !== fn.body && (isFunctionLike(n) || ts.isClassLike(n))) return;
      if (ts.isReturnStatement(n) && n.expression) out.push({ expr: n.expression, at: n });
      ts.forEachChild(n, visit);
    };
    ts.forEachChild(fn.body, visit);
    return out;
  };

  const trace = (m: Module, e0: ts.Expression, path: string[], ctx: Ctx): Origin[] => {
    if (--ctx.budget.n < 0) return [unresolved(m, e0, "analysis step budget exhausted (LIMIT_EXCEEDED)", true)];
    if (ctx.depth > MAX_DEPTH) return [unresolved(m, e0, `trace depth limit ${MAX_DEPTH} reached (LIMIT_EXCEEDED)`, true)];
    const e = strip(e0);
    const here = loc(m, e);
    const sub = (x: ts.Expression, p: string[] = path, c: Ctx = ctx): Origin[] => trace(m, x, p, { ...c, depth: c.depth + 1 });

    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isNumericLiteral(e) || ts.isBigIntLiteral(e)
      || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword)
      return [mkOrigin("CONSTANT", `literal ${short(e.getText(m.sf), 40)}`, here)];
    if (ts.isTemplateExpression(e)) return cap(withStep(e.templateSpans.flatMap((s) => sub(s.expression, [])), { role: "transform", location: here, note: "template string" }, false), m, e);
    if (ts.isIdentifier(e)) return cap(traceIdentifier(m, e, path, ctx), m, e);
    if (ts.isPropertyAccessExpression(e)) {
      const base = chain(e);
      if (base !== null && /^process\.env(\.|$)/.test(base)) return [mkOrigin("CONFIGURATION", `environment variable ${base}`, here)];
      return cap(sub(e.expression, [e.name.text, ...path]), m, e);
    }
    if (ts.isElementAccessExpression(e)) {
      const k = ts.isStringLiteral(e.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(e.argumentExpression) || ts.isNumericLiteral(e.argumentExpression) ? e.argumentExpression.text : "*";
      return cap(sub(e.expression, [k, ...path]), m, e);
    }
    if (ts.isConditionalExpression(e)) return cap([...sub(e.whenTrue), ...sub(e.whenFalse)], m, e);
    if (ts.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      if (k === ts.SyntaxKind.QuestionQuestionToken || k === ts.SyntaxKind.BarBarToken || k === ts.SyntaxKind.AmpersandAmpersandToken)
        return cap([...sub(e.left), ...sub(e.right)], m, e);
      if (k === ts.SyntaxKind.CommaToken) return sub(e.right);
      if (isArithmetic(e)) return cap(withStep([...sub(e.left, []), ...sub(e.right, [])], { role: "transform", location: here, note: `arithmetic ${e.operatorToken.getText(m.sf)}: ${short(e.getText(m.sf), 60)}` }, false), m, e);
      return [mkOrigin("CONSTANT", `comparison/boolean expression ${short(e.getText(m.sf), 40)}`, here)];
    }
    if (ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e)) {
      if (e.operator === ts.SyntaxKind.ExclamationToken) return [mkOrigin("CONSTANT", "boolean negation", here)];
      return cap(withStep(sub(e.operand, []), { role: "transform", location: here, note: `unary ${short(e.getText(m.sf), 40)}` }, false), m, e);
    }
    if (ts.isObjectLiteralExpression(e)) {
      if (path.length) {
        const [head, ...rest] = path;
        const p = e.properties.find((x) => (ts.isPropertyAssignment(x) || ts.isShorthandPropertyAssignment(x)) && nameText(x.name) === head);
        if (p && ts.isPropertyAssignment(p)) return sub(p.initializer, rest);
        if (p && ts.isShorthandPropertyAssignment(p)) return sub(p.name, rest);
        const spreads = e.properties.filter(ts.isSpreadAssignment);
        if (spreads.length) return cap(spreads.flatMap((s) => sub(s.expression, path)), m, e);
        return [mkOrigin("CONSTANT", `object literal without property '${head}'`, here)];
      }
      const vals = e.properties.flatMap((p) => ts.isPropertyAssignment(p) ? sub(p.initializer, []) : ts.isShorthandPropertyAssignment(p) ? sub(p.name, []) : ts.isSpreadAssignment(p) ? sub(p.expression, []) : []);
      return cap(withStep(vals, { role: "transform", location: here, note: "object literal built from values" }, false), m, e);
    }
    if (ts.isArrayLiteralExpression(e)) {
      const rest = path.length ? path.slice(1) : path;
      return cap(withStep(e.elements.flatMap((x) => ts.isSpreadElement(x) ? sub(x.expression, rest) : sub(x, rest)), { role: "transform", location: here, note: "array literal element" }, false), m, e);
    }
    if (ts.isCallExpression(e)) return cap(traceCall(m, e, path, ctx), m, e);
    if (ts.isNewExpression(e)) {
      const c = strip(e.expression);
      if (ts.isIdentifier(c) && coercions.has(c.text) && e.arguments?.[0]) return withStep(sub(e.arguments[0], []), { role: "transform", location: here, note: `new ${c.text}(...)` });
      return [mkOrigin("EXTERNAL_CALL", `constructed object ${short(e.getText(m.sf), 50)}: type behaviour is not resolved (no type information)`, here, { direct: false })];
    }
    if (ts.isFunctionExpression(e) || ts.isArrowFunction(e)) return [mkOrigin("CONSTANT", "function value", here)];
    if (e.kind === ts.SyntaxKind.ThisKeyword) return [unresolved(m, e, "`this` member: instance state is not tracked")];
    return [unresolved(m, e, `unsupported expression (${ts.SyntaxKind[e.kind]})`)];
  };

  const traceIdentifier = (m: Module, id: ts.Identifier, path: string[], ctx: Ctx): Origin[] => {
    const here = loc(m, id);
    if (id.text === "undefined" || id.text === "NaN" || id.text === "Infinity") return [mkOrigin("CONSTANT", id.text, here)];
    const b = findBinding(id);
    if (b === null) {
      const imp = graph.importTarget(m, id.text);
      if (imp) {
        if (ts.isExpression(imp.node) && !isFunctionLike(imp.node)) return trace(imp.module, imp.node, path, { ...ctx, depth: ctx.depth + 1 });
        return [unresolved(m, id, `'${id.text}' is an imported function/class value`)];
      }
      const bind = m.imports.get(id.text);
      if (bind && imp === null) return [mkOrigin("EXTERNAL_CALL", `imported from package '${bind.module}'`, here, { direct: false })];
      if (bind) return [unresolved(m, id, `relative import '${bind.module}' did not resolve to a bound file`)];
      if (id.text === "process" && path[0] === "env") return [mkOrigin("CONFIGURATION", "environment variable", here)];
      return [unresolved(m, id, `'${id.text}' is a global or undeclared identifier`)];
    }
    if (b.kind !== "var" && b.kind !== "param") return [unresolved(m, id, `'${id.text}' is a ${b.kind} binding`)];
    if (b.kind === "param") {
      const rootInfo = (b.element ? roots.get(b.element) : undefined) ?? roots.get(b.param);
      const full = [...b.path, ...path];
      if (rootInfo) {
        // A binding element root ({ body }) already names its channel.
        const p = b.element && roots.has(b.element) ? path : full;
        return [requestOrigin(m, id, rootInfo, p)];
      }
      const out: Origin[] = [];
      const key = `P|${m.path}|${b.param.pos}|${full.join(".")}`;
      if (ctx.seen.has(key) && ctx.stack.length === 0) return [unresolved(m, id, "recursive parameter flow")];
      if (b.rest) return [unresolved(m, id, `rest parameter '${id.text}' is not tracked`)];
      const top = ctx.stack[0];
      if (top && top.fn === b.fn) {
        const arg = top.call.arguments[b.index];
        if (arg && !ts.isSpreadElement(arg)) {
          const rest = { ...ctx, depth: ctx.depth + 1, stack: ctx.stack.slice(1) };
          for (const o of trace(top.module, arg, full, rest))
            out.push({ ...o, hops: o.hops + 1, sites: [...o.sites, { module: top.module, fn: fnOf(top.call), expr: arg, at: top.call }] });
          return out;
        }
        if (b.param.initializer) return trace(m, b.param.initializer, full, { ...ctx, depth: ctx.depth + 1 });
        return [unresolved(m, id, top.call.arguments.some(ts.isSpreadElement) ? "call passes spread arguments" : `argument ${b.index} was not supplied at the call`)];
      }
      const callers = callersOf.get(b.fn) ?? [];
      if (callers.length === 0) {
        const nm = fnLabel(m, b.fn);
        return [unresolved(m, id, `parameter '${id.text}' of ${nm} has no resolved caller in the scanned sources (exported, dynamically invoked or registered by an unrecognized framework)`)];
      }
      const seen2 = new Set(ctx.seen); seen2.add(key);
      for (const c of callers.slice(0, MAX_CALLERS)) {
        const arg = c.call.arguments[b.index];
        if (!arg || ts.isSpreadElement(arg)) { out.push(unresolved(c.module, c.call, `call to ${fnLabel(m, b.fn)} does not supply argument ${b.index} statically`)); continue; }
        for (const o of trace(c.module, arg, full, { ...ctx, depth: ctx.depth + 1, stack: [], seen: seen2 }))
          out.push({ ...o, hops: o.hops + 1, sites: [...o.sites, { module: c.module, fn: fnOf(c.call), expr: arg, at: c.call }] });
      }
      if (callers.length > MAX_CALLERS) out.push(unresolved(m, id, `${callers.length} callers; only ${MAX_CALLERS} followed (LIMIT_EXCEEDED)`, true));
      return out;
    }
    // var
    const out: Origin[] = [];
    for (const d of b.decls) {
      const k = `V|${m.path}|${d.node.pos}|${[...d.path, ...path].join(".")}`;
      if (ctx.seen.has(k)) { out.push(unresolved(m, id, `cyclic value flow through '${id.text}'`)); continue; }
      const c2 = { ...ctx, depth: ctx.depth + 1, seen: new Set([...ctx.seen, k]) };
      if (d.init) out.push(...trace(m, d.init, [...d.path, ...path], c2));
      else if (d.forOf) out.push(...trace(m, d.forOf, ["*", ...d.path, ...path], c2));
    }
    for (const a of b.assigns) {
      const k = `A|${m.path}|${a.pos}|${path.join(".")}`;
      if (ctx.seen.has(k)) continue;
      out.push(...trace(m, a, path, { ...ctx, depth: ctx.depth + 1, seen: new Set([...ctx.seen, k]) }));
    }
    if (out.length === 0) return [unresolved(m, id, `'${id.text}' is declared without an initializer or assignment`)];
    return out;
  };

  const fnLabel = (m: Module, fn: ts.FunctionLikeDeclaration): string => {
    if (fn.name) return `function ${fn.name.getText(m.sf)}`;
    if (ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name)) return `function ${fn.parent.name.text}`;
    return `anonymous function at line ${loc(m, fn).line}`;
  };

  const traceCall = (m: Module, call: ts.CallExpression, path: string[], ctx: Ctx): Origin[] => {
    const here = loc(m, call);
    const callee = strip(call.expression);
    const text = chain(callee) ?? callee.getText(m.sf);
    const sub = (x: ts.Expression, p: string[] = path): Origin[] => trace(m, x, p, { ...ctx, depth: ctx.depth + 1 });
    const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : "";
    const recv = ts.isPropertyAccessExpression(callee) ? callee.expression : null;

    if (ts.isIdentifier(callee) && callee.text === "require") return [mkOrigin("EXTERNAL_CALL", `require(${short(call.arguments[0]?.getText(m.sf) ?? "", 40)})`, here, { direct: false })];
    // Request accessors: req.get('x'), req.header('x'), req.param('id'), await req.json()
    if (recv && /^(get|header|param|query|cookie|json|text|formData)$/.test(name)) {
      const ro = sub(recv, []).filter((o) => o.kind === "REQUEST" && o.channel === "request" && o.property === null);
      if (ro.length) {
        const a0 = call.arguments[0];
        const key = a0 && (ts.isStringLiteral(a0) || ts.isNoSubstitutionTemplateLiteral(a0)) ? a0.text : null;
        const channel = name === "get" || name === "header" ? "headers" : name === "param" ? "params" : name === "query" ? "query" : name === "cookie" ? "cookies" : "body";
        return ro.map((o) => {
          const prop = [key, ...path].filter((x): x is string => !!x).join(".") || null;
          const l = loc(m, call);
          return { ...o, channel, property: prop, detail: `${channel}${prop ? `.${prop}` : ""} of ${o.detail.split(" of ").pop()}`,
            steps: [{ role: "source" as const, location: l, note: `request ${channel}${prop ? `.${prop}` : ""} read through ${text}()` }] };
        });
      }
    }
    // Schema validators return the validated value (bounds, if any, are not evaluated here).
    if (recv && validatorCalls.has(name.toLowerCase()) && name.toLowerCase() !== "check" && name.toLowerCase() !== "validate" && call.arguments[0] && !ts.isSpreadElement(call.arguments[0]) && !resolveFn(m, call))
      return withStep(sub(call.arguments[0], path), { role: "transform", location: here, note: `validator ${text}(...) returns the validated value` });
    // Coercions and value-preserving library calls
    if (ts.isIdentifier(callee) && coercions.has(name) && call.arguments[0])
      return withStep(sub(call.arguments[0], []), { role: "transform", location: here, note: `coercion ${name}(...)` });
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "Number" && /^(parseFloat|parseInt)$/.test(name) && call.arguments[0])
      return withStep(sub(call.arguments[0], []), { role: "transform", location: here, note: `coercion ${text}(...)` });
    if (recv && coercions.has(name) && call.arguments.length <= 1)
      return withStep(sub(recv, []), { role: "transform", location: here, note: `coercion .${name}()` });
    if (ts.isPropertyAccessExpression(callee) && chain(callee.expression) === "JSON" && name === "parse" && call.arguments[0])
      return withStep(sub(call.arguments[0], path), { role: "transform", location: here, note: "JSON.parse" });
    if (ts.isPropertyAccessExpression(callee) && chain(callee.expression) === "Math")
      return cap2(withStep(call.arguments.flatMap((a) => (ts.isSpreadElement(a) ? [] : sub(a, []))), { role: "transform", location: here, note: `Math.${name}` }, false));
    // Repository function: follow its return expressions with the call as context
    const target = resolveFn(m, call);
    if (target) {
      const rets = returnsOf(target.fn);
      if (rets.length === 0) return [unresolved(m, call, `${fnLabel(target.module, target.fn)} has no return expression`)];
      const k = `R|${target.module.path}|${target.fn.pos}|${path.join(".")}`;
      if (ctx.seen.has(k) && ctx.stack.some((s) => s.fn === target.fn)) return [unresolved(m, call, `recursive call to ${fnLabel(target.module, target.fn)}`)];
      const c2: Ctx = { ...ctx, depth: ctx.depth + 1, stack: [{ fn: target.fn, call, module: m }, ...ctx.stack], seen: new Set([...ctx.seen, k]) };
      const out: Origin[] = [];
      for (const r of rets) for (const o of trace(target.module, r.expr, path, c2))
        out.push({ ...o, sites: [...o.sites, { module: target.module, fn: fnOf(r.at) ?? null, expr: r.expr, at: r.at }],
          steps: [...o.steps, { role: "transform" as const, location: here, note: `value returned by ${fnLabel(target.module, target.fn)}` }] });
      return out;
    }
    return [mkOrigin("EXTERNAL_CALL", `result of unresolved call ${short(text, 60)}(...): receiver/target type is not resolved (no type information)`, here, { direct: false })];
  };
  const cap2 = (os: Origin[]): Origin[] => os;

  /* ----- handler attribution (Stage 9c): the handlers whose execution contains a node ----- */
  const attribute = (m: Module, node: ts.Node): HandlerAttribution => {
    const endpoint_ids = new Set<string>(), consumer_ids = new Set<string>(), unattributed = new Set<string>();
    const seen = new Set<ts.Node>();
    const at = (mod: Module, n: ts.Node): string => `${mod.path}:${loc(mod, n).line ?? "?"}`;
    const visit = (mod: Module, fn: ts.FunctionLikeDeclaration | null, depth: number, from: string): void => {
      if (fn === null) { unattributed.add(`${from} is module-level code (not inside a function): not attributable to a handler`); return; }
      if (seen.has(fn)) return;
      seen.add(fn);
      const h = handlerFns.get(fn);
      if (h) { for (const x of h.endpoint_ids) endpoint_ids.add(x); for (const x of h.consumer_ids) consumer_ids.add(x); return; }
      if (depth >= MAX_DEPTH) { unattributed.add(`${fnLabel(mod, fn)} (${at(mod, fn)}): caller chain longer than ${MAX_DEPTH} (LIMIT_EXCEEDED)`); return; }
      // lexical nesting: a closure runs as part of the function that defines it
      const outer = fnOf(fn);
      if (outer) visit(mod, outer, depth + 1, at(mod, fn));
      const callers = callersOf.get(fn) ?? [];
      if (!outer && callers.length === 0)
        unattributed.add(`${fnLabel(mod, fn)} (${at(mod, fn)}) has no resolved caller in the scanned sources (exported, passed as a callback, or registered by an unrecognized framework)`);
      for (const c of callers.slice(0, MAX_CALLERS)) visit(c.module, fnOf(c.call), depth + 1, `call at ${at(c.module, c.call)}`);
      if (callers.length > MAX_CALLERS) unattributed.add(`${fnLabel(mod, fn)} (${at(mod, fn)}): ${callers.length} callers; only ${MAX_CALLERS} followed (LIMIT_EXCEEDED)`);
    };
    visit(m, fnOf(node), 0, at(m, node));
    return { endpoint_ids: [...endpoint_ids].sort(byCodeUnit), consumer_ids: [...consumer_ids].sort(byCodeUnit), unattributed: [...unattributed].sort(byCodeUnit) };
  };
  return { coercions, validatorCalls, resolveFn, numeric, keyOf, isArithmetic, unresolved, trace, fnLabel, roots, attribute };
}

/* ---------- public request tracer (Stage 9c; boundary rules) ---------- */

/**
 * What a traced expression is shown to depend on. REQUEST_CONTROLLED: at least one origin is a request channel or a
 * message payload of a scanned endpoint / consumer. UNRESOLVED: no request origin was found, but at least one origin is
 * unresolved or an unresolved external call (no type information, limits, unsupported constructs) - request influence is
 * NOT excluded. NO_REQUEST_INFLUENCE_IDENTIFIED: every origin is a constant or configuration value; this is a syntactic
 * finding of the tracer, never a proof that the value is safe.
 */
export type RequestInfluence = "REQUEST_CONTROLLED" | "UNRESOLVED" | "NO_REQUEST_INFLUENCE_IDENTIFIED";

export interface TracedOrigin {
  kind: OriginKind;
  detail: string;
  /** Request channel (body, query, params, headers, cookies, request, message) for REQUEST / MESSAGE origins. */
  channel: string | null;
  property: string | null;
  endpoint_ids: string[];
  consumer_ids: string[];
  location: Location;
  /** source -> transform... steps, source first (call sites through repository functions included). */
  path: { role: Step["role"]; location: Location; note: string }[];
  /** Repository-function parameter hops followed back to a caller. */
  hops: number;
  /** True when a tracer limit (depth, origin count, step budget, caller count) cut the trace. */
  limit: boolean;
}

export interface RequestTrace { influence: RequestInfluence; origins: TracedOrigin[] }

/**
 * The endpoints / consumers whose registered handler (or route middleware) executes a node: the node's enclosing function
 * is a handler, is lexically nested in one, or is a repository function reached from one through resolved call sites
 * (the Stage 6 call resolution and limits). `unattributed` names every execution context that reaches no handler
 * (module-level code, functions without a resolved caller, limits); it is never evidence that no endpoint is affected.
 */
export interface HandlerAttribution { endpoint_ids: string[]; consumer_ids: string[]; unattributed: string[] }

export interface RequestTracer {
  /** Backward trace of `expr` (a node of `module`) to its origins, with the Stage 6 semantics and limits. */
  traceExpression(module: Module, expr: ts.Expression): RequestTrace;
  /** Handler attribution of `node` (a node of `module`); see HandlerAttribution. */
  attributeHandler(module: Module, node: ts.Node): HandlerAttribution;
}

/**
 * The Stage 6 request tracer (handler roots, source identification, aliases / destructuring / coercions / arithmetic /
 * repository functions / relative imports) without the money candidates, envelopes or guards of analyzeDataflow.
 * Each traceExpression call has its own step budget of MAX_STEPS.
 */
export function makeRequestTracer(input: TracerInput): RequestTracer {
  const core = tracerCore(input);
  return {
    traceExpression(module: Module, expr: ts.Expression): RequestTrace {
      const ctx: Ctx = { depth: 0, stack: [], seen: new Set(), budget: { n: MAX_STEPS } };
      const raw = core.trace(module, expr, [], ctx);
      const uniq = new Map<string, TracedOrigin>();
      for (const o of raw) {
        const t: TracedOrigin = {
          kind: o.kind, detail: o.detail, channel: o.channel, property: o.property, endpoint_ids: o.endpoint_ids, consumer_ids: o.consumer_ids,
          location: o.location, path: o.steps.map((x) => ({ role: x.role, location: x.location, note: x.note })), hops: o.hops, limit: o.limit,
        };
        uniq.set(hashJson(t), t);
      }
      const origins = [...uniq.values()].sort((a, b) => byCodeUnit(
        `${a.kind}|${a.location.path}:${String(a.location.line ?? 0).padStart(8, "0")}|${a.detail}`,
        `${b.kind}|${b.location.path}:${String(b.location.line ?? 0).padStart(8, "0")}|${b.detail}`));
      const influence: RequestInfluence = origins.some((o) => o.kind === "REQUEST" || o.kind === "MESSAGE") ? "REQUEST_CONTROLLED"
        : origins.some((o) => o.kind === "UNRESOLVED" || o.kind === "EXTERNAL_CALL") || origins.length === 0 ? "UNRESOLVED"
        : "NO_REQUEST_INFLUENCE_IDENTIFIED";
      return { influence, origins };
    },
    attributeHandler: (module: Module, node: ts.Node): HandlerAttribution => core.attribute(module, node),
  };
}

export function analyzeDataflow(input: DataflowInput): DataflowAnalysis {
  const { graph, lexicon } = input;
  const approvalWords = new Set<string>(FLOW_RULES.approval_words);
  const identifierWordSet = new Set<string>(FLOW_RULES.identifier_words);
  const authWords = new Set<string>(FLOW_RULES.auth_words);
  const assertCalls = new Set<string>(FLOW_RULES.assert_calls);
  const { validatorCalls, resolveFn, numeric, keyOf, isArithmetic, trace, fnLabel } = tracerCore(input);


  /* ----- guards ----- */

  const approvalIn = (e: ts.Node): string[] => {
    const hits: string[] = [];
    const visit = (n: ts.Node): void => {
      if (isFunctionLike(n)) return;
      if (ts.isIdentifier(n) || ts.isPrivateIdentifier(n)) { if (identifierWords(n.text).some((w) => approvalWords.has(w))) hits.push(n.text); }
      ts.forEachChild(n, visit);
    };
    visit(e);
    return [...new Set(hits)].sort(byCodeUnit);
  };
  const refsKeys = (e: ts.Node, keys: ReadonlyMap<string, unknown>): boolean => {
    let hit = false;
    const visit = (n: ts.Node): void => {
      if (hit) return;
      if (ts.isExpression(n)) { const k = keyOf(n); if (k !== null && keys.has(k)) { hit = true; return; } }
      ts.forEachChild(n, visit);
    };
    visit(e);
    return hit;
  };
  const terminates = (s: ts.Statement | undefined): boolean => {
    if (!s) return false;
    if (ts.isThrowStatement(s) || ts.isReturnStatement(s) || ts.isBreakStatement(s) || ts.isContinueStatement(s)) return true;
    if (ts.isBlock(s)) return s.statements.some((x) => terminates(x));
    if (ts.isIfStatement(s)) return !!s.elseStatement && terminates(s.thenStatement) && terminates(s.elseStatement);
    if (ts.isExpressionStatement(s) && ts.isCallExpression(s.expression)) return chain(s.expression.expression) === "process.exit";
    return false;
  };

  interface Scan {
    constraints: Constraint[];
    indicators: Guard["indicators"];
    keys: Map<string, "none" | "arithmetic">;
    approval: boolean;
    unresolvedBound: boolean;
  }

  /** Constraints that hold after `cond` evaluated to `want`, over tracked `keys`. */
  const establishes = (m: Module, cond: ts.Expression, want: boolean, keys: ReadonlyMap<string, "none" | "arithmetic">, site: number, how: string): Constraint[] => {
    const e = strip(cond);
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) return establishes(m, e.operand, !want, keys, site, how);
    if (ts.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      if (k === ts.SyntaxKind.AmpersandAmpersandToken) return want ? [...establishes(m, e.left, true, keys, site, how), ...establishes(m, e.right, true, keys, site, how)] : [];
      if (k === ts.SyntaxKind.BarBarToken) return !want ? [...establishes(m, e.left, false, keys, site, how), ...establishes(m, e.right, false, keys, site, how)] : [];
      const rel = k === ts.SyntaxKind.LessThanToken ? "<" : k === ts.SyntaxKind.LessThanEqualsToken ? "<=" : k === ts.SyntaxKind.GreaterThanToken ? ">" : k === ts.SyntaxKind.GreaterThanEqualsToken ? ">="
        : k === ts.SyntaxKind.EqualsEqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsToken ? "==" : k === ts.SyntaxKind.ExclamationEqualsEqualsToken || k === ts.SyntaxKind.ExclamationEqualsToken ? "!=" : null;
      if (rel === null) return [];
      const sides = (a: ts.Expression, b: ts.Expression, flip: boolean): Constraint[] => {
        let abs = false;
        let subj = strip(a);
        if (ts.isCallExpression(subj) && chain(subj.expression) === "Math.abs" && subj.arguments[0]) { abs = true; subj = strip(subj.arguments[0]); }
        const key = keyOf(subj);
        if (key === null || !keys.has(key)) return [];
        const cls = keys.get(key)!;
        let op: string = rel;
        if (flip) op = op === "<" ? ">" : op === "<=" ? ">=" : op === ">" ? "<" : op === ">=" ? "<=" : op;
        if (!want) op = op === "<" ? ">=" : op === "<=" ? ">" : op === ">" ? "<=" : op === ">=" ? "<" : op === "==" ? "!=" : "==";
        const nb = numeric(m, b);
        const bound = nb === null ? null : decStr(nb);
        const mk = (side: "upper" | "lower", inclusive: boolean, bnd: string | null): Constraint => ({
          side, inclusive, bound: bnd, bound_text: short(b.getText(m.sf), 50), subject: key, location: loc(m, e), site, derived: cls === "arithmetic" ? "arithmetic" : "none", invalidated: false, how,
        });
        if (op === "<" || op === "<=") {
          const u = mk("upper", op === "<=", bound);
          return abs ? [u, mk("lower", op === "<=", bound === null ? null : decStr({ int: -nb!.int, scale: nb!.scale }))] : [u];
        }
        if (op === ">" || op === ">=") return abs ? [] : [mk("lower", op === ">=", bound)];
        if (op === "==" && !abs) return [mk("upper", true, bound), mk("lower", true, bound)];
        return [];
      };
      return [...sides(e.left, e.right, false), ...sides(e.right, e.left, true)];
    }
    return [];
  };

  const keysFor = (site: Site): Map<string, "none" | "arithmetic"> => {
    const scope: ts.Node = site.fn ?? site.module.sf;
    const keys = new Map<string, "none" | "arithmetic">();
    const k0 = keyOf(site.expr);
    if (k0 !== null) keys.set(k0, "none");
    const decls: { name: string; init: ts.Expression; base: string[] }[] = [];
    const visit = (n: ts.Node, top: boolean): void => {
      if (!top && (isFunctionLike(n) || ts.isConstructorDeclaration(n))) return;
      if (ts.isVariableDeclaration(n) && n.initializer) {
        const walkPat = (name: ts.BindingName, trail: string[]): void => {
          if (ts.isIdentifier(name)) { decls.push({ name: name.text, init: n.initializer!, base: trail }); return; }
          for (const [i, el] of name.elements.entries()) {
            if (ts.isOmittedExpression(el)) continue;
            const key = ts.isObjectBindingPattern(name) ? (el.propertyName ? nameText(el.propertyName) : ts.isIdentifier(el.name) ? el.name.text : null) : String(i);
            if (key !== null) walkPat(el.name, [...trail, key]);
          }
        };
        walkPat(n.name, []);
      }
      ts.forEachChild(n, (c) => visit(c, false));
    };
    visit(scope, true);
    for (let round = 0; round < 6; round++) {
      let changed = false;
      for (const d of decls) {
        const ik = keyOf(d.init);
        const full = ik === null ? null : d.base.length ? `${ik}.${d.base.join(".")}` : ik;
        if (full !== null) {
          if (keys.has(full) && !keys.has(d.name)) { keys.set(d.name, keys.get(full)!); changed = true; }
          if (keys.has(d.name) && !keys.has(full)) { keys.set(full, keys.get(d.name)!); changed = true; }
        } else if (isArithmetic(d.init) && !keys.has(d.name)) {
          if (refsKeys(d.init, keys)) { keys.set(d.name, "arithmetic"); changed = true; }
        }
      }
      if (!changed) break;
    }
    return keys;
  };

  const assignedAfter = (scope: ts.Node, keys: ReadonlyMap<string, unknown>, from: number, to: number): boolean => {
    let hit = false;
    const visit = (n: ts.Node): void => {
      if (hit) return;
      if (n.pos >= from && n.end <= to + 1 || (n.pos >= from && n.pos < to)) {
        if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
          const k = keyOf(n.left);
          if (k !== null && [...keys.keys()].some((t) => t === k || t.startsWith(`${k}.`))) { hit = true; return; }
        }
        if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
          const k = keyOf(n.operand);
          if (k !== null && keys.has(k)) { hit = true; return; }
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(scope);
    return hit;
  };

  /** Constraints a repository guard function establishes on its parameter by the time it returns normally. */
  const guardFunction = (fm: Module, fn: ts.FunctionLikeDeclaration, index: number, site: number, depth: number): Constraint[] => {
    if (depth > 3 || !fn.body || !ts.isBlock(fn.body)) return [];
    const p = fn.parameters[index];
    if (!p || !ts.isIdentifier(p.name)) return [];
    const keys = new Map<string, "none" | "arithmetic">([[p.name.text, "none"]]);
    const out: Constraint[] = [];
    for (const s of fn.body.statements) {
      if (ts.isIfStatement(s)) {
        const t = terminates(s.thenStatement), el = terminates(s.elseStatement);
        if (t && !el) out.push(...establishes(fm, s.expression, false, keys, site, `guard function ${fnLabel(fm, fn)}`));
        else if (el && !t) out.push(...establishes(fm, s.expression, true, keys, site, `guard function ${fnLabel(fm, fn)}`));
      } else if (ts.isExpressionStatement(s)) {
        const c = strip(s.expression);
        if (ts.isCallExpression(c)) {
          const last = (chain(c.expression) ?? "").split(".").pop()!.toLowerCase();
          if (assertCalls.has(last) && c.arguments[0]) out.push(...establishes(fm, c.arguments[0], true, keys, site, `assertion in ${fnLabel(fm, fn)}`));
          const inner = resolveFn(fm, c);
          if (inner) c.arguments.forEach((a, i) => { const k = keyOf(a); if (k !== null && keys.has(k)) out.push(...guardFunction(inner.module, inner.fn, i, site, depth + 1)); });
        }
      }
    }
    return out;
  };

  const scanSite = (site: Site, siteIndex: number): Scan => {
    const keys = keysFor(site);
    const scope: ts.Node = site.fn ?? site.module.sf;
    const m = site.module;
    const res: Scan = { constraints: [], indicators: [], keys, approval: false, unresolvedBound: false };
    const addCons = (cs: Constraint[], after: ts.Node | null): void => {
      for (const c of cs) {
        const inv = after !== null && assignedAfter(scope, keys, after.end, site.at.getStart(m.sf));
        res.constraints.push(inv ? { ...c, invalidated: true } : c);
      }
    };
    const noteApproval = (cond: ts.Expression, where: ts.Node): void => {
      const hits = approvalIn(cond);
      if (hits.length && refsKeys(cond, keys)) {
        res.approval = true;
        res.indicators.push({ kind: "APPROVAL_CONDITIONAL", location: loc(m, where), detail: `condition on the value also involves approval/override term(s) ${hits.join(", ")}: the check can be satisfied by approval` });
      }
    };
    const guardInside = (s: ts.Node): boolean => {
      let hit = false;
      const visit = (n: ts.Node): void => {
        if (hit) return;
        if (ts.isIfStatement(n) && refsKeys(n.expression, keys) && (terminates(n.thenStatement) || terminates(n.elseStatement))) { hit = true; return; }
        ts.forEachChild(n, visit);
      };
      visit(s);
      return hit;
    };
    const fromStatement = (s: ts.Statement): void => {
      if (ts.isIfStatement(s)) {
        const t = terminates(s.thenStatement), el = terminates(s.elseStatement);
        const refs = refsKeys(s.expression, keys);
        if (t && !el) addCons(establishes(m, s.expression, false, keys, siteIndex, `early exit at line ${loc(m, s).line}`), s);
        else if (el && !t) addCons(establishes(m, s.expression, true, keys, siteIndex, `early exit (else) at line ${loc(m, s).line}`), s);
        else if (!t && !el && refs && establishes(m, s.expression, false, keys, siteIndex, "").length + establishes(m, s.expression, true, keys, siteIndex, "").length > 0)
          res.indicators.push({ kind: "NON_TERMINATING_GUARD", location: loc(m, s), detail: `condition ${short(s.expression.getText(m.sf), 70)} checks the value but its branch does not return/throw: execution falls through to the sink` });
        if (refs) noteApproval(s.expression, s);
        else if (approvalIn(s.expression).length && guardInside(s.thenStatement) || (s.elseStatement && approvalIn(s.expression).length && guardInside(s.elseStatement))) {
          res.approval = true;
          res.indicators.push({ kind: "APPROVAL_CONDITIONAL", location: loc(m, s), detail: `a guard on the value runs only under a condition involving ${approvalIn(s.expression).join(", ")}` });
        }
        return;
      }
      const calls: ts.CallExpression[] = [];
      if (ts.isExpressionStatement(s)) { const c = strip(s.expression); if (ts.isCallExpression(c)) calls.push(c); }
      if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) if (d.initializer) { const c = strip(d.initializer); if (ts.isCallExpression(c)) calls.push(c); }
      if (ts.isReturnStatement(s) && s === site.at) return;
      for (const c of calls) {
        const text = chain(c.expression) ?? "";
        const last = lastSeg(text).toLowerCase();
        const argTracked = c.arguments.some((a) => { const k = keyOf(a); return k !== null && keys.has(k); }) || (ts.isPropertyAccessExpression(c.expression) && refsKeys(c.expression.expression, keys));
        if (assertCalls.has(last) && c.arguments[0] && text !== "") {
          const cs = establishes(m, c.arguments[0], true, keys, siteIndex, `assertion ${text}() at line ${loc(m, c).line}`);
          if (cs.length) { addCons(cs, s); res.indicators.push({ kind: "ASSERTION", location: loc(m, c), detail: `${text}(${short(c.arguments[0].getText(m.sf), 50)})` }); }
          continue;
        }
        if (!argTracked) continue;
        const target = resolveFn(m, c);
        if (target) {
          c.arguments.forEach((a, i) => {
            const k = keyOf(a);
            if (k === null || !keys.has(k)) return;
            const cs = guardFunction(target.module, target.fn, i, siteIndex, 0);
            if (cs.length) { addCons(cs, s); res.indicators.push({ kind: "GUARD_FUNCTION", location: loc(m, c), detail: `${fnLabel(target.module, target.fn)} bounds its parameter ${i}` }); }
          });
        }
        if (validatorCalls.has(last)) {
          res.indicators.push({ kind: "SCHEMA_VALIDATOR", location: loc(m, c), detail: `${text}(...) validates the value; the bounds it enforces are not statically evaluated` });
          res.unresolvedBound = true;
        }
      }
    };
    // ancestors of the exit point
    let child: ts.Node = site.at;
    for (let p: ts.Node | undefined = site.at.parent; p; child = p, p = p.parent) {
      if (p === scope.parent && scope.kind !== ts.SyntaxKind.SourceFile) break;
      if (isFunctionLike(p) || ts.isConstructorDeclaration(p)) break;
      const stmts = ts.isBlock(p) || ts.isSourceFile(p) || ts.isModuleBlock(p) ? p.statements : ts.isCaseClause(p) || ts.isDefaultClause(p) ? p.statements : null;
      if (stmts) {
        const idx = stmts.findIndex((s) => s === child);
        if (idx > 0) for (const s of stmts.slice(0, idx)) fromStatement(s);
      }
      if (ts.isIfStatement(p)) {
        if (child === p.thenStatement) { addCons(establishes(m, p.expression, true, keys, siteIndex, `inside if at line ${loc(m, p).line}`), null); noteApproval(p.expression, p); }
        else if (child === p.elseStatement) { addCons(establishes(m, p.expression, false, keys, siteIndex, `inside else of if at line ${loc(m, p).line}`), null); noteApproval(p.expression, p); }
      } else if (ts.isConditionalExpression(p)) {
        if (child === p.whenTrue) addCons(establishes(m, p.condition, true, keys, siteIndex, "ternary true branch"), null);
        else if (child === p.whenFalse) addCons(establishes(m, p.condition, false, keys, siteIndex, "ternary false branch"), null);
      } else if (ts.isBinaryExpression(p) && child === p.right) {
        if (p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) addCons(establishes(m, p.left, true, keys, siteIndex, "right of &&"), null);
        else if (p.operatorToken.kind === ts.SyntaxKind.BarBarToken) addCons(establishes(m, p.left, false, keys, siteIndex, "right of ||"), null);
      }
      if (ts.isSourceFile(p)) break;
    }
    for (const c of res.constraints) if (c.bound === null && c.derived === "none" && !c.invalidated) res.unresolvedBound = true;
    return res;
  };

  const verdictFor = (sites: Scan[], decl: Declaration | null): Guard => {
    const constraints = sites.flatMap((s) => s.constraints);
    const indicators = sites.flatMap((s) => s.indicators);
    const reasons: string[] = [];
    const approval = sites.some((s) => s.approval);
    const validator = sites.some((s) => s.indicators.some((i) => i.kind === "SCHEMA_VALIDATOR"));
    const nonTerm = indicators.filter((i) => i.kind === "NON_TERMINATING_GUARD");
    const required = decl ? { declaration_id: decl.declaration_id, hard: { min: decl.envelope.hard.min, max: decl.envelope.hard.max } } : null;
    const done = (verdict: GuardVerdict): Guard => ({ verdict, required, constraints, indicators, reasons });
    const live = constraints.filter((c) => !c.invalidated);
    const direct = live.filter((c) => c.derived === "none");
    if (decl === null) { reasons.push("no effective envelope covers this value: the Stage 4a specification request is the blocking item"); return done("NO_ENVELOPE"); }
    if (direct.length === 0) {
      if (live.length > 0) { reasons.push("the only bounds compare a value derived arithmetically from the sink value; its unit is not tied to the envelope scale"); return done("UNIT_UNCERTAIN"); }
      if (constraints.some((c) => c.invalidated)) reasons.push("a bound exists but the value is reassigned between the check and the sink");
      if (validator) { reasons.push("a schema validator is called but its bounds are not statically evaluated"); return done("BOUND_UNRESOLVED"); }
      if (approval) { reasons.push("the only check involving the value is conditional on an approval/override term"); return done("APPROVAL_BYPASS"); }
      if (nonTerm.length) { reasons.push(`${nonTerm.length} check(s) do not return or throw, so execution reaches the sink`); return done("NOT_DOMINATING"); }
      reasons.push("no dominating check of the value against a bound was found on this path");
      return done("MISSING");
    }
    const resolved = direct.filter((c) => c.bound !== null);
    const uppers = resolved.filter((c) => c.side === "upper"), lowers = resolved.filter((c) => c.side === "lower");
    const tightestUpper = uppers.length ? uppers.reduce((a, b) => (compareDecimal(a.bound!, b.bound!) <= 0 ? a : b)) : null;
    const tightestLower = lowers.length ? lowers.reduce((a, b) => (compareDecimal(a.bound!, b.bound!) >= 0 ? a : b)) : null;
    const upperOk = tightestUpper !== null && compareDecimal(tightestUpper.bound!, decl.envelope.hard.max) <= 0;
    const lowerOk = tightestLower !== null && compareDecimal(tightestLower.bound!, decl.envelope.hard.min) >= 0;
    if (approval && !(upperOk && lowerOk)) { reasons.push("a bound exists but the ceiling is not enforced unconditionally; the check can be satisfied by approval"); return done("APPROVAL_BYPASS"); }
    if (upperOk && lowerOk) return done("ENFORCED_STATIC");
    if (direct.some((c) => c.bound === null) && !(upperOk || lowerOk)) { reasons.push("a bound is compared but is not a statically resolvable constant"); return done("BOUND_UNRESOLVED"); }
    if (tightestUpper && !upperOk) { reasons.push(`upper guard ${tightestUpper.bound} exceeds the declared hard max ${decl.envelope.hard.max}`); return done("WEAKER_THAN_HARD"); }
    if (tightestLower && !lowerOk) { reasons.push(`lower guard ${tightestLower.bound} is below the declared hard min ${decl.envelope.hard.min}`); return done("WEAKER_THAN_HARD"); }
    if (direct.some((c) => c.bound === null)) { reasons.push("another bound is compared but is not a statically resolvable constant"); return done("BOUND_UNRESOLVED"); }
    reasons.push(`no ${tightestUpper === null ? "upper" : "lower"} guard enforces the declared hard ${tightestUpper === null ? `max ${decl.envelope.hard.max}` : `min ${decl.envelope.hard.min}`}`);
    return done("ONE_SIDED");
  };

  /* ----- authorization indicators (static, lexical) ----- */
  const authorization = new Map<string, { indicator: string; location: Location | null }[]>();
  for (const e of input.endpoints) {
    const out: { indicator: string; location: Location | null }[] = [];
    for (const mw of e.middlewares) if (identifierWords(mw).some((w) => authWords.has(w))) out.push({ indicator: `middleware ${mw}`, location: e.registration });
    const ref = input.scan.get(e.endpoint_id);
    if (ref) for (const n of ref.nodes) {
      const visit = (x: ts.Node): void => {
        if (ts.isCallExpression(x)) {
          const t = chain(x.expression) ?? "";
          if (t && identifierWords(lastSeg(t)).some((w) => authWords.has(w))) out.push({ indicator: `call ${t}()`, location: loc(ref.module, x) });
        }
        ts.forEachChild(x, visit);
      };
      visit(n);
    }
    if (out.length) authorization.set(e.endpoint_id, out.sort((a, b) => byCodeUnit(a.indicator, b.indicator)));
  }

  /* ----- node lookup for candidates ----- */
  const nodeAt = (m: Module, line: number, col: number): ts.Node | null => {
    let pos: number;
    try { pos = m.sf.getPositionOfLineAndCharacter(line - 1, col - 1); } catch (e) { logSwallowed("dataflow.node_at_failed", e); return null; }
    let best: ts.Node | null = null;
    const visit = (n: ts.Node): void => {
      if (n.getStart(m.sf) === pos) {
        if (ts.isPropertyAssignment(n) || ts.isShorthandPropertyAssignment(n)) { best = n; return; }
        if (best === null || (!ts.isPropertyAssignment(best) && !ts.isShorthandPropertyAssignment(best) && ts.isCallExpression(n.parent) && n.parent.arguments.includes(n as ts.Expression))) best = n;
      }
      if (n.getStart(m.sf) <= pos && pos < n.end) ts.forEachChild(n, visit);
    };
    visit(m.sf);
    return best;
  };

  /* ----- flows ----- */
  const decls = new Map<string, Declaration>(input.effective.map((d) => [d.declaration_id, d]));
  const specByCandidate = new Map<string, string>(input.spec_requests.filter((s) => s.candidate_id !== null).map((s) => [s.candidate_id!, s.request.request_id]));
  const flows: Flow[] = [];
  const rules: FlowRuleResult[] = [];
  const budget = { n: MAX_STEPS };
  const candidates = [...input.candidates].filter((c) => c.kind === "sink-argument" && c.sinks.length > 0)
    .sort((a, b) => byCodeUnit(`${a.location.path}:${String(a.location.line ?? 0).padStart(8, "0")}:${a.candidate_id}`, `${b.location.path}:${String(b.location.line ?? 0).padStart(8, "0")}:${b.candidate_id}`));
  let nodeMissing = 0;

  for (const c of candidates) {
    const m = graph.byPath.get(c.location.path);
    if (!m || c.location.line === null || c.location.column === null) { nodeMissing++; continue; }
    const node = nodeAt(m, c.location.line, c.location.column);
    if (!node) { nodeMissing++; continue; }
    const valueExpr: ts.Expression | null = ts.isPropertyAssignment(node) ? node.initializer : ts.isShorthandPropertyAssignment(node) ? node.name : ts.isExpression(node) ? node : null;
    if (!valueExpr) { nodeMissing++; continue; }
    // The call this argument belongs to.
    let call: ts.CallExpression | null = null;
    for (let p: ts.Node | undefined = node.parent; p; p = p.parent) {
      if (ts.isCallExpression(p)) { call = p; break; }
      if (isFunctionLike(p)) break;
    }
    const hit = c.sinks[0]!;
    const origin_class: "production" | "test" = m.is_test ? "test" : "production";
    const decl = c.envelope.declaration_id ? decls.get(c.envelope.declaration_id) ?? null : null;

    const ctx: Ctx = { depth: 0, stack: [], seen: new Set(), budget };
    const origins = trace(m, valueExpr, [], ctx);

    // Sink-side sites: the argument at the call, and (wrapper) the forwarding site inside the repository function.
    const callTarget = call ? resolveFn(m, call) : null;
    const sinkSites: Site[] = [];
    const via: Location[] = [];
    let sinkField: string | null = null;
    if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) sinkField = nameText(node.name);
    if (call) {
      sinkSites.push({ module: m, fn: fnOf(call), expr: valueExpr, at: call });
      if (callTarget) {
        via.push(loc(m, call));
        const ai = call.arguments.findIndex((a) => a === node || (node.pos >= a.pos && node.end <= a.end));
        const prm = ai >= 0 ? callTarget.fn.parameters[ai] : undefined;
        if (prm && ai >= 0 && sinkField === null && ts.isIdentifier(prm.name)) sinkField = prm.name.text;
        if (prm && ts.isIdentifier(prm.name)) {
          const pname = prm.name.text;
          const sm = graph.byPath.get(hit.location.path);
          if (sm && hit.location.line !== null && hit.location.column !== null) {
            const sc = nodeAt(sm, hit.location.line, hit.location.column);
            let sinkCall: ts.CallExpression | null = null;
            for (let p: ts.Node | undefined = sc ?? undefined; p; p = p.parent) if (ts.isCallExpression(p)) { sinkCall = p; break; }
            if (sinkCall) {
              let found: ts.Expression | null = null;
              const visit = (n: ts.Node): void => {
                if (found) return;
                if (ts.isExpression(n)) { const k = keyOf(n); if (k !== null && (k === pname || k.startsWith(`${pname}.`))) { found = n; return; } }
                ts.forEachChild(n, visit);
              };
              for (const a of sinkCall.arguments) visit(a);
              if (found) sinkSites.push({ module: sm, fn: fnOf(sinkCall), expr: found, at: sinkCall });
            }
          }
        }
      }
    }
    const sinkLoc = hit.location;
    const sinkStep: Step = { role: "sink", location: sinkLoc, note: `${hit.category} sink ${hit.callee} (${hit.sink_id})` };
    const effectStep: Step = { role: "side-effect", location: sinkLoc, note: `${hit.category} effect of ${hit.callee}` };
    const flowId = `FLOW-${hashJson({ cand: c.candidate_id, tool: DATAFLOW_EXTRACTOR.version }).slice(0, 16)}`;

    const outOrigins: FlowOrigin[] = [];
    const uniq = new Map<string, Origin>();
    for (const o of origins) uniq.set(hashJson({ k: o.kind, d: o.detail, ch: o.channel, p: o.property, l: o.location, s: o.steps.map((s) => `${s.role}:${s.location.path}:${s.location.line}:${s.note}`), hs: o.sites.map((s) => `${s.module.path}:${s.at.pos}`) }), o);
    const sorted = [...uniq.values()].sort((a, b) => byCodeUnit(`${a.kind}|${a.location.path}:${String(a.location.line ?? 0).padStart(8, "0")}|${a.detail}`, `${b.kind}|${b.location.path}:${String(b.location.line ?? 0).padStart(8, "0")}|${b.detail}`));
    for (const [oi, o] of sorted.entries()) {
      const origin_id = `${flowId}.O${oi + 1}`;
      const external = o.kind === "REQUEST" || o.kind === "MESSAGE";
      const evaluate = o.kind !== "CONSTANT" && o.kind !== "CONFIGURATION";
      let guard: Guard | null = null;
      if (evaluate) {
        const allSites = [...o.sites, ...sinkSites];
        const scans = allSites.map((s, i) => scanSite(s, i));
        guard = verdictFor(scans, decl);
      }
      const reach: FlowOrigin["reachability"] = external ? "RESOLVED_FROM_ENTRY" : o.kind === "UNRESOLVED" || o.kind === "EXTERNAL_CALL" ? "UNRESOLVED" : "NOT_FROM_ENTRY";
      // steps: origin chain, authorization indicators of its entries, guard indicators, sink, effect
      const steps: Step[] = [...o.steps];
      for (const id of o.endpoint_ids) for (const a of (authorization.get(id) ?? []).slice(0, 3))
        steps.push({ role: "authorization", location: a.location ?? o.location, note: `static indicator (not proof): ${a.indicator} for ${id}` });
      if (guard) for (const k of guard.constraints.filter((x) => !x.invalidated).slice(0, 4))
        steps.push({ role: "validation", location: k.location, note: `${k.side} bound ${k.bound ?? `(unresolved: ${k.bound_text})`}${k.inclusive ? " inclusive" : " exclusive"} on ${k.subject} (${k.how})${k.derived === "arithmetic" ? "; derived value" : ""}` });
      for (const v of via) steps.push({ role: "transform", location: v, note: "passed to repository function that forwards it to the sink" });
      steps.push(sinkStep, effectStep);
      let transposition: FlowOrigin["transposition"] = null;
      if ((o.kind === "REQUEST" || o.kind === "MESSAGE") && o.direct && o.property !== null && sinkField !== null) {
        const sinkMatch = matchIdentifier(lexicon, sinkField);
        const srcLast = lastSeg(o.property);
        const srcWords = identifierWords(srcLast);
        const idWords = srcWords.filter((w) => identifierWordSet.has(w));
        if (sinkMatch.length > 0 && matchIdentifier(lexicon, srcLast).length === 0 && idWords.length > 0)
          transposition = { sink_field: sinkField, source_property: o.property, source_identifier_words: idWords, basis: "NAME_BASED_STATIC" };
      }
      const endpoint_ids = o.endpoint_ids;
      const fo: FlowOrigin = {
        origin_id, kind: o.kind, channel: o.channel, property: o.property, endpoint_ids, consumer_ids: o.consumer_ids, detail: o.detail,
        reachability: reach, steps, hops: o.hops, guard, transposition,
      };
      outOrigins.push(fo);
      const loc0 = c.location;
      const push = (rule_id: FlowRuleResult["rule_id"], status: FlowRuleResult["status"], message: string, basis: FlowRuleResult["evidence_basis"], where: Location = loc0): void => {
        rules.push({ rule_id, status, origin_class, flow_id: flowId, origin_id, location: where, endpoint_ids, message, evidence_basis: basis });
      };
      if (guard) {
        const v = guard.verdict;
        const ctxText = `${c.symbol} → ${hit.callee} (${hit.category}); origin ${o.detail}`;
        const why = guard.reasons.join("; ");
        if (v === "MISSING" || v === "NOT_DOMINATING" || v === "ONE_SIDED" || v === "WEAKER_THAN_HARD")
          push("CDAS-FLOW-ENVELOPE-GUARD", external ? "FAIL" : "INCONCLUSIVE", `${v}: ${ctxText}. ${why}${external ? "" : ". The value's origin is not a resolved request input, so this is not asserted as a defect"}`, "STATIC_DOMINANCE");
        else if (v === "APPROVAL_BYPASS")
          push("CDAS-FLOW-APPROVAL-BYPASS", external ? "FAIL" : "INCONCLUSIVE", `${ctxText}. ${why}`, "STATIC_DOMINANCE");
        else if (v === "BOUND_UNRESOLVED" || v === "UNIT_UNCERTAIN")
          push("CDAS-FLOW-ENVELOPE-GUARD", "NOT_PERFORMED", `${v}: ${ctxText}. ${why}`, "STATIC_DOMINANCE");
      }
      if (transposition && external)
        push("CDAS-FLOW-FIELD-TRANSPOSITION", "INCONCLUSIVE", `${o.kind === "MESSAGE" ? "message" : "request"} property '${transposition.source_property}' (identifier words: ${transposition.source_identifier_words.join(", ")}) is passed unchanged as '${transposition.sink_field}' to ${hit.callee}: an identifier-like name feeds a money/quantity field. Field names alone do not establish that the value is incompatible with the destination (name-based static evidence; observation, not a defect claim)`, "NAME_BASED_STATIC");
    }
    flows.push({
      flow_id: flowId, candidate_id: c.candidate_id, symbol: c.symbol, location: c.location, origin_class,
      sink: { sink_id: hit.sink_id, category: hit.category, callee: hit.callee, location: hit.location },
      via, envelope: c.envelope, spec_request_id: specByCandidate.get(c.candidate_id) ?? null, origins: outOrigins,
    });
  }

  /* ----- coverage ledger ----- */
  const analyses: Analysis[] = [];
  const A = (analysis_id: string, status: Analysis["status"], reason: string, units: string[], deferred_to: string | null = null): void => {
    analyses.push({ analysis_id, status, reason, units: [...new Set(units)].sort(byCodeUnit), deferred_to });
  };
  const nodeUnits = graph.modules.map((m) => m.path);
  if (nodeUnits.length === 0) A("node.dataflow", "NOT_PERFORMED", "no JavaScript/TypeScript sources in scope", []);
  else A("node.dataflow", "PARTIAL", `Syntax-only backward dataflow from ${flows.length} value-bearing sink argument(s) to request/message/constant/configuration/external origins: local aliases, destructuring, coercions, arithmetic, repository functions and relative imports are followed (depth ${MAX_DEPTH}, ${MAX_STEPS} steps). No type checker: property-call receivers, class instances, dynamic dispatch and package code are not resolved. Guard dominance is evaluated only for preceding terminating checks, enclosing branches and repository guard functions`, nodeUnits);
  const unres = flows.flatMap((f) => f.origins.filter((o) => o.kind === "UNRESOLVED").map((o) => `${f.location.path}:${f.location.line} ${f.symbol}: ${o.detail}`));
  if (unres.length) A("node.dataflow.unresolved", "INCONCLUSIVE", "sink values with an origin the tracer could not resolve; this is not evidence that no request input reaches them", unres);
  const ext = flows.flatMap((f) => f.origins.filter((o) => o.kind === "EXTERNAL_CALL").map((o) => `${f.location.path}:${f.location.line} ${f.symbol}: ${o.detail}`));
  if (ext.length) A("node.dataflow.external-calls", "INCONCLUSIVE", "sink values produced by calls whose target type is not resolved (no type information): their provenance (database, remote service, library) is unknown", ext);
  if (budget.n < 0 || flows.some((f) => f.origins.some((o) => o.detail.includes("LIMIT_EXCEEDED"))))
    A("node.dataflow.limits", "INCONCLUSIVE", `an analysis limit was reached (steps ${MAX_STEPS}, depth ${MAX_DEPTH}, origins ${MAX_ORIGINS}, callers ${MAX_CALLERS}); affected flows list the limit as an UNRESOLVED origin`, flows.filter((f) => f.origins.some((o) => o.detail.includes("LIMIT_EXCEEDED"))).map((f) => `${f.location.path}:${f.location.line} ${f.symbol}`));
  if (nodeMissing) A("node.dataflow.candidates-unmapped", "INCONCLUSIVE", `${nodeMissing} value-inventory sink argument(s) could not be mapped back to a syntax node`, []);
  A("node.dataflow.type-information", "NOT_PERFORMED", "no TypeScript Program/type checker is built (it reads project configuration and resolves node_modules): receiver types, overloads, inherited members and aliased imports from packages are not used", nodeUnits, "Stage 8");
  A("node.dataflow.third-party", "NOT_PERFORMED", "Semgrep, njsscan, eslint-plugin-security and CodeQL (JS) execute rule engines/extractors over the reviewed repository (and CodeQL needs a database build): deferred sensors, refused until the Stage 8 sandbox; SARIF they produce can be ingested but none exists", nodeUnits, "Stage 8");
  const hooks = input.endpoints.filter((e) => e.origin === "production" && e.webhook !== null).map((e) => e.endpoint_id);
  if (hooks.length) A("node.webhooks.chain-order", "NOT_PERFORMED", "whether signature verification / replay / idempotency checks dominate payload processing is not computed in Stage 6 (static indicators stay in the inventory); the runtime webhook adversary is Stage 9", hooks, "Stage 9");
  if (input.deferred.csharp.length) A("csharp.dataflow", "NOT_PERFORMED", "C# source→sink dataflow needs a semantic model (compilation) which is refused until the Stage 8 sandbox; Stage 5 is syntax-only", input.deferred.csharp, "Stage 8");
  if (input.deferred.python.length) A("python.dataflow", "NOT_PERFORMED", "Python source→sink dataflow is not implemented: the Stage 5 Python adapter is syntax/structure only (no import resolution, call graph or framework semantics)", input.deferred.python, "Python semantic/data-flow adapter");
  if (input.deferred.cpp.length) A("cpp.dataflow", "NOT_PERFORMED", "C++ source→sink dataflow needs Clang AST / CodeQL semantic analysis (Stage 5B, build steps Stage 8)", input.deferred.cpp, "Stage 5B");
  A("dataflow.runtime", "NOT_PERFORMED", "runtime confirmation of any static path (and of guard behaviour) requires the Stage 8 sandbox and Stage 9 adversaries", [], "Stage 8 / 9");

  rules.sort((a, b) => byCodeUnit(`${a.location.path}:${String(a.location.line ?? 0).padStart(8, "0")}|${a.rule_id}|${a.origin_id}`, `${b.location.path}:${String(b.location.line ?? 0).padStart(8, "0")}|${b.rule_id}|${b.origin_id}`));
  return { flows, rules, analyses: analyses.sort((a, b) => byCodeUnit(a.analysis_id, b.analysis_id)), authorization };
}
