import { hashJson, logSwallowed } from "@cdas/core";
import type { Location } from "@cdas/findings";
import type { Analysis } from "./schemas.js";
import { CATALOG_VERSION, FRAMEWORKS } from "./catalog.js";
import { CPP_ANALYSIS_SCHEMA, CppAnalysisSchema, type CppAnalysis } from "./cpp-schema.js";
import type { CppParser, CppParserIdentity, SyntaxNode } from "./cpp-parser.js";
import {
  CAST_KINDS, CATEGORIES, CLASS_PATTERNS, CPP_RULES_VERSION, CUSTOM_REGISTRAR_NAMES, LATER_STAGE_OBLIGATIONS, METHOD_OBSERVATIONS,
  RELEASE_APIS, RISKY_APIS, ROUTE_PATTERNS, cppRulesHash, type ApiSpec, type CppCategoryId, type RoutePattern,
} from "./cpp-vocab.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 5B analysis core: CDAS rules over a tree-sitter-cpp syntax tree. Pure function of (sources, parser, metadata);
 * `runCppAnalysis` (cpp-run.ts) feeds it from the binding-verified reader. Nothing is preprocessed, built or executed.
 */

export interface CppSourceFile {
  path: string;
  text: string;
  origin_class: "production" | "test";
  language_basis: "cpp-extension" | "ambiguous-header-parsed-as-cpp";
}

export interface CppMetadata {
  /** Catalog framework ids detected from build metadata (Stage 4a `inventory.cpp.network_frameworks`). */
  frameworks: string[];
  flags: { path: string; flag: string }[];
  /** Stage 4a analyses carried through unchanged (compile metadata, include resolution, header language). */
  inherited: Analysis[];
  /** C sources and other native units this analysis does not parse. */
  unparsed_native_units: string[];
}

export interface CppAnalysisInput {
  files: CppSourceFile[];
  parser: CppParser | null;
  parser_unavailable_reason: string | null;
  metadata: CppMetadata;
  binding: { subject_hash: string; binding_hash: string };
  tool: string;
  /** Per-file text size above which a file is not parsed (reported). */
  max_file_bytes: number;
}

type Node = SyntaxNode;
const MAX_ARG_TEXT = 200;
const MAX_OBS_PER_FILE = 2000;

/* ---------- small syntax helpers ---------- */

/** Node wrappers are fresh objects per access: compare by the syntax range. */
const same = (a: Node | null | undefined, b: Node | null | undefined): boolean => a != null && b != null && a.type === b.type && a.startIndex === b.startIndex && a.endIndex === b.endIndex;
const named = (n: Node): Node[] => n.namedChildren.filter((c) => c.type !== "comment");
const lineStarts = (text: string): number[] => {
  const out = [0];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) out.push(i + 1);
  return out;
};
const lineColOf = (starts: number[], offset: number): { line: number; column: number } => {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid]! <= offset) lo = mid; else hi = mid - 1; }
  return { line: lo + 1, column: offset - starts[lo]! + 1 };
};

interface Callee { name: string; scope: string | null; receiver: boolean; qualified: boolean; text: string }

function calleeOf(call: Node): Callee | null {
  let f = call.childForFieldName("function");
  for (let i = 0; f !== null && i < 4; i++) {
    if (f.type === "template_function") { f = f.childForFieldName("name") ?? f.namedChildren[0] ?? null; continue; }
    if (f.type === "parenthesized_expression") { f = f.namedChildren[0] ?? null; continue; }
    break;
  }
  if (f === null) return null;
  if (f.type === "identifier") return { name: f.text, scope: null, receiver: false, qualified: false, text: f.text };
  if (f.type === "qualified_identifier") {
    const nm = f.childForFieldName("name");
    const sc = f.childForFieldName("scope");
    const name = nm === null ? "" : nm.type === "template_function" ? (nm.childForFieldName("name")?.text ?? nm.text) : nm.text;
    const last = sc === null ? "" : (sc.text.replace(/<[^<>]*>/g, "").split("::").filter((s) => s !== "").pop() ?? "");
    return { name, scope: last, receiver: false, qualified: true, text: f.text };
  }
  if (f.type === "field_expression") {
    const fl = f.childForFieldName("field");
    const name = fl === null ? "" : fl.type === "template_method" ? (fl.childForFieldName("name")?.text ?? fl.text) : fl.text;
    return { name, scope: null, receiver: true, qualified: false, text: f.text };
  }
  return null;
}

/**
 * `exact`: the character values are established (route paths use this).
 * `bytes`: the literal's byte length in a plain `char` array is established. That needs an unprefixed
 * literal made only of ASCII source characters, because the source and execution character sets are not
 * known (raw non-ASCII text, prefixes, CR in raw strings and trigraphs all change the byte count).
 */
function stringLiteral(n: Node | undefined): { value: string; exact: boolean; bytes: boolean } | null {
  if (n === undefined) return null;
  if (n.type === "concatenated_string") {
    let v = "", exact = true, bytes = true;
    for (const c of named(n)) { const s = stringLiteral(c); if (s === null) return null; v += s.value; exact = exact && s.exact; bytes = bytes && s.bytes; }
    return { value: v, exact, bytes };
  }
  if (n.type === "call_expression") { // U("..."), _T("..."), TEXT("...") wrappers: character type depends on macros
    const c = calleeOf(n);
    if (c !== null && /^(U|_T|TEXT|L|_TEXT)$/.test(c.name)) {
      const a = argsOf(n);
      const s = a.length === 1 ? stringLiteral(a[0]) : null;
      return s === null ? null : { ...s, bytes: false };
    }
    return null;
  }
  const asciiOnly = !/[^\x00-\x7f]/.test(n.text);
  if (n.type === "raw_string_literal") {
    const m = /^(u8|u|U|L)?R"([^(]*)\(([\s\S]*)\)\2"$/.exec(n.text);
    if (!m) return null;
    const body = m[3]!;
    return { value: body, exact: true, bytes: m[1] === undefined && asciiOnly && !body.includes("\r") && !/\?\?[=/'()!<>-]/.test(body) };
  }
  if (n.type !== "string_literal") return null;
  const m = /^(u8|u|U|L)?"([\s\S]*)"$/.exec(n.text);
  if (!m) return null;
  const d = decode(m[2]!);
  return { value: d.value, exact: d.exact, bytes: d.exact && m[1] === undefined && asciiOnly && !/\?\?[=/'()!<>-]/.test(m[2]!) };
}

function decode(body: string): { value: string; exact: boolean } {
  let out = "", exact = true;
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c !== "\\") { out += c; continue; }
    const d = body[++i];
    if (d === undefined) { exact = false; break; }
    const simple: Record<string, string> = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", f: "\f", v: "\v", "\\": "\\", '"': '"', "'": "'", "?": "?" };
    if (d in simple) { out += simple[d]; continue; }
    if (/[0-7]/.test(d)) { let j = i, s = ""; while (j < body.length && s.length < 3 && /[0-7]/.test(body[j]!)) s += body[j++]; i = j - 1; const ov = parseInt(s, 8); if (ov > 0xff) exact = false; out += String.fromCharCode(ov & 0xff); continue; }
    if (d === "x") { let j = i + 1, s = ""; while (j < body.length && /[0-9a-fA-F]/.test(body[j]!)) s += body[j++]; i = j - 1; const hv = s ? parseInt(s, 16) : 0; if (!s || hv > 0xff) exact = false; out += s ? String.fromCharCode(hv & 0xff) : ""; continue; }
    exact = false; // \u, \U, \N{...} and unknown escapes: byte length not established
    out += "?";
  }
  return { value: out, exact };
}

function argsOf(call: Node): Node[] {
  const a = call.childForFieldName("arguments");
  return a === null ? [] : named(a);
}

function argForm(n: Node): "string-literal" | "identifier" | "number" | "expression" {
  if (stringLiteral(n) !== null) return "string-literal";
  if (n.type === "identifier") return "identifier";
  if (n.type === "number_literal") return "number";
  return "expression";
}

const clip = (s: string): string => (s.length > MAX_ARG_TEXT ? `${s.slice(0, MAX_ARG_TEXT)}…` : s).replace(/\s+/g, " ");

function ancestors(n: Node): Node[] {
  const out: Node[] = [];
  for (let p = n.parent; p !== null; p = p.parent) out.push(p);
  return out;
}

function declaratorName(d: Node | null): { name: string; qualified: string } | null {
  let cur: Node | null = d;
  for (let i = 0; cur !== null && i < 10; i++) {
    if (cur.type === "identifier" || cur.type === "field_identifier" || cur.type === "destructor_name" || cur.type === "operator_name") return { name: cur.text, qualified: cur.text };
    if (cur.type === "qualified_identifier") {
      const nm = cur.childForFieldName("name");
      return { name: nm?.text ?? cur.text, qualified: cur.text };
    }
    if (cur.type === "template_function") { cur = cur.childForFieldName("name"); continue; }
    cur = cur.childForFieldName("declarator") ?? cur.namedChildren.find((c) => c.type.endsWith("declarator") || c.type === "identifier" || c.type === "qualified_identifier") ?? null;
  }
  return null;
}

/**
 * A local's request-derived state at one program point. Syntactic evidence only: CDAS knows what a statement
 * references, not what a called function returns, so `strong` is claimed only for a direct reference chain.
 */
interface Taint {
  name: string; at: Location; strong: boolean;
  /** The state depends on an assignment under conditional control flow or a loop: the value at the use is not established. */
  unresolved: boolean;
  /** The local this value was copied from (null for the handler parameter itself). */
  via: Taint | null;
}
type TaintRefResult = { entry: Taint; strong: boolean };

/**
 * How an expression refers to tainted locals. A reference is STRONG only when it is not reached through a
 * call expression (callee or arguments) and the tainted local itself is strong; a reference through an
 * unresolved call is WEAK because CDAS does not know the call's result depends on that argument.
 */
function taintRef(x: Node, lookup: (id: Node) => Taint | undefined): TaintRefResult | null {
  let weak: TaintRefResult | null = null;
  const walk = (n: Node, viaCall: boolean): TaintRefResult | null => {
    if (n.type === "identifier") {
      const e = lookup(n);
      if (e === undefined) return null;
      const r = { entry: e, strong: !viaCall && e.strong };
      if (r.strong) return r;
      weak ??= r;
      return null;
    }
    const v = viaCall || n.type === "call_expression";
    for (const c of n.namedChildren) { const r = walk(c, v); if (r !== null) return r; }
    return null;
  };
  return walk(x, false) ?? weak;
}

interface TaintEvent { pos: number; value: Node | null; op: string; node: Node; /** A declaration-time value: always in effect from its binding's start. */ uncond?: boolean }
interface TaintBinding { id: number; name: string; scope: Node; declPos: number; events: TaintEvent[]; rootTaint: Taint | null }

const COND_CTX = /^(if_statement|for_statement|for_range_loop|while_statement|do_statement|switch_statement|case_statement|conditional_expression|try_statement|catch_clause|lambda_expression)$/;
const LOOP_CTX = /^(for_statement|for_range_loop|while_statement|do_statement)$/;
const SCOPE_CTX = /^(compound_statement|for_statement|for_range_loop|if_statement|while_statement|switch_statement|lambda_expression|function_definition)$/;
const FN_CTX = /^(lambda_expression|function_definition)$/;

interface LambdaCapture { def: "none" | "value" | "ref"; names: Map<string, "value" | "ref">; nameNodes: Map<string, Node>; inits: Map<string, { right: Node; node: Node }> }
/** Capture list of a lambda: default capture, named captures (by value or `&`), and init-captures. `this` is ignored. */
function captureOf(lambda: Node): LambdaCapture {
  const out: LambdaCapture = { def: "none", names: new Map(), nameNodes: new Map(), inits: new Map() };
  const spec = lambda.children.find((c) => c.type === "lambda_capture_specifier");
  if (spec === undefined) return out;
  let amp = false;
  for (const ch of spec.children) {
    if (ch.type === "&") { amp = true; continue; }
    if (ch.type === "lambda_default_capture") out.def = ch.text.trim() === "&" ? "ref" : "value";
    else if (ch.type === "identifier") { out.names.set(ch.text, amp ? "ref" : "value"); out.nameNodes.set(ch.text, ch); }
    else if (ch.type === "lambda_capture_initializer") {
      const left = ch.childForFieldName("left"), right = ch.childForFieldName("right");
      if (left !== null && right !== null) out.inits.set(left.text, { right, node: ch });
    }
    amp = false;
  }
  return out;
}

/**
 * Flow-ordered local taint model for one handler body. Each declarator is its own binding (so an inner
 * declaration shadows an outer one of the same name); an unconditional reassignment from a value that does
 * not reference the request drops the earlier taint; an assignment under a branch, loop, lambda or short-circuit
 * only makes the later state unresolved (weak). Writes through pointers, members, references, calls and
 * `++`/`--` are not modeled (stated in the ledger). Returns a lookup from an identifier use to its state.
 */
function buildTaintModel(
  a: Node, r: { params: string[]; label: string; paramLoc: Location }, at: (n: Node, symbol: string | null) => Location,
): (id: Node) => Taint | undefined {
  const bindings: TaintBinding[] = [];
  const byName = new Map<string, TaintBinding[]>();
  const add = (name: string, scope: Node, declPos: number, rootTaint: Taint | null): TaintBinding => {
    const b: TaintBinding = { id: bindings.length, name, scope, declPos, events: [], rootTaint };
    bindings.push(b);
    (byName.get(name) ?? byName.set(name, []).get(name)!).push(b);
    return b;
  };
  const rootTaint = (name: string): Taint => ({ name, at: r.paramLoc, strong: true, unresolved: false, via: null });
  for (const p of r.params) add(p, a, a.startIndex, rootTaint(p));
  const scopeOf = (n: Node): Node => ancestors(n).find((x) => SCOPE_CTX.test(x.type) && x.startIndex >= a.startIndex) ?? a;

  for (const d of a.descendantsOfType("declaration")) {
    for (const ch of d.namedChildren) {
      if (same(ch, d.childForFieldName("type"))) continue;
      const nm = declaratorName(ch.type === "identifier" || ch.type.endsWith("declarator") ? ch : null);
      if (!nm) continue;
      const b = add(nm.name, scopeOf(d), ch.startIndex, null);
      const value = ch.type === "init_declarator" ? ch.childForFieldName("value") : null;
      if (value) b.events.push({ pos: ch.endIndex, value, op: "=", node: ch });
    }
  }
  for (const l of a.descendantsOfType("for_range_loop")) {
    const decl = l.childForFieldName("declarator");
    const nm = declaratorName(decl);
    const right = l.childForFieldName("right");
    if (!nm || decl === null) continue;
    const b = add(nm.name, l, decl.startIndex, null);
    if (right) b.events.push({ pos: right.endIndex, value: right, op: "=", node: decl });
  }
  // An init-capture is a variable of the lambda object: its own binding (scope = the lambda body, visible after
  // its initializer) so later assignments to it, and captures of it by nested lambdas, are tracked like locals.
  for (const L of a.descendantsOfType("lambda_expression")) {
    const body = L.childForFieldName("body");
    if (body === null) continue;
    const cap = captureOf(L);
    // A named by-value capture is a distinct variable (the lambda object's copy), initialised from the outer
    // variable's state when the lambda is created; writes in the body then follow ordinary flow order.
    for (const [name, kind] of cap.names) {
      if (kind !== "value") continue;
      const idn = cap.nameNodes.get(name)!;
      const b = add(name, body, body.startIndex, null);
      b.events.push({ pos: body.startIndex, value: idn, op: "=", node: idn, uncond: true });
    }
    for (const [name, init] of cap.inits) {
      const b = add(name, body, init.node.endIndex, null);
      b.events.push({ pos: init.node.endIndex, value: init.right, op: "=", node: init.node, uncond: true });
    }
  }
  for (const p of a.descendantsOfType("parameter_declaration")) {
    const fn = ancestors(p).find((x) => FN_CTX.test(x.type));
    if (!fn || same(fn, a)) continue; // the handler's own parameters are the roots above
    const nm = declaratorName(p.childForFieldName("declarator"));
    if (nm) add(nm.name, fn, p.startIndex, null); // a nested function's parameter shadows, carries no taint
  }

  /** The innermost binding of `name` visible at `pos`: declared at or before it, scope containing it. */
  const resolve = (name: string, pos: number): TaintBinding | undefined => {
    let best: TaintBinding | undefined;
    for (const b of byName.get(name) ?? []) {
      if (b.declPos > pos || !(b.scope.startIndex <= pos && pos < b.scope.endIndex)) continue;
      if (best === undefined || b.declPos > best.declPos) best = b;
    }
    return best;
  };
  for (const asg of a.descendantsOfType("assignment_expression")) {
    const l = asg.childForFieldName("left"), rv = asg.childForFieldName("right");
    if (!l || !rv || l.type !== "identifier") continue;
    const b = resolve(l.text, l.startIndex);
    if (b) b.events.push({ pos: asg.endIndex, value: rv, op: asg.childForFieldName("operator")?.text ?? "=", node: asg });
  }
  for (const b of bindings) b.events.sort((x, y) => x.pos - y.pos);

  /** Is the node under control flow that may skip it, relative to where the binding lives? */
  const conditional = (b: TaintBinding, n: Node): boolean => {
    for (const an of ancestors(n)) {
      if (same(an, b.scope)) return false;
      if (COND_CTX.test(an.type)) return true;
      if (an.type === "binary_expression") {
        const op = an.childForFieldName("operator")?.text;
        if (op === "&&" || op === "||") return true;
      }
    }
    return false;
  };

  const cache = new Map<string, Taint | undefined>();
  const busy = new Set<string>();
  const mk = (b: TaintBinding, ev: TaintEvent, ref: TaintRefResult, unresolved: boolean): Taint => ({
    name: b.name, at: at(ev.node, b.name), strong: ref.strong && !unresolved, unresolved: unresolved || ref.entry.unresolved, via: ref.entry,
  });
  const lookupCache = new Map<number, Taint | undefined>();
  const lookupBusy = new Set<number>();
  const lookup = (id: Node): Taint | undefined => {
    const key = id.startIndex;
    if (lookupCache.has(key)) return lookupCache.get(key);
    if (lookupBusy.has(key)) return { name: id.text, at: r.paramLoc, strong: false, unresolved: true, via: rootTaint(r.params[0] ?? id.text) }; // cyclic dependence
    lookupBusy.add(key);
    const v = lookupUncached(id);
    lookupBusy.delete(key);
    lookupCache.set(key, v);
    return v;
  };
  /**
   * Resolve a use through any nested lambdas between it and the binding. A lambda sees an outer local only if
   * its capture list (or default capture) captures it; an init-capture introduces its own variable.
   */
  function lookupUncached(id: Node): Taint | undefined {
    const b = resolve(id.text, id.startIndex);
    const chain: Node[] = []; // lambdas strictly between the use and the binding scope, innermost first
    for (const an of ancestors(id)) {
      if (b !== undefined && same(an, b.scope)) break;
      if (same(an, a)) break;
      if (an.type === "lambda_expression") {
        const body = an.childForFieldName("body"); // a use in the capture list is evaluated outside the lambda
        if (body !== null && id.startIndex >= body.startIndex && id.endIndex <= body.endIndex) chain.push(an);
      }
    }
    if (chain.length === 0) return b === undefined ? undefined : stateAt(b, id);
    const refKinds: string[] = [];
    for (const L of chain) {
      const cap = captureOf(L);
      const kind = cap.names.get(id.text) ?? cap.def;
      if (kind === "none") return undefined; // not captured: the name does not refer to the handler's local
      refKinds.push(kind);
    }
    if (b === undefined) return undefined;
    const outer = chain[chain.length - 1]!;
    let cur = stateAt(b, outer); // the value when the outermost lambda is created
    const anyRef = refKinds.includes("ref");
    for (const ev of b.events) {
      if (ev.pos <= outer.startIndex) continue;
      const inside = ev.node.startIndex >= outer.startIndex && ev.node.endIndex <= outer.endIndex;
      if (!inside && !anyRef) continue; // a by-value copy is not affected by later outer writes
      if (!anyRef && ev.pos > id.startIndex) continue; // a write after this use cannot change what it reads
      const rhs = ev.value === null ? null : taintRef(ev.value, lookup);
      if (rhs !== null) cur = { name: b.name, at: at(ev.node, b.name), strong: false, unresolved: true, via: rhs.entry };
      else if (cur !== undefined) cur = { ...cur, strong: false, unresolved: true }; // may be overwritten before the lambda runs
    }
    return cur;
  }
  function stateAt(b: TaintBinding, use: Node): Taint | undefined {
    const key = `${b.id}:${use.startIndex}`;
    if (cache.has(key)) return cache.get(key);
    if (busy.has(key)) return { name: b.name, at: r.paramLoc, strong: false, unresolved: true, via: rootTaint(r.params[0] ?? b.name) }; // cyclic loop-carried dependence
    busy.add(key);
    let cur: Taint | undefined = b.rootTaint ?? undefined;
    for (const ev of b.events) {
      if (ev.pos > use.startIndex) break;
      const rhs = ev.value === null ? null : taintRef(ev.value, lookup);
      const cond = ev.uncond === true ? false : conditional(b, ev.node);
      if (rhs !== null) cur = mk(b, ev, rhs, cond);
      else if (ev.op !== "=") continue; // compound assignment with a clean operand keeps the previous state
      else if (cond) cur = cur === undefined ? undefined : { ...cur, strong: false, unresolved: true }; // clearing is not established
      else cur = undefined; // unconditional overwrite with a value that does not reference the request
    }
    // A use inside a loop can see an assignment that appears later in that loop on a following iteration.
    const loops: Node[] = [];
    for (const an of ancestors(use)) {
      if (same(an, b.scope)) break;
      if (LOOP_CTX.test(an.type)) loops.push(an);
    }
    if (loops.length) {
      for (const ev of b.events) {
        if (ev.pos <= use.startIndex || ev.value === null) continue;
        if (!loops.some((l) => ev.node.startIndex >= l.startIndex && ev.node.endIndex <= l.endIndex)) continue;
        const rhs = taintRef(ev.value, lookup);
        if (rhs !== null) cur = mk(b, ev, rhs, true);
      }
    }
    busy.delete(key);
    cache.set(key, cur);
    return cur;
  }
  return lookup;
}

interface FnInfo {
  file: string; node: Node; name: string; qualified: string; params: { name: string; type: string }[];
  location: Location; body: Node | null; extern_c: boolean;
}

function paramsOf(declarator: Node | null): { name: string; type: string }[] {
  if (declarator === null) return [];
  const list = declarator.type === "parameter_list" ? declarator : declarator.descendantsOfType("parameter_list")[0];
  if (!list) return [];
  const out: { name: string; type: string }[] = [];
  for (const p of named(list)) {
    if (p.type !== "parameter_declaration" && p.type !== "optional_parameter_declaration") continue;
    const d = p.childForFieldName("declarator");
    const id = d === null ? null : (d.type === "identifier" ? d : d.descendantsOfType("identifier")[0] ?? null);
    const type = p.childForFieldName("type")?.text ?? "";
    out.push({ name: id?.text ?? "", type });
  }
  return out;
}

function functionDeclarator(def: Node): Node | null {
  let d = def.childForFieldName("declarator");
  for (let i = 0; d !== null && i < 8; i++) {
    if (d.type === "function_declarator") return d;
    d = d.childForFieldName("declarator");
  }
  return null;
}

/* ---------- analysis ---------- */

interface FileCtx {
  src: CppSourceFile; root: Node | null; starts: number[]; includes: string[];
  conditional: boolean; macros: Set<string>;
  /** Repository macros whose replacement text names a catalog registration macro/function. */
  wrappers: Map<string, string>;
}

export function analyzeCppSources(input: CppAnalysisInput): CppAnalysis {
  const files: CppAnalysis["files"] = [];
  const routes: CppAnalysis["routes"] = [];
  const classEntries: CppAnalysis["class_entries"] = [];
  const customRegs: CppAnalysis["custom_registrations"] = [];
  const boundaries: CppAnalysis["boundaries"] = [];
  const observations: CppAnalysis["observations"] = [];
  const rules: CppAnalysis["rules"] = [];
  const ctxs: FileCtx[] = [];
  const trees: { delete(): void }[] = [];
  const fns: FnInfo[] = [];
  const definedNames = new Set<string>(); // functions and macros defined in the repository
  const declaredNames = new Set<string>(); // names declared without necessarily being defined (prototypes, using, members, aliases)
  const sorted = [...input.files].sort((a, b) => byCodeUnit(a.path, b.path));

  /* ----- pass 1: parse, includes, macros, functions ----- */
  for (const src of sorted) {
    const starts = lineStarts(src.text);
    const rec = { path: src.path, language_basis: src.language_basis, origin_class: src.origin_class, status: "NOT_PARSED" as CppAnalysis["files"][number]["status"], error_count: 0, first_error_line: null as number | null, conditional_compilation: false, includes: [] as string[], reason: null as string | null };
    const ctx: FileCtx = { src, root: null, starts, includes: [], conditional: false, macros: new Set(), wrappers: new Map() };
    ctxs.push(ctx);
    files.push(rec);
    if (input.parser === null) { rec.reason = input.parser_unavailable_reason ?? "parser unavailable"; continue; }
    if (Buffer.byteLength(src.text, "utf8") > input.max_file_bytes) { rec.reason = `file exceeds the C++ parse size limit (${input.max_file_bytes} bytes)`; continue; }
    let tree;
    try { tree = input.parser.parse(src.text); } catch (e) { logSwallowed("cpp_analysis.analyze_cpp_sources_failed", e, {}, "INFO");  rec.reason = `parser failed: ${e instanceof Error ? e.message : String(e)}`; continue; }
    if (tree === null) { rec.reason = "parser returned no tree"; continue; }
    trees.push(tree);
    ctx.root = tree.root;
    const errs: Node[] = [];
    const walkErr = (n: Node): void => {
      if (n.isError || n.isMissing) { errs.push(n); return; }
      if (n.hasError) for (const c of n.children) walkErr(c);
    };
    if (tree.root.hasError) walkErr(tree.root);
    rec.error_count = errs.length;
    rec.first_error_line = errs.length ? lineColOf(starts, errs[0]!.startIndex).line : null;
    rec.status = errs.length ? "PARSED_WITH_ERRORS" : "PARSED";
    for (const inc of tree.root.descendantsOfType("preproc_include")) {
      const p = inc.childForFieldName("path");
      if (p) ctx.includes.push(p.text.replace(/^[<"]|[>"]$/g, ""));
    }
    rec.includes = [...new Set(ctx.includes)].sort(byCodeUnit);
    ctx.conditional = tree.root.descendantsOfType(["preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef"]).length > 0;
    rec.conditional_compilation = ctx.conditional;
    for (const m of tree.root.descendantsOfType(["preproc_def", "preproc_function_def"])) {
      const nm = m.childForFieldName("name");
      if (nm) {
        ctx.macros.add(nm.text); definedNames.add(nm.text);
        const body = m.childForFieldName("value")?.text ?? "";
        const hit = ROUTE_PATTERNS.flatMap((p) => p.callee).find((n) => n.length > 5 && new RegExp(`\\b${n}\\b`).test(body));
        if (hit) ctx.wrappers.set(nm.text, hit);
      }
    }
    // Declarations without definitions (prototypes, using-declarations, members, aliases, enumerators) can also
    // change what an unqualified name resolves to; collect them so name-based rules can refuse to conclude.
    for (const d of tree.root.descendantsOfType(["declaration", "field_declaration", "parameter_declaration", "type_definition"])) {
      for (const ch of d.namedChildren) {
        if (same(ch, d.childForFieldName("type"))) continue;
        const dn = declaratorName(ch.type === "identifier" || ch.type === "field_identifier" || ch.type.endsWith("declarator") ? ch : null);
        if (dn) { declaredNames.add(dn.name); declaredNames.add(dn.qualified); }
      }
    }
    for (const u of tree.root.descendantsOfType("using_declaration")) {
      const m = /([A-Za-z_]\w*)\s*;?\s*$/.exec(u.text);
      if (m) declaredNames.add(m[1]!);
    }
    for (const a of tree.root.descendantsOfType(["alias_declaration", "enumerator", "namespace_alias_definition"])) {
      const nm = a.childForFieldName("name");
      if (nm) declaredNames.add(nm.text);
    }
    for (const def of tree.root.descendantsOfType("function_definition")) {
      const decl = functionDeclarator(def);
      const nm = declaratorName(def.childForFieldName("declarator"));
      if (!nm) continue;
      const lc = lineColOf(starts, def.startIndex);
      const external = ancestors(def).some((a) => a.type === "linkage_specification" && /^"C"$/.test(a.childForFieldName("value")?.text ?? ""));
      fns.push({ file: src.path, node: def, name: nm.name, qualified: nm.qualified, params: paramsOf(decl), location: { path: src.path, line: lc.line, column: lc.column, symbol: nm.qualified }, body: def.childForFieldName("body"), extern_c: external });
      definedNames.add(nm.name);
    }
  }
  const fnByName = new Map<string, FnInfo[]>();
  for (const f of fns) for (const k of new Set([f.name, f.qualified])) (fnByName.get(k) ?? fnByName.set(k, []).get(k)!).push(f);

  const loc = (c: FileCtx, n: Node, symbol: string | null = null): Location => {
    const lc = lineColOf(c.starts, n.startIndex);
    return { path: c.src.path, line: lc.line, column: lc.column, symbol };
  };
  const enclosingFn = (n: Node): Node | null => ancestors(n).find((a) => a.type === "function_definition") ?? null;
  const fnLabel = (n: Node): string | null => {
    const f = enclosingFn(n);
    return f === null ? null : (declaratorName(f.childForFieldName("declarator"))?.qualified ?? null);
  };
  const inConditional = (n: Node): boolean => ancestors(n).some((a) => /^preproc_(if|ifdef|elif|elifdef|else)$/.test(a.type));

  const frameworkIdsDetected = new Set(input.metadata.frameworks);
  const corroborate = (c: FileCtx, framework: string, hints: string[]): string[] => {
    const out: string[] = [];
    for (const inc of c.includes) if (hints.some((h) => inc.toLowerCase().includes(h.toLowerCase()))) { out.push(`include:${inc}`); break; }
    if (frameworkIdsDetected.has(framework)) out.push(`build-metadata:${framework}`);
    return out;
  };

  /* handler roots for local request-derived tracking: node start index (per file) → request-like parameter names */
  const roots = new Map<string, { params: string[]; label: string; paramLoc: Location }>();
  const rootKey = (path: string, n: Node): string => `${path}:${n.startIndex}`;
  const addRoot = (c: FileCtx, n: Node, params: { name: string; type: string }[], label: string): void => {
    const named = params.filter((p) => p.name !== "");
    const reqLike = named.filter((p) => /request|\breq\b|HttpRequest|IncomingMessage/i.test(`${p.type} ${p.name}`));
    const chosen = reqLike.length ? reqLike : named.slice(0, 1);
    if (!chosen.length) return;
    roots.set(rootKey(c.src.path, n), { params: chosen.map((p) => p.name), label, paramLoc: loc(c, n, chosen[0]!.name) });
  };

  /* ----- pass 2: routes, class entries, custom registrations, boundaries ----- */
  const handlerOf = (c: FileCtx, arg: Node | undefined, label: string): CppAnalysis["routes"][number]["handler"] => {
    if (arg === undefined) return { kind: "none", name: null, location: null };
    if (arg.type === "lambda_expression") {
      const decl = arg.childForFieldName("declarator");
      addRoot(c, arg, paramsOf(decl), label);
      return { kind: "inline", name: null, location: loc(c, arg) };
    }
    let nm: string | null = null;
    if (arg.type === "identifier" || arg.type === "qualified_identifier") nm = arg.text;
    else if (arg.type === "pointer_expression") { const a = arg.childForFieldName("argument"); if (a && (a.type === "identifier" || a.type === "qualified_identifier")) nm = a.text; }
    else if (arg.type === "call_expression") {
      const cl = calleeOf(arg);
      if (cl && /^(bind|mem_fn|bind_front)$/.test(cl.name)) {
        const first = argsOf(arg)[0];
        const inner = first && first.type === "pointer_expression" ? first.childForFieldName("argument") : first;
        if (inner && (inner.type === "identifier" || inner.type === "qualified_identifier")) nm = inner.text;
      }
    }
    if (nm === null) return { kind: "unresolved", name: clip(arg.text), location: null };
    const cand = fnByName.get(nm) ?? fnByName.get(nm.split("::").pop()!) ?? [];
    const distinct = [...new Set(cand.map((f) => `${f.file}:${f.location.line}`))];
    if (distinct.length === 1) {
      const f = cand[0]!;
      const fc = ctxs.find((x) => x.src.path === f.file);
      if (fc) addRoot(fc, f.node, f.params, label);
      return { kind: "function", name: nm, location: f.location };
    }
    return { kind: "named", name: nm, location: null };
  };

  const methodFor = (p: RoutePattern, call: Node, callee: Callee, args: Node[]): string | null => {
    const m = p.method;
    if (m.fixed) return m.fixed;
    if (m.from_callee === "upper") return callee.name === "del" ? "DELETE" : callee.name.toUpperCase();
    if (m.from_callee === "suffix") return callee.name.replace(/^http_/, "").toUpperCase();
    if (m.arg !== undefined && args[m.arg]) {
      const s = stringLiteral(args[m.arg]);
      if (s) return s.value.toUpperCase();
      const mm = /(?:^|::)([A-Za-z]+)$/.exec(args[m.arg]!.text.trim());
      return mm ? mm[1]!.toUpperCase() : null;
    }
    if (p.framework === "drogon") {
      const rest = args.slice(p.id === "drogon.registerHandler" ? 2 : 2).map((a) => a.text).join(" ");
      const found = [...rest.matchAll(/\b(Get|Post|Put|Delete|Patch|Options|Head)\b/g)].map((x) => x[1]!.toUpperCase());
      return found.length ? [...new Set(found)].join(",") : null;
    }
    if (m.chain) { /* resolved by the curried chain walk */ return null; }
    void call;
    return null;
  };

  const seenRoute = new Set<string>();
  const routeCallees = new Map<string, RoutePattern[]>();
  for (const p of ROUTE_PATTERNS) for (const n of p.callee) (routeCallees.get(n) ?? routeCallees.set(n, []).get(n)!).push(p);
  const customNames = new Set(CUSTOM_REGISTRAR_NAMES);
  const catalogCpp = new Set(FRAMEWORKS.filter((f) => f.language === "cpp").map((f) => f.id));

  for (const c of ctxs) {
    if (c.root === null) continue;
    let obsInFile = 0;
    const calls = c.root.descendantsOfType("call_expression");
    for (const call of calls) {
      const callee = calleeOf(call);
      if (callee === null) continue;
      const args = argsOf(call);

      /* route patterns */
      const patterns = routeCallees.get(callee.name) ?? [];
      let matchedRoute = false;
      for (const p of patterns) {
        if (p.scope !== undefined && callee.scope !== p.scope) continue;
        if (p.scope === undefined && p.receiver === true && !callee.receiver) continue;
        if (p.receiver !== true && p.scope === undefined && (callee.receiver)) continue;
        const pathArg = p.path_arg === null ? undefined : args[p.path_arg];
        const pathLit = pathArg === undefined ? null : stringLiteral(pathArg);
        const pathLike = pathLit !== null && /^(\/|\*|\^|https?:|wss?:|tcp:|\()/.test(pathLit.value.trim() === "" ? "x" : pathLit.value);
        const corro = corroborate(c, p.framework, p.includes);
        // A generic method name is only a route when the path argument is route-shaped or the framework is corroborated.
        if (p.mechanism !== "macro" && p.path_arg !== null && !pathLike && corro.length === 0) continue;
        if (p.mechanism !== "macro" && p.path_arg !== null && pathArg === undefined) continue;
        let handlerArg: Node | undefined = p.handler_arg === null || p.shape === "curried" ? undefined : args[p.handler_arg];
        let method = methodFor(p, call, callee, args);
        if (p.shape === "curried") { // NAME(args).methods(...)(handler)
          let cur: Node = call;
          const methods: string[] = [];
          for (let i = 0; i < 8; i++) {
            const par = cur.parent;
            if (par && par.type === "field_expression" && same(par.childForFieldName("argument"), cur)) {
              const callUp = par.parent;
              if (callUp && callUp.type === "call_expression" && same(callUp.childForFieldName("function"), par)) {
                if (p.method.chain && par.childForFieldName("field")?.text === p.method.chain) {
                  for (const a of argsOf(callUp)) { const mm = /"([A-Za-z]+)"\s*_method|HTTPMethod::([A-Za-z]+)/.exec(a.text); if (mm) methods.push((mm[1] ?? mm[2])!.toUpperCase()); }
                }
                cur = callUp; continue;
              }
            }
            if (par && par.type === "call_expression" && same(par.childForFieldName("function"), cur)) { handlerArg = argsOf(par)[0]; }
            break;
          }
          if (methods.length) method = [...new Set(methods)].join(",");
          else if (p.method.chain) method = null;
        }
        const key = `${c.src.path}:${call.startIndex}:${p.id}`;
        if (seenRoute.has(key)) continue;
        seenRoute.add(key);
        matchedRoute = true;
        const label = `${p.framework} ${p.callee.length === 1 ? callee.name : callee.name}${pathLit ? ` ${pathLit.value}` : ""}`;
        const handler = p.handler_arg === null && p.shape !== "curried" ? { kind: "none" as const, name: null, location: null } : handlerOf(c, handlerArg, label);
        const reasons: string[] = [];
        if (corro.length === 0) reasons.push(`name matches ${p.framework} (${callee.name}) but the framework is not corroborated by an include in this file or by build metadata: a same-named function or macro cannot be excluded`);
        if (c.macros.has(callee.name)) reasons.push(`'${callee.name}' is defined as a macro in the repository: its expansion is not evaluated (no preprocessor)`);
        if (p.mechanism === "macro" && !c.macros.has(callee.name) && corro.length === 0) reasons.push("macro-driven registration: the macro definition is not visible");
        if (inConditional(call)) reasons.push("inside a conditional-compilation block: may be inactive in some configurations");
        if (p.path_arg !== null && pathLit === null) reasons.push("route path is not a string literal");
        if (p.path_arg !== null && pathLit !== null && !pathLit.exact) reasons.push("route path contains escapes whose value is not established");
        if (p.path_arg === null && p.kind !== "transport" && p.id !== "grpc.register-service") reasons.push("no per-route path in this registration form: routing happens inside the handler or at the listener, which is not resolved statically");
        if (handler.kind === "unresolved" || handler.kind === "named") reasons.push(`handler '${handler.name ?? "?"}' is not resolved to a single function definition in scope`);
        if (p.id === "cpprestsdk.support") reasons.push("the route path is the http_listener URI, which is not linked to this handler statically");
        const classified = reasons.length === 0;
        const route_id = `CPPR-${hashJson({ p: p.id, path: c.src.path, at: call.startIndex }).slice(0, 16)}`;
        routes.push({
          route_id, pattern_id: p.id, framework: p.framework, kind: p.kind, mechanism: p.mechanism, callee: callee.name,
          method, path: pathLit ? pathLit.value : null, handler, location: loc(c, call, fnLabel(call)), origin_class: c.src.origin_class,
          status: classified ? "CLASSIFIED" : "INCONCLUSIVE", corroboration: corro, reasons, evidence_basis: "NAME_BASED_STATIC",
        });
      }
      if (matchedRoute) continue;

      /* custom / unrecognized registrars: literal route-shaped path to a registrar-like name */
      const wrapped = ctxs.map((x) => x.wrappers.get(callee.name)).find((x) => x !== undefined);
      if (wrapped !== undefined && !callee.receiver) {
        const idx = args.findIndex((a) => stringLiteral(a) !== null);
        customRegs.push({
          registration_id: `CPPC-${hashJson({ path: c.src.path, at: call.startIndex }).slice(0, 16)}`, callee: callee.text, path: idx === -1 ? "" : stringLiteral(args[idx])!.value,
          location: loc(c, call, fnLabel(call)), origin_class: c.src.origin_class, status: "INCONCLUSIVE",
          reasons: [`'${callee.name}' is a repository macro whose replacement text names ${wrapped}: its expansion is not evaluated (no preprocessor), so the registration is not counted as an endpoint`],
        });
      } else if (customNames.has(callee.name.toLowerCase())) {
        const idx = args.findIndex((a) => { const s = stringLiteral(a); return s !== null && /^\//.test(s.value); });
        if (idx !== -1 && idx <= 2) {
          const s = stringLiteral(args[idx])!;
          customRegs.push({
            registration_id: `CPPC-${hashJson({ path: c.src.path, at: call.startIndex }).slice(0, 16)}`, callee: callee.text, path: s.value,
            location: loc(c, call, fnLabel(call)), origin_class: c.src.origin_class, status: "INCONCLUSIVE",
            reasons: ["registrar is not in the C++ framework catalog patterns: a custom routing abstraction or an unsupported framework; not counted as an endpoint"],
          });
        }
      }
    }

    /* class entries */
    for (const cls of c.root.descendantsOfType(["class_specifier", "struct_specifier"])) {
      const nameNode = cls.childForFieldName("name");
      const base = cls.namedChildren.find((x) => x.type === "base_class_clause");
      if (!nameNode || !base) continue;
      const bases = base.namedChildren.filter((x) => x.type !== "access_specifier" && x.type !== "virtual").map((x) => x.text.replace(/<[\s\S]*$/, "").split("::").pop()!.trim());
      for (const p of CLASS_PATTERNS) {
        const hit = bases.filter((b) => p.bases.some((pb) => (pb.endsWith("_") ? b.startsWith(pb) : b === pb)));
        if (!hit.length) continue;
        const corro = corroborate(c, p.framework, p.includes);
        const body = cls.childForFieldName("body");
        const methods = (body ? body.descendantsOfType("function_definition") : []).map((m) => declaratorName(m.childForFieldName("declarator"))?.name ?? "").filter((x) => x !== "");
        const out = fns.filter((f) => f.qualified.startsWith(`${nameNode.text}::`)).map((f) => f.name);
        const all = [...new Set([...methods, ...out])].sort(byCodeUnit);
        const reasons: string[] = [];
        if (corro.length === 0) reasons.push(`base '${hit[0]}' matches ${p.framework} but the framework is not corroborated by an include or build metadata`);
        if (inConditional(cls)) reasons.push("inside a conditional-compilation block");
        if (!catalogCpp.has(p.framework)) reasons.push("framework id not in the catalog");
        if (p.entry_methods.length) {
          const entry = all.filter((m) => p.entry_methods.includes(m));
          if (!entry.length) reasons.push(`none of the expected entry methods (${p.entry_methods.join(", ")}) is defined in this class or its out-of-line definitions`);
          for (const f of fns.filter((x) => x.file === c.src.path && x.qualified.startsWith(`${nameNode.text}::`) && p.entry_methods.includes(x.name))) addRoot(c, f.node, f.params, `${p.framework} ${nameNode.text}::${f.name}`);
          for (const m of body ? body.descendantsOfType("function_definition") : []) {
            const nm = declaratorName(m.childForFieldName("declarator"))?.name;
            if (nm && p.entry_methods.includes(nm)) addRoot(c, m, paramsOf(functionDeclarator(m)), `${p.framework} ${nameNode.text}::${nm}`);
          }
        }
        classEntries.push({
          entry_id: `CPPK-${hashJson({ p: p.id, path: c.src.path, at: cls.startIndex }).slice(0, 16)}`, pattern_id: p.id, framework: p.framework, kind: p.kind,
          class_name: nameNode.text, bases, methods: all, location: loc(c, cls, nameNode.text), origin_class: c.src.origin_class,
          status: reasons.length ? "INCONCLUSIVE" : "CLASSIFIED", reasons,
        });
      }
    }

    /* native boundaries */
    const seenB = new Set<string>();
    const addBoundary = (kind: CppAnalysis["boundaries"][number]["kind"], name: string, params: string[], n: Node, basis: "SYNTAX_STRUCTURE" | "NAME_BASED_STATIC"): void => {
      const k = `${kind}:${c.src.path}:${n.startIndex}`;
      if (seenB.has(k)) return;
      seenB.add(k);
      boundaries.push({ boundary_id: `CPPB-${hashJson({ kind, path: c.src.path, at: n.startIndex }).slice(0, 16)}`, kind, name, parameters: params.map((p) => clip(p)), location: loc(c, n, name), origin_class: c.src.origin_class, evidence_basis: basis });
    };
    for (const ls of c.root.descendantsOfType("linkage_specification")) {
      if (ls.childForFieldName("value")?.text !== '"C"') continue;
      const body = ls.childForFieldName("body");
      const items = body === null ? [] : body.type === "declaration_list" ? named(body) : [body];
      for (const it of items) {
        const decls = it.type === "function_definition" ? [it] : it.type === "declaration" ? [it] : [];
        for (const d of decls) {
          const fd = d.type === "function_definition" ? functionDeclarator(d) : d.descendantsOfType("function_declarator")[0] ?? null;
          const nm = declaratorName(fd ?? d.childForFieldName("declarator"));
          if (!nm || fd === null) continue;
          addBoundary("EXTERN_C", nm.qualified, paramsOf(fd).map((p) => `${p.type} ${p.name}`.trim()), d, "SYNTAX_STRUCTURE");
        }
      }
    }
    for (const def of c.root.descendantsOfType("function_definition")) {
      const body = def.childForFieldName("body");
      const header = c.src.text.slice(def.startIndex, body ? body.startIndex : def.endIndex);
      const nm = declaratorName(def.childForFieldName("declarator"));
      if (!nm) continue;
      const fd = functionDeclarator(def);
      const ps = paramsOf(fd).map((p) => `${p.type} ${p.name}`.trim());
      if (/__declspec\s*\(\s*dllexport\s*\)|visibility\s*\(\s*"default"\s*\)/.test(header)) addBoundary("EXPORT_ATTRIBUTE", nm.qualified, ps, def, "SYNTAX_STRUCTURE");
      if (/\bJNIEXPORT\b/.test(header) || /^Java_\w+/.test(nm.name)) addBoundary("JNI", nm.qualified, ps, def, "NAME_BASED_STATIC");
    }
    for (const call of calls) {
      const cl = calleeOf(call);
      if (cl === null || cl.receiver) continue;
      if (/^(NAPI_MODULE|NODE_API_MODULE|NAPI_MODULE_INIT|NODE_MODULE|NODE_MODULE_INIT|NAN_MODULE_INIT)$/.test(cl.name)) addBoundary("NODE_ADDON", cl.name, argsOf(call).map((a) => a.text), call, "NAME_BASED_STATIC");
      else if (cl.name === "PYBIND11_MODULE") addBoundary("PYBIND11", cl.name, argsOf(call).map((a) => a.text), call, "NAME_BASED_STATIC");
    }

    /* ----- observations ----- */
    const taintCache = new Map<string, { lookup: (id: Node) => Taint | undefined; root: { params: string[]; label: string; paramLoc: Location } } | null>();
    const taintFor = (n: Node): { lookup: (id: Node) => Taint | undefined; root: { params: string[]; label: string; paramLoc: Location } } | null => {
      for (const a of [n, ...ancestors(n)]) {
        const r = roots.get(rootKey(c.src.path, a));
        if (!r) continue;
        const key = rootKey(c.src.path, a);
        if (taintCache.has(key)) return taintCache.get(key)!;
        const v = { lookup: buildTaintModel(a, r, (nn, sym) => loc(c, nn, sym)), root: r };
        taintCache.set(key, v);
        return v;
      }
      return null;
    };

    const pushObs = (spec: ApiSpec, kind: string, api: string, n: Node, argNodes: Node[], detail: string, basis: "NAME_BASED_STATIC" | "SYNTAX_STRUCTURE", sizeArith: boolean): void => {
      if (obsInFile++ >= MAX_OBS_PER_FILE) return;
      const t = taintFor(n);
      const derived: number[] = [];
      const related: number[] = [];
      const path: CppAnalysis["observations"][number]["path"] = [];
      if (t) {
        const refs = argNodes.map((a) => taintRef(a, t.lookup));
        refs.forEach((r, i) => { if (r !== null) (r.strong ? derived : related).push(i); });
        const pick = derived[0] ?? related[0];
        if (pick !== undefined) {
          const ref = refs[pick]!;
          const chain: Taint[] = [];
          for (let cur: Taint | null = ref.entry; cur !== null && chain.length < 8; cur = cur.via) chain.unshift(cur);
          path.push({ role: "source", location: t.root.paramLoc, note: `handler parameter '${chain[0]!.name}' of ${t.root.label}` });
          for (const e of chain.slice(1)) {
            const from = e.via!.name;
            const note = e.strong ? `local '${e.name}' derived from '${from}' (syntactic reference)`
              : e.unresolved ? `local '${e.name}' may hold data derived from '${from}': an assignment under branch/loop control flow means its value at the sink is not established`
                : `local '${e.name}' holds the result of a call that references '${from}' (unresolved: dependence of the result on that argument is not established)`;
            path.push({ role: "transform", location: e.at, note });
          }
          const why = ref.entry.unresolved ? "request-related candidate: the value depends on control flow that is not resolved" : "request-related candidate: reached only through unresolved call results";
          path.push({ role: "sink", location: loc(c, n, fnLabel(n)), note: ref.strong ? `${api}(…) argument ${pick}` : `${api}(…) argument ${pick} (${why})` });
        }
      }
      const at = loc(c, n, fnLabel(n));
      observations.push({
        observation_id: `CPPO-${hashJson({ k: kind, api, path: c.src.path, at: n.startIndex }).slice(0, 16)}`,
        category: spec.category, kind, api, location: at, function: fnLabel(n), origin_class: c.src.origin_class,
        arguments: argNodes.map((a, i) => ({ index: i, text: clip(a.text), form: argForm(a) })),
        request_derived: derived, request_related: related, size_arithmetic: sizeArith, detail, evidence_basis: basis, status: "OBSERVATION", path,
      });
    };
    const hasArithmetic = (n: Node | undefined): boolean => {
      if (n === undefined) return false;
      const bins = [...n.descendantsOfType("binary_expression"), ...(n.type === "binary_expression" ? [n] : [])];
      return bins.some((b) => {
        const op = b.childForFieldName("operator")?.text ?? "";
        if (!["*", "+", "<<"].includes(op)) return false;
        const ids = b.descendantsOfType("identifier").filter((id) => !ancestors(id).some((a) => a.type === "sizeof_expression" && a.startIndex >= b.startIndex));
        return ids.length > 0;
      });
    };

    for (const call of calls) {
      const cl = calleeOf(call);
      if (cl === null) continue;
      const args = argsOf(call);
      const std = !cl.receiver && (!cl.qualified || cl.scope === "std" || cl.scope === "");
      const spec = std ? RISKY_APIS[cl.name] : undefined;
      if (spec) {
        let kind = spec.kind;
        let detail = spec.note;
        let size = false;
        if (spec.size !== undefined) {
          size = hasArithmetic(args[spec.size]);
          if (args[spec.size] !== undefined && argForm(args[spec.size]!) !== "number" && !/^sizeof/.test(args[spec.size]!.text)) detail += `; size argument '${clip(args[spec.size]!.text)}' is not a constant`;
          if (size && spec.kind === "ALLOCATION") { kind = "ARITHMETIC_BEFORE_ALLOCATION"; detail = `allocation size '${clip(args[spec.size]!.text)}' is computed by arithmetic over non-constant operands: overflow before allocation is not excluded by syntax`; }
        }
        if (spec.format !== undefined) {
          const f = args[spec.format];
          if (f === undefined) detail += "; format argument not present";
          else if (stringLiteral(f) === null) { if (spec.kind === "FORMAT_CALL") kind = "NON_LITERAL_FORMAT"; detail = `format argument '${clip(f.text)}' is not a string literal${spec.kind === "FORMAT_CALL" ? ": a data-controlled format string is a format-string hazard" : ""}`; }
          else if (spec.kind === "FORMATTED_READ") { const lit = stringLiteral(f)!.value; if (/%\*?(?:hh|h|ll|l|L|j|z|t)?s/.test(lit) && !/%\*?\d+(?:hh|h|ll|l|L|j|z|t)?s/.test(lit)) detail += "; format contains a %s conversion with no width"; else if (!/%\*?(?:hh|h|ll|l|L|j|z|t)?s/.test(lit)) continue; }
          else if (spec.kind === "FORMAT_CALL") continue; // literal format on a printf-family call: not an observation
        }
        if (spec.kind === "RESOURCE_ACQUIRE") {
          const fn = enclosingFn(call);
          const rels = RELEASE_APIS[cl.name] ?? [];
          const released = fn !== null && fn.descendantsOfType("call_expression").some((x) => { const y = calleeOf(x); return y !== null && !y.receiver && rels.includes(y.name); });
          detail += `; release call (${rels.join("/")}) in the same function: ${released ? "present (pairing and exception paths not established)" : "absent (ownership may be transferred or returned)"}`;
        }
        pushObs(spec, kind, cl.name, call, args, detail, "NAME_BASED_STATIC", size);
        continue;
      }
      if (cl.receiver && METHOD_OBSERVATIONS[cl.name]) {
        const m = METHOD_OBSERVATIONS[cl.name]!;
        pushObs(m, m.kind, `.${cl.name}`, call, args, m.note, "NAME_BASED_STATIC", false);
      }
    }
    /* raw new/delete, array-new size arithmetic, casts */
    const memory = RISKY_APIS["free"]!;
    for (const nw of c.root.descendantsOfType("new_expression")) {
      const isArray = nw.descendantsOfType("new_declarator").length > 0;
      const size = hasArithmetic(nw.descendantsOfType("new_declarator")[0]);
      pushObs({ ...memory, kind: "RAW_NEW", category: size ? "bounds-integer" : "memory-safety", note: "" }, size ? "ARITHMETIC_BEFORE_ALLOCATION" : "RAW_NEW", isArray ? "new[]" : "new", nw, [],
        size ? "array size is computed by arithmetic over non-constant operands: overflow before allocation is not excluded by syntax" : "raw owning allocation: ownership, exception safety and the matching delete are not established", "SYNTAX_STRUCTURE", size);
    }
    for (const del of c.root.descendantsOfType("delete_expression")) {
      pushObs({ ...memory, kind: "RAW_DELETE", note: "" }, "RAW_DELETE", /\[\s*\]/.test(del.text.slice(0, 12)) ? "delete[]" : "delete", del, [],
        "manual release: matching allocation form, double delete and use after delete are not established", "SYNTAX_STRUCTURE", false);
    }
    for (const k of CAST_KINDS) {
      for (const cast of c.root.descendantsOfType("call_expression")) {
        const f = cast.childForFieldName("function");
        if (f?.type === "template_function" && f.childForFieldName("name")?.text === k) {
          pushObs({ kind: "INVALID_CAST_CANDIDATE", category: "undefined-behavior", note: "" }, "INVALID_CAST_CANDIDATE", k, cast, argsOf(cast),
            `${k}: the validity of the conversion depends on the dynamic type, which is not resolved`, "SYNTAX_STRUCTURE", false);
        }
      }
    }
  }

  /* ----- deterministic rules ----- */
  const stdioIncluded = (path: string): boolean => (ctxs.find((x) => x.src.path === path)?.includes ?? []).some((i) => /(^|\/)(stdio\.h|cstdio)$/.test(i));
  const stringIncluded = (path: string): boolean => (ctxs.find((x) => x.src.path === path)?.includes ?? []).some((i) => /(^|\/)(string\.h|cstring)$/.test(i));
  for (const o of observations) {
    const c = ctxs.find((x) => x.src.path === o.location.path)!;
    if (o.api === "gets" && o.kind === "UNBOUNDED_READ") {
      // The rule flags on the name (NAME_BASED_STATIC): gets cannot bound its read (removed from C11 and C++14).
      const notes: string[] = [];
      if (o.arguments.length !== 1) notes.push(`called with ${o.arguments.length} arguments (the C library gets takes one)`);
      if (!stdioIncluded(o.location.path)) notes.push("neither <stdio.h> nor <cstdio> is included directly in this file");
      if (definedNames.has("gets") || declaredNames.has("gets")) notes.push("a function, macro, declaration or alias named 'gets' exists in the repository");
      const baseMsg = "gets(...) call: the C library function cannot bound its read (removed from C11 and C++14); matched by name, the callee was not resolved (no preprocessing or name lookup)";
      const message = notes.length ? `${baseMsg}; note: ${notes.join("; ")}` : baseMsg;
      rules.push({
        rule_id: "CDAS-CPP-GETS-CALL", status: "FAIL", origin_class: o.origin_class, observation_id: o.observation_id, location: o.location,
        message,
        evidence_basis: "NAME_BASED_STATIC",
      });
    }
    if (o.api === "strcpy" && o.kind === "UNBOUNDED_COPY" && o.arguments.length === 2 && o.arguments[1]!.form === "string-literal" && o.arguments[0]!.form === "identifier") {
      const callNode = c.root === null ? null : c.root.descendantsOfType("call_expression").find((x) => {
        const lc = lineColOf(c.starts, x.startIndex);
        return lc.line === o.location.line && lc.column === o.location.column;
      }) ?? null;
      if (callNode === null) continue;
      const fn = enclosingFn(callNode);
      const dest = o.arguments[0]!.text;
      const lit = stringLiteral(argsOf(callNode)[1]);
      const sizeReasons: string[] = [];
      let size: number | null = null;
      if (fn === null) sizeReasons.push("call is not inside a function body");
      else {
        const declared: Node[] = [];
        for (const decl of fn.descendantsOfType(["declaration", "parameter_declaration"])) {
          for (const ch of decl.namedChildren) {
            if (same(ch, decl.childForFieldName("type"))) continue;
            const nm = declaratorName(ch.type === "init_declarator" || ch.type.endsWith("declarator") ? ch : null);
            if (nm?.name === dest) declared.push(ch);
          }
        }
        if (declared.length !== 1) sizeReasons.push(`'${dest}' is declared ${declared.length} times in the function (or as a parameter): the object is not unique`);
        else {
          const d = declared[0]!;
          const arr = d.type === "array_declarator" ? d : null;
          const decl = d.parent!;
          const ty = decl.childForFieldName("type")?.text ?? "";
          const sz = arr?.childForFieldName("size");
          if (decl.type !== "declaration") sizeReasons.push(`'${dest}' is a parameter: array parameters decay to pointers and carry no capacity`);
          else if (arr === null) sizeReasons.push(`'${dest}' is not declared as an array of known size`);
          else if (!/^(?:(?:signed|unsigned)\s+)?char$/.test(ty.replace(/^(const|static|volatile)\s+/g, "").trim())) sizeReasons.push(`element type '${ty}' is not char`);
          else if (!sz || sz.type !== "number_literal") sizeReasons.push("array size is not an integer literal");
          else {
            const m = /^(0[xX][0-9a-fA-F']+|[0-9][0-9']*)(?:[uUlLzZ]*)$/.exec(sz.text);
            if (!m) sizeReasons.push(`array size '${sz.text}' is not a plain integer literal`);
            else size = Number(m[1]!.replace(/'/g, ""));
          }
        }
      }
      if (lit === null) sizeReasons.push("the second argument is not a string literal");
      else if (!lit.exact) sizeReasons.push("string literal byte length is not established (escape not decoded)");
      else if (!lit.bytes) sizeReasons.push("string literal byte length is not established: it contains non-ASCII characters, an encoding prefix, a raw-string CR or a trigraph, so its size depends on the source and execution character sets");

      const nameReasons: string[] = [];
      if (!stringIncluded(o.location.path)) nameReasons.push("neither <string.h> nor <cstring> is included directly in this file");
      if (definedNames.has("strcpy") || declaredNames.has("strcpy")) nameReasons.push("a function, macro, declaration or alias named 'strcpy' exists in the repository: the call may not bind to the C library function");
      if (c.root !== null && c.root.descendantsOfType("using_declaration").some((u) => /^using\s+namespace\b/.test(u.text))) nameReasons.push("a using-directive is present in this file");

      // The rule flags on the name (NAME_BASED_STATIC): when size comparison overflows without size reasons,
      // it emits FAIL (with NAME reasons as notes); INCONCLUSIVE only when size reasons prevent computing the overflow.
      const ident: string[] = ["callee identity is unresolved: included headers are not preprocessed (a macro may redefine the name) and no name lookup is performed, so the call is not established as binding to the C library strcpy", ...nameReasons];

      if (sizeReasons.length === 0 && size !== null && lit !== null && lit.exact && lit.bytes) {
        const nul = lit.value.indexOf("\0"); // strcpy stops at the first NUL
        const need = (nul === -1 ? lit.value.length : nul) + 1; // ASCII-only, escapes decoded to single bytes
        if (need > size) {
          const baseMsg = `computed copy of ${need} bytes (string literal plus terminating NUL) into local array '${dest}' of ${size} bytes: an overflow when the call is the C library strcpy; matched by name, the callee was not resolved`;
          const message = nameReasons.length ? `${baseMsg}; note: ${nameReasons.join("; ")}` : baseMsg;
          rules.push({
            rule_id: "CDAS-CPP-STRCPY-LITERAL-OVERFLOW", status: "FAIL", origin_class: o.origin_class, observation_id: o.observation_id, location: o.location,
            message,
            evidence_basis: "NAME_BASED_STATIC",
          });
        }
      } else if (sizeReasons.length) {
        const baseMsg = `strcpy of a string literal not established as an overflow: ${sizeReasons.join("; ")}`;
        const noteParts = ident;
        const message = noteParts.length ? `${baseMsg}; note: ${noteParts.join("; ")}` : baseMsg;
        rules.push({
          rule_id: "CDAS-CPP-STRCPY-LITERAL-OVERFLOW", status: "INCONCLUSIVE", origin_class: o.origin_class, observation_id: o.observation_id, location: o.location,
          message, evidence_basis: "NAME_BASED_STATIC",
        });
      }
    }
  }
  for (const t of trees) t.delete();

  /* ----- sort for determinism ----- */
  const byLoc = (a: { location: Location }, b: { location: Location }): number =>
    byCodeUnit(a.location.path, b.location.path) || (a.location.line ?? 0) - (b.location.line ?? 0) || (a.location.column ?? 0) - (b.location.column ?? 0);
  routes.sort((a, b) => byLoc(a, b) || byCodeUnit(a.route_id, b.route_id));
  classEntries.sort((a, b) => byLoc(a, b) || byCodeUnit(a.entry_id, b.entry_id));
  customRegs.sort((a, b) => byLoc(a, b) || byCodeUnit(a.registration_id, b.registration_id));
  boundaries.sort((a, b) => byLoc(a, b) || byCodeUnit(a.boundary_id, b.boundary_id));
  observations.sort((a, b) => byLoc(a, b) || byCodeUnit(a.observation_id, b.observation_id));
  rules.sort((a, b) => byLoc(a, b) || byCodeUnit(a.rule_id, b.rule_id));

  /* ----- coverage ledger ----- */
  const analyses: Analysis[] = [];
  const A = (analysis_id: string, status: Analysis["status"], reason: string, units: string[], deferred_to: string | null = null): void => {
    analyses.push({ analysis_id, status, reason, units: [...new Set(units)].sort(byCodeUnit), deferred_to });
  };
  const allPaths = files.map((f) => f.path);
  const parsed = files.filter((f) => f.status === "PARSED").length;
  const withErr = files.filter((f) => f.status === "PARSED_WITH_ERRORS");
  const notParsed = files.filter((f) => f.status === "NOT_PARSED");
  if (files.length === 0) A("cpp.syntax.parse", "NOT_PERFORMED", "no C++ source files in scope", [], null);
  else if (input.parser === null) A("cpp.syntax.parse", "NOT_PERFORMED", `tree-sitter-cpp parser unavailable: ${input.parser_unavailable_reason ?? "unknown"}`, allPaths, null);
  else if (!withErr.length && !notParsed.length) A("cpp.syntax.parse", "PERFORMED", `all ${parsed} C++ files parsed without syntax errors (parse-only: the tree is one textual reading, not a preprocessed translation unit)`, allPaths);
  else A("cpp.syntax.parse", "PARTIAL", `${parsed} parsed cleanly; ${withErr.length} with syntax errors (tree-sitter recovers: facts in error regions may be missing or wrong); ${notParsed.length} not parsed`, [...withErr, ...notParsed].map((f) => f.path));
  A("cpp.preprocessing", "NOT_PERFORMED", "no preprocessor ran: macro expansion, #include resolution, #if/#ifdef evaluation and conditional compilation are not evaluated; macro-driven code is visible only as unexpanded syntax", allPaths, "Stage 8");
  const condFiles = files.filter((f) => f.conditional_compilation).map((f) => f.path);
  if (condFiles.length) A("cpp.conditional-compilation", "INCONCLUSIVE", "files contain #if/#ifdef blocks: facts inside them may be inactive in some configurations and inactive alternatives are all parsed as written", condFiles);
  const macroRoutes = routes.filter((r) => r.mechanism === "macro");
  if (macroRoutes.length) A("cpp.macros", "INCONCLUSIVE", "macro-driven registrations are recognized by macro name only; the macro definitions are not expanded", macroRoutes.map((r) => r.location.path));
  A("cpp.routes", routes.length || customRegs.length || classEntries.length ? "PARTIAL" : "PARTIAL",
    `${routes.length} catalog-pattern registration(s) (${routes.filter((r) => r.status === "CLASSIFIED").length} classified), ${classEntries.length} handler/service class(es), ${customRegs.length} custom registration candidate(s) not counted as endpoints. Recognition is by name and include corroboration; coverage is not complete: unlisted frameworks, wrappers, macros and dynamic registration remain unresolved`, [...routes, ...classEntries, ...customRegs].map((x) => x.location.path));
  const detectedNoPattern = [...frameworkIdsDetected].filter((id) => catalogCpp.has(id) && !ROUTE_PATTERNS.some((p) => p.framework === id) && !CLASS_PATTERNS.some((p) => p.framework === id)).sort(byCodeUnit);
  for (const id of detectedNoPattern) A(`cpp.catalog.${id}`, "NOT_PERFORMED", `framework '${id}' is detected from build metadata but CDAS has no source registration pattern for it: its endpoints are not inventoried`, [], "Stage 8 (semantic analysis) or a later pattern addition");
  A("cpp.dataflow", "PARTIAL", "request-derived arguments are recognized only inside one registered handler body through direct local aliases (syntactic references, flow-ordered and scope-aware: an unconditional reassignment from a non-request value drops the taint an inner declaration shadows an outer one, and a nested lambda sees an outer local only through its capture list or default capture); an argument reached only through an unresolved call result, or through an assignment under branch/loop control flow, is a request-related candidate, not established flow; writes through pointers, members, references, calls and ++/-- are not modeled; no calls are followed", observations.filter((o) => o.request_derived.length).map((o) => o.location.path));
  A("cpp.dataflow.interprocedural", "NOT_PERFORMED", "no call graph, overload resolution, virtual dispatch or template instantiation: a value passed to another function is not followed", [], "Stage 8");
  A("cpp.values", "NOT_PERFORMED", "§34.9 monetary/quantity declarations and envelopes for C++ are not extracted by Stage 5B", [], "separate approval");
  for (const l of LATER_STAGE_OBLIGATIONS) A(l.id, "NOT_PERFORMED", l.detail, [], l.stage);
  for (const a of input.metadata.inherited) A(a.analysis_id, a.status, a.reason, a.units, a.deferred_to);
  if (input.metadata.unparsed_native_units.length) A("cpp.c-sources", "NOT_PERFORMED", "plain C sources are not parsed: no C grammar is vendored and C++ rules are not applied to C", input.metadata.unparsed_native_units, "separate approval");
  A("cpp.rules", "PARTIAL", "two rules flag on the call name (NAME_BASED_STATIC): gets always; strcpy of a string literal into a local char array when the computed size comparison overflows (INCONCLUSIVE only when the size cannot be computed); every other risky API is an observation", observations.map((o) => o.location.path));

  const categories: CppAnalysis["categories"] = CATEGORIES.map((cat) => {
    const count = cat.id === "build-flags" ? input.metadata.flags.length
      : cat.id === "network-api" ? routes.length + classEntries.length + customRegs.length + observations.filter((o) => o.request_derived.length || o.request_related.length).length
      : cat.id === "native-interfaces" ? boundaries.length + observations.filter((o) => o.category === "native-interfaces").length
      : observations.filter((o) => o.category === cat.id).length;
    return { id: cat.id as CppCategoryId, title: cat.title, status: cat.performed.length ? "PARTIAL" as const : "NOT_PERFORMED" as const, performed: cat.performed, not_performed: cat.not_performed, deferred_to: cat.deferred_to, observations: count };
  });
  for (const cat of categories) A(`cpp.category.${cat.id}`, cat.status, cat.status === "PARTIAL" ? `syntactic checks only; ${cat.not_performed.length} aspect(s) not performed` : `not performed: ${cat.not_performed.join("; ")}`, [], cat.deferred_to);

  const by_kind: Record<string, number> = {};
  for (const o of observations) by_kind[o.kind] = (by_kind[o.kind] ?? 0) + 1;
  const prodRules = rules.filter((r) => r.origin_class === "production");
  const blockers: string[] = [];
  for (const r of prodRules) blockers.push(`${r.status === "FAIL" ? "RULE_VIOLATION" : "RULE_INCONCLUSIVE"}:${r.rule_id} at ${r.location.path}:${r.location.line}: ${r.message}`);
  for (const r of routes.filter((x) => x.origin_class === "production" && x.status === "INCONCLUSIVE")) blockers.push(`ROUTE_INCONCLUSIVE:${r.pattern_id} at ${r.location.path}:${r.location.line}: ${r.reasons.join("; ")}`);
  for (const f of files) {
    if (f.origin_class !== "production") continue;
    if (f.status === "PARSED_WITH_ERRORS") blockers.push(`PARSE_INCOMPLETE:${f.path}: ${f.error_count} syntax error region(s), first at line ${f.first_error_line ?? "?"}; facts and findings in or near the error regions may be missing`);
    else if (f.status === "NOT_PARSED") blockers.push(`PARSE_INCOMPLETE:${f.path}: not parsed (${f.reason ?? "unknown reason"}); no findings were produced for it`);
  }
  for (const a of analyses) if (a.status === "NOT_PERFORMED" || a.status === "INCONCLUSIVE") blockers.push(`${a.status}:${a.analysis_id}: ${a.reason}`);
  void CPP_ANALYSIS_SCHEMA; void CATALOG_VERSION;

  return CppAnalysisSchema.parse({
    schema: CPP_ANALYSIS_SCHEMA,
    cdas: {
      tool: input.tool, stage: "5B", rules_hash: cppRulesHash(), rules_version: CPP_RULES_VERSION, catalog_version: CATALOG_VERSION,
      parser: input.parser === null ? null : identityOf(input.parser.identity),
    },
    binding: input.binding,
    mode: "SYNTAX_ONLY",
    files, routes, class_entries: classEntries, custom_registrations: customRegs, boundaries, observations, rules, categories,
    build_flags: [...input.metadata.flags].sort((a, b) => byCodeUnit(`${a.path} ${a.flag}`, `${b.path} ${b.flag}`)),
    analyses: analyses.sort((a, b) => byCodeUnit(a.analysis_id, b.analysis_id)),
    summary: {
      files: files.length, parsed, parse_errors: withErr.length, not_parsed: notParsed.length,
      routes: routes.length, routes_classified: routes.filter((r) => r.status === "CLASSIFIED").length, observations: observations.length, by_kind,
      request_derived_observations: observations.filter((o) => o.request_derived.length).length,
      request_related_observations: observations.filter((o) => !o.request_derived.length && o.request_related.length).length,
      rule_fail: prodRules.filter((r) => r.status === "FAIL").length, rule_inconclusive: prodRules.filter((r) => r.status === "INCONCLUSIVE").length,
      test_fail: rules.filter((r) => r.origin_class === "test" && r.status === "FAIL").length,
    },
    gate: { clean: blockers.length === 0, blockers },
  });
}

const identityOf = (i: CppParserIdentity): NonNullable<CppAnalysis["cdas"]["parser"]> => ({ runtime: i.runtime, grammar: i.grammar });
