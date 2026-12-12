import ts from "typescript";
import { z } from "zod";
import { hashJson, logSwallowed } from "@cdas/core";
import { LocationSchema, type Location } from "@cdas/findings";
import { bindingHash, type SourceBinding } from "@cdas/store";
import { chain, loc, walk, type Module } from "./ast.js";
import type { CppAnalysis } from "./cpp-schema.js";
import type { CsharpFacts } from "./csharp.js";
import { makeRequestTracer, type RequestTracer, type TracedOrigin } from "./dataflow.js";
import type { ClassifiedFile } from "./files.js";
import { runInventory, type InventoryCapture, type RunInventoryOptions } from "./inventory.js";
import { AnalysisSchema, type Analysis } from "./schemas.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 9c static boundary rules (doc 5117-5177; buildplan_updated_3 Stage 9c, user answers R1/R2): Node transport
 * (TLS validation disabled, plaintext outbound URLs, insecure session cookies) and Node buffer boundaries (allocation
 * sizes and offsets/lengths reached by request data). Syntax only, no type information:
 *
 *  - STATICALLY_CONFIRMED: the construct is present as written (a literal `rejectUnauthorized: false`, a request value
 *    reaching `Buffer.alloc`). It is never a claim of exploitability: guards, proxies and runtime configuration are not
 *    evaluated here (the TRANSPORT / BUFFER runtime families test behaviour).
 *  - UNRESOLVED: the construct is present but its value or origin is not statically known (non-literal option, an
 *    unresolved trace, an ambiguous constructor). Request influence or unsafe configuration is NOT excluded.
 *  - OUTSIDE_CAPABILITY: the construct cannot be analysed by this syntax-only pass (computed member calls, spread
 *    arguments in a size position, sources that do not parse).
 *
 * A construct with no finding is not proven safe. Test sources are analysed and reported with origin `test` (never gating).
 */

export const BOUNDARY_RULES_SCHEMA = "cdas.boundary_rules.v1" as const;
export const BOUNDARY_RULES_TOOL_ID = "cdas.repo-intel.boundary-rules@stage-9c";

export const BOUNDARY_RULES = Object.freeze({
  version: 1,
  /** Last call segments that send a request to a URL argument. */
  outbound_calls: ["fetch", "request", "get", "post", "put", "patch", "delete", "head", "axios", "got", "open", "send", "connect", "urlopen"],
  /** Object properties that carry an outbound URL. */
  url_properties: ["url", "uri", "baseurl", "endpoint", "href", "target", "webhookurl", "callbackurl"],
  /** Plaintext schemes and the loopback hosts that are not network-exposed (not reported). */
  plaintext_schemes: ["http://", "ws://"],
  loopback_hosts: ["localhost", "127.0.0.1", "[::1]", "0.0.0.0"],
  /** Calls that set a cookie from an options object, and options properties that hold session-cookie options. */
  cookie_calls: ["cookie", "setcookie", "cookies.set"],
  cookie_option_properties: ["cookie", "cookieoptions", "sessioncookie"],
  /** Buffer allocation calls (size = argument 0) and constructors. */
  alloc_calls: ["Buffer.alloc", "Buffer.allocUnsafe", "Buffer.allocUnsafeSlow"],
  array_buffers: ["ArrayBuffer", "SharedArrayBuffer"],
  typed_arrays: ["Uint8Array", "Uint8ClampedArray", "Int8Array", "Uint16Array", "Int16Array", "Uint32Array", "Int32Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array"],
  /** Buffer / DataView accessor name patterns (distinctive enough to need no receiver type). */
  buffer_read: "^read(U?Int(8|16|32)|BigU?Int64|Float|Double)(LE|BE)?$|^readU?Int(LE|BE)$",
  buffer_write: "^write(U?Int(8|16|32)|BigU?Int64|Float|Double)(LE|BE)?$|^writeU?Int(LE|BE)$",
  dataview_access: "^(get|set)(U?int(8|16|32)|Big(U)?int64|Float(32|64))$",
  /** Methods with offset/length arguments, only analysed on a receiver syntactically known to be a buffer. */
  buffer_range_methods: ["slice", "subarray", "copy", "fill", "indexOf", "lastIndexOf", "includes", "toString", "write"],
});
export const boundaryRulesHash = (): string => hashJson(BOUNDARY_RULES);

export const BOUNDARY_RULE_DEFS = [
  { rule_id: "CDAS-NODE-TLS-REJECT-UNAUTHORIZED", family: "TRANSPORT", description: "TLS options with rejectUnauthorized set to false (server certificate not validated)" },
  { rule_id: "CDAS-NODE-TLS-ENV-DISABLED", family: "TRANSPORT", description: "NODE_TLS_REJECT_UNAUTHORIZED set to 0 in source or package.json scripts (certificate validation disabled process-wide)" },
  { rule_id: "CDAS-NODE-TLS-CHECK-SERVER-IDENTITY", family: "TRANSPORT", description: "checkServerIdentity override (hostname verification replaced; one that always returns undefined accepts every host)" },
  { rule_id: "CDAS-NODE-TLS-PLAINTEXT-OUTBOUND", family: "TRANSPORT", description: "outbound request to a literal http:// or ws:// URL on a non-loopback host" },
  { rule_id: "CDAS-NODE-COOKIE-INSECURE", family: "TRANSPORT", description: "cookie / session-cookie options with secure or httpOnly set to false" },
  { rule_id: "CDAS-NODE-BUFFER-ALLOC-SIZE", family: "BUFFER", description: "buffer / typed-array allocation size (or Buffer.concat total length) reached by request data" },
  { rule_id: "CDAS-NODE-BUFFER-OFFSET", family: "BUFFER", description: "buffer / DataView / typed-array offset or length argument reached by request data" },
  { rule_id: "CDAS-CS-BUFFER-STACKALLOC", family: "BUFFER", description: "C# stackalloc whose size is not a numeric constant expression (origin not traced: C# dataflow needs a semantic model)" },
  { rule_id: "CDAS-CS-BUFFER-MARSHAL-COPY", family: "BUFFER", description: "C# Marshal.Copy (unmanaged copy; source/destination extents are not known syntactically)" },
  { rule_id: "CDAS-CS-BUFFER-SLICE", family: "BUFFER", description: "C# Slice / AsSpan / AsMemory with non-constant bounds (receiver type and origin not resolved syntactically)" },
  { rule_id: "CDAS-CS-BUFFER-UNSAFE", family: "BUFFER", description: "C# unsafe method / type / block or fixed statement (pointer arithmetic is outside syntax-only analysis)" },
  { rule_id: "CDAS-CPP-BUFFER-API", family: "BUFFER", description: "C++ memory / bounds API observation consumed from Stage 5B (request-derived argument, request-related argument or size arithmetic)" },
  { rule_id: "CDAS-CPP-GETS-CALL", family: "BUFFER", description: "Stage 5B rule consumed (id kept): gets() call (unbounded read)" },
  { rule_id: "CDAS-CPP-STRCPY-LITERAL-OVERFLOW", family: "BUFFER", description: "Stage 5B rule consumed (id kept): strcpy of a literal longer than the destination array" },
] as const;
export type BoundaryRuleId = (typeof BOUNDARY_RULE_DEFS)[number]["rule_id"];

export const BoundaryStatusSchema = z.enum(["STATICALLY_CONFIRMED", "UNRESOLVED", "OUTSIDE_CAPABILITY"]);
export type BoundaryStatus = z.infer<typeof BoundaryStatusSchema>;

const TracedOriginSchema = z.strictObject({
  kind: z.enum(["REQUEST", "MESSAGE", "CONSTANT", "CONFIGURATION", "EXTERNAL_CALL", "UNRESOLVED"]),
  detail: z.string(), channel: z.string().nullable(), property: z.string().nullable(),
  endpoint_ids: z.array(z.string()), consumer_ids: z.array(z.string()), location: LocationSchema,
  path: z.array(z.strictObject({ role: z.enum(["source", "transform", "validation", "authorization", "sink", "side-effect"]), location: LocationSchema, note: z.string() })),
  hops: z.number().int().nonnegative(), limit: z.boolean(),
});

export const BoundaryFindingSchema = z.strictObject({
  finding_id: z.string(),
  rule_id: z.enum(BOUNDARY_RULE_DEFS.map((d) => d.rule_id) as [BoundaryRuleId, ...BoundaryRuleId[]]),
  family: z.enum(["TRANSPORT", "BUFFER"]),
  language: z.enum(["node", "csharp", "cpp", "python"]),
  status: BoundaryStatusSchema,
  origin_class: z.enum(["production", "test"]),
  location: LocationSchema,
  /** The construct as written (shortened source text). */
  construct: z.string(),
  message: z.string(),
  /**
   * Endpoints / consumers the finding is attributed to (see `attribution`): Node buffer rules, those whose request data reaches
   * the argument; Node transport rules in source, those whose handler executes the construct. Empty: not attributed.
   */
  endpoint_ids: z.array(z.string()),
  consumer_ids: z.array(z.string()),
  /**
   * How endpoint_ids were established. REQUEST_TRACE: backward request-data trace (Node buffer rules); HANDLER_CONTAINMENT:
   * the construct's enclosing function is a registered handler / route middleware, nested in one, or reached from one through
   * resolved call sites (Node transport rules); NONE: no endpoint attribution is performed (C#, C++, package.json scripts).
   * `unattributed` names every trace origin or execution context that reaches no endpoint; non-empty means the finding may
   * also affect endpoints that are not listed (never evidence that it does not).
   */
  attribution: z.strictObject({ basis: z.enum(["REQUEST_TRACE", "HANDLER_CONTAINMENT", "NONE"]), unattributed: z.array(z.string()) }),
  /** Backward trace of the analysed argument (buffer rules); null for transport rules. */
  trace: z.array(TracedOriginSchema).nullable(),
});
export type BoundaryFinding = z.infer<typeof BoundaryFindingSchema>;

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
export const BoundaryRulesSchema = z.strictObject({
  schema: z.literal(BOUNDARY_RULES_SCHEMA),
  cdas: z.strictObject({ tool: z.string(), stage: z.literal("9c"), parser: z.strictObject({ name: z.literal("typescript"), version: z.string() }), rules_hash: Sha256, rules_version: z.number().int() }),
  binding: z.strictObject({ subject_hash: Sha256, binding_hash: Sha256 }),
  mode: z.literal("SYNTAX_ONLY"),
  findings: z.array(BoundaryFindingSchema),
  rule_summary: z.array(z.strictObject({
    rule_id: z.string(), family: z.enum(["TRANSPORT", "BUFFER"]), description: z.string(),
    /** Constructs of the rule's kind that were examined (with or without a finding). */
    evaluated: z.number().int(),
    confirmed: z.number().int(), unresolved: z.number().int(), outside_capability: z.number().int(),
    test_confirmed: z.number().int(), test_unresolved: z.number().int(), test_outside_capability: z.number().int(),
  })),
  analyses: z.array(AnalysisSchema),
});
export type BoundaryRules = z.infer<typeof BoundaryRulesSchema>;

/* ---------- helpers ---------- */

const short = (s: string, n = 120): string => { const t = s.replace(/\s+/g, " ").trim(); return t.length > n ? `${t.slice(0, n - 3)}...` : t; };
const strip = (e: ts.Expression): ts.Expression => {
  let x = e;
  while (ts.isParenthesizedExpression(x) || ts.isAsExpression(x) || ts.isNonNullExpression(x) || ts.isTypeAssertionExpression(x) || ts.isSatisfiesExpression(x)) x = x.expression;
  return x;
};
const propName = (n: ts.PropertyName): string | null =>
  ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) ? n.text : null;

/** true / false for a literal boolean-ish expression (false, 0, !1, "0" is NOT false for options), null when not literal. */
function literalBool(e0: ts.Expression): boolean | null {
  const e = strip(e0);
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (e.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (ts.isNumericLiteral(e)) return Number(e.text) !== 0;
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) { const v = literalBool(e.operand); return v === null ? null : !v; }
  return null;
}

/** The value of `NODE_TLS_REJECT_UNAUTHORIZED` assignments: "0" or 0 disables validation. */
const isZeroLiteral = (e0: ts.Expression): boolean | null => {
  const e = strip(e0);
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text.trim() === "0";
  if (ts.isNumericLiteral(e)) return Number(e.text) === 0;
  return null;
};

const isEnvTlsTarget = (e0: ts.Expression): boolean => {
  const e = strip(e0);
  if (ts.isPropertyAccessExpression(e)) return e.name.text === "NODE_TLS_REJECT_UNAUTHORIZED" && chain(e.expression) === "process.env";
  if (ts.isElementAccessExpression(e)) return chain(e.expression) === "process.env" && (ts.isStringLiteral(e.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(e.argumentExpression)) && e.argumentExpression.text === "NODE_TLS_REJECT_UNAUTHORIZED";
  return false;
};

/** A function whose every path returns undefined (no statements, bare `return`, `return undefined`/`void 0`). */
function alwaysUndefined(fn: ts.FunctionLikeDeclaration): boolean {
  const b = fn.body;
  if (b === undefined) return false;
  const undef = (x: ts.Expression | undefined): boolean => {
    if (x === undefined) return true;
    const e = strip(x);
    return (ts.isIdentifier(e) && e.text === "undefined") || ts.isVoidExpression(e);
  };
  if (!ts.isBlock(b)) return undef(b);
  return b.statements.every((s) => ts.isEmptyStatement(s) || (ts.isReturnStatement(s) && undef(s.expression)));
}

function plaintextUrl(e0: ts.Expression): string | null {
  const e = strip(e0);
  const text = ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) ? e.text : ts.isTemplateExpression(e) ? e.head.text : null;
  if (text === null) return null;
  const lc = text.toLowerCase();
  const scheme = BOUNDARY_RULES.plaintext_schemes.find((s) => lc.startsWith(s));
  if (scheme === undefined) return null;
  const rest = lc.slice(scheme.length);
  if (rest.length === 0) return null; // host from a substitution: scheme still plaintext, but the host may be loopback
  const host = rest.startsWith("[") ? rest.slice(0, rest.indexOf("]") + 1) : rest.split(/[/:?#]/)[0]!;
  if (BOUNDARY_RULES.loopback_hosts.includes(host) || host.startsWith("127.")) return null;
  return text;
}

/* ---------- the analysis ---------- */

export interface BoundaryInput {
  modules: readonly Module[];
  /** C# helper facts (null: the helper did not run; csharp_unavailable says why) and the classified files (test evidence). */
  csharp_facts?: CsharpFacts | null;
  csharp_unavailable?: string | null;
  files?: readonly ClassifiedFile[];
  /** Stage 5B C++ analysis of the same binding (null / absent: not supplied). */
  cpp?: CppAnalysis | null;
  tracer: RequestTracer;
  /** package.json files (path → text) whose `scripts` are scanned for NODE_TLS_REJECT_UNAUTHORIZED=0. */
  package_json: ReadonlyMap<string, string>;
}

export interface BoundaryAnalysis { findings: BoundaryFinding[]; rule_summary: BoundaryRules["rule_summary"]; analyses: Analysis[] }

export function analyzeBoundaries(input: BoundaryInput): BoundaryAnalysis {
  const findings: Omit<BoundaryFinding, "finding_id">[] = [];
  const evaluated = new Map<BoundaryRuleId, number>(BOUNDARY_RULE_DEFS.map((d) => [d.rule_id, 0]));
  const count = (r: BoundaryRuleId): void => { evaluated.set(r, evaluated.get(r)! + 1); };
  const famOf = (r: BoundaryRuleId): "TRANSPORT" | "BUFFER" => BOUNDARY_RULE_DEFS.find((d) => d.rule_id === r)!.family;
  const readRe = new RegExp(BOUNDARY_RULES.buffer_read);
  const writeRe = new RegExp(BOUNDARY_RULES.buffer_write);
  const dvRe = new RegExp(BOUNDARY_RULES.dataview_access);
  const unparsed: string[] = [];

  for (const m of [...input.modules].sort((a, b) => byCodeUnit(a.path, b.path))) {
    const origin_class: "production" | "test" = m.is_test ? "test" : "production";
    const add = (rule_id: BoundaryRuleId, status: BoundaryStatus, n: ts.Node, message: string, trace: TracedOrigin[] | null = null): void => {
      const family = famOf(rule_id);
      const base = { rule_id, family, language: "node" as const, status, origin_class, location: loc(m, n), construct: short(n.getText(m.sf)), message, trace };
      if (family === "TRANSPORT") {
        const h = input.tracer.attributeHandler(m, n);
        findings.push({ ...base, endpoint_ids: h.endpoint_ids, consumer_ids: h.consumer_ids, attribution: { basis: "HANDLER_CONTAINMENT", unattributed: h.unattributed } });
        return;
      }
      if (trace === null) {
        findings.push({ ...base, endpoint_ids: [], consumer_ids: [], attribution: { basis: "NONE", unattributed: ["no request-data trace (construct not analysed)"] } });
        return;
      }
      const ids = [...new Set(trace.flatMap((o) => o.kind === "REQUEST" || o.kind === "MESSAGE" ? o.endpoint_ids : []))].sort(byCodeUnit);
      const cids = [...new Set(trace.flatMap((o) => o.kind === "REQUEST" || o.kind === "MESSAGE" ? o.consumer_ids : []))].sort(byCodeUnit);
      const open = trace.filter((o) => o.kind === "UNRESOLVED" || o.kind === "EXTERNAL_CALL" || o.limit).map((o) => `${o.detail} (${o.location.path}:${o.location.line ?? "?"})`);
      const unattributed = [...new Set(trace.length === 0 ? ["the trace found no origin"] : open)].sort(byCodeUnit);
      findings.push({ ...base, endpoint_ids: ids, consumer_ids: cids, attribution: { basis: "REQUEST_TRACE", unattributed } });
    };
    if (m.parse_errors > 0) unparsed.push(m.path);

    /** Buffer-rule argument: trace it and record by influence. */
    const sizeArg = (rule_id: BoundaryRuleId, call: ts.Node, arg: ts.Expression | undefined, what: string, ambiguous = false): void => {
      if (arg === undefined) return;
      count(rule_id);
      if (ts.isSpreadElement(arg)) { add(rule_id, "OUTSIDE_CAPABILITY", call, `${what} is passed through a spread argument: not analysed`); return; }
      const t = input.tracer.traceExpression(m, arg);
      const req = t.origins.filter((o) => o.kind === "REQUEST" || o.kind === "MESSAGE");
      if (t.influence === "REQUEST_CONTROLLED") {
        const from = req.map((o) => o.detail).slice(0, 3).join("; ");
        if (ambiguous) add(rule_id, "UNRESOLVED", call, `${what} is reached by request data (${from}); without type information it is not known whether it is a length or a source object. Bounds checks are not evaluated`, t.origins);
        else add(rule_id, "STATICALLY_CONFIRMED", call, `${what} is reached by request data (${from}). Static influence only: bounds checks are not evaluated and no exploitability is claimed`, t.origins);
      } else if (t.influence === "UNRESOLVED") {
        const why = t.origins.filter((o) => o.kind === "UNRESOLVED" || o.kind === "EXTERNAL_CALL").map((o) => o.detail).slice(0, 3).join("; ") || "no origin found";
        add(rule_id, "UNRESOLVED", call, `${what}: origin not statically resolved (${why}); request influence is not excluded`, t.origins);
      }
      // NO_REQUEST_INFLUENCE_IDENTIFIED (constants / configuration only): counted, no finding.
    };

    /** A receiver syntactically known to be a buffer: a Buffer/typed-array/DataView construction, or a local bound to one. */
    const knownBuffer = (e0: ts.Expression, depth = 0): boolean => {
      if (depth > 4) return false;
      const e = strip(e0);
      if (ts.isCallExpression(e)) { const c = chain(e.expression) ?? ""; return c.startsWith("Buffer.") && /^(Buffer\.(alloc|allocUnsafe|allocUnsafeSlow|from|concat))$/.test(c); }
      if (ts.isNewExpression(e) && ts.isIdentifier(e.expression)) return e.expression.text === "Buffer" || (BOUNDARY_RULES.typed_arrays as readonly string[]).includes(e.expression.text);
      if (ts.isIdentifier(e)) {
        for (let p: ts.Node | undefined = e.parent; p; p = p.parent) {
          if (!(ts.isBlock(p) || ts.isSourceFile(p))) continue;
          for (const s of p.statements) if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations)
            if (ts.isIdentifier(d.name) && d.name.text === e.text) return d.initializer !== undefined && knownBuffer(d.initializer, depth + 1);
        }
      }
      return false;
    };

    const cookieOptions = (o: ts.ObjectLiteralExpression, where: string): void => {
      for (const p of o.properties) {
        if (!ts.isPropertyAssignment(p)) continue;
        const k = propName(p.name);
        if (k !== "secure" && k !== "httpOnly") continue;
        count("CDAS-NODE-COOKIE-INSECURE");
        const v = literalBool(p.initializer);
        if (v === false) add("CDAS-NODE-COOKIE-INSECURE", "STATICALLY_CONFIRMED", p, `${where}: ${k} is false (${k === "secure" ? "the cookie is sent over plaintext HTTP" : "the cookie is readable by page scripts"})`);
        else if (v === null && !(k === "secure" && ts.isStringLiteral(strip(p.initializer)) && (strip(p.initializer) as ts.StringLiteral).text === "auto"))
          add("CDAS-NODE-COOKIE-INSECURE", "UNRESOLVED", p, `${where}: ${k} is not a literal; whether the flag is set is not resolved statically`);
      }
    };

    walk(m.sf, (n) => {
      /* ----- transport ----- */
      if (ts.isPropertyAssignment(n)) {
        const name = propName(n.name);
        const lname = name?.toLowerCase() ?? "";
        if (name === "rejectUnauthorized") {
          count("CDAS-NODE-TLS-REJECT-UNAUTHORIZED");
          const v = literalBool(n.initializer);
          if (v === false) add("CDAS-NODE-TLS-REJECT-UNAUTHORIZED", "STATICALLY_CONFIRMED", n, "rejectUnauthorized is false: the peer certificate is not validated (any certificate, including a forged one, is accepted)");
          else if (v === null) add("CDAS-NODE-TLS-REJECT-UNAUTHORIZED", "UNRESOLVED", n, "rejectUnauthorized is not a literal: whether certificate validation is disabled depends on a value not resolved statically");
        }
        if (name === "checkServerIdentity") {
          count("CDAS-NODE-TLS-CHECK-SERVER-IDENTITY");
          const f = strip(n.initializer);
          if ((ts.isArrowFunction(f) || ts.isFunctionExpression(f)) && alwaysUndefined(f)) add("CDAS-NODE-TLS-CHECK-SERVER-IDENTITY", "STATICALLY_CONFIRMED", n, "checkServerIdentity always returns undefined: every hostname is accepted");
          else add("CDAS-NODE-TLS-CHECK-SERVER-IDENTITY", "UNRESOLVED", n, "checkServerIdentity is overridden: the replacement hostname verification is not evaluated statically");
        }
        if ((BOUNDARY_RULES.url_properties as readonly string[]).includes(lname)) {
          const u = plaintextUrl(n.initializer);
          if (u !== null) { count("CDAS-NODE-TLS-PLAINTEXT-OUTBOUND"); add("CDAS-NODE-TLS-PLAINTEXT-OUTBOUND", "STATICALLY_CONFIRMED", n, `property '${name}' holds the plaintext URL ${short(u, 80)} (no transport encryption)`); }
        }
        if ((BOUNDARY_RULES.cookie_option_properties as readonly string[]).includes(lname) && ts.isObjectLiteralExpression(strip(n.initializer))) cookieOptions(strip(n.initializer) as ts.ObjectLiteralExpression, `session cookie options '${name}'`);
      }
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const l = strip(n.left);
        if (isEnvTlsTarget(l)) {
          count("CDAS-NODE-TLS-ENV-DISABLED");
          const z0 = isZeroLiteral(n.right);
          if (z0 === true) add("CDAS-NODE-TLS-ENV-DISABLED", "STATICALLY_CONFIRMED", n, "NODE_TLS_REJECT_UNAUTHORIZED is set to 0: certificate validation is disabled for every TLS connection of the process");
          else if (z0 === null) add("CDAS-NODE-TLS-ENV-DISABLED", "UNRESOLVED", n, "NODE_TLS_REJECT_UNAUTHORIZED is assigned a non-literal value: whether validation is disabled is not resolved statically");
        }
        if (ts.isPropertyAccessExpression(l) && l.name.text === "rejectUnauthorized") {
          count("CDAS-NODE-TLS-REJECT-UNAUTHORIZED");
          const v = literalBool(n.right);
          if (v === false) add("CDAS-NODE-TLS-REJECT-UNAUTHORIZED", "STATICALLY_CONFIRMED", n, "rejectUnauthorized is assigned false: the peer certificate is not validated");
          else if (v === null) add("CDAS-NODE-TLS-REJECT-UNAUTHORIZED", "UNRESOLVED", n, "rejectUnauthorized is assigned a non-literal value: not resolved statically");
        }
        if (ts.isPropertyAccessExpression(l) && l.name.text === "checkServerIdentity") {
          count("CDAS-NODE-TLS-CHECK-SERVER-IDENTITY");
          const f = strip(n.right);
          if ((ts.isArrowFunction(f) || ts.isFunctionExpression(f)) && alwaysUndefined(f)) add("CDAS-NODE-TLS-CHECK-SERVER-IDENTITY", "STATICALLY_CONFIRMED", n, "checkServerIdentity is replaced by a function that always returns undefined: every hostname is accepted");
          else add("CDAS-NODE-TLS-CHECK-SERVER-IDENTITY", "UNRESOLVED", n, "checkServerIdentity is reassigned: the replacement is not evaluated statically");
        }
      }
      if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
        const callee = strip(n.expression);
        const c = chain(callee) ?? "";
        const last = (ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "");
        const lc = c.toLowerCase();
        const args = n.arguments ?? ts.factory.createNodeArray<ts.Expression>();
        if (ts.isElementAccessExpression(callee)) {
          const k = callee.argumentExpression;
          if (!(ts.isStringLiteral(k) || ts.isNoSubstitutionTemplateLiteral(k))) { count("CDAS-NODE-BUFFER-OFFSET"); add("CDAS-NODE-BUFFER-OFFSET", "OUTSIDE_CAPABILITY", n, "computed member call: the called method (possibly a buffer accessor) is not resolved statically"); }
        }
        // plaintext outbound
        if ((ts.isCallExpression(n) && (BOUNDARY_RULES.outbound_calls as readonly string[]).includes(last.toLowerCase())) || (ts.isNewExpression(n) && (last === "URL" || last === "WebSocket" || last === "EventSource")))
          for (const a of args) {
            const u = ts.isSpreadElement(a) ? null : plaintextUrl(a);
            if (u !== null) { count("CDAS-NODE-TLS-PLAINTEXT-OUTBOUND"); add("CDAS-NODE-TLS-PLAINTEXT-OUTBOUND", "STATICALLY_CONFIRMED", n, `${c || last}(...) is given the plaintext URL ${short(u, 80)} (no transport encryption)`); }
          }
        // cookie options
        if (ts.isCallExpression(n) && ((BOUNDARY_RULES.cookie_calls as readonly string[]).includes(last.toLowerCase()) || BOUNDARY_RULES.cookie_calls.some((k) => k.includes(".") && lc.endsWith(k))))
          for (const a of args) if (!ts.isSpreadElement(a) && ts.isObjectLiteralExpression(strip(a))) cookieOptions(strip(a) as ts.ObjectLiteralExpression, `${c || last}(...) options`);

        /* ----- buffer ----- */
        if (ts.isCallExpression(n) && (BOUNDARY_RULES.alloc_calls as readonly string[]).includes(c)) sizeArg("CDAS-NODE-BUFFER-ALLOC-SIZE", n, args[0], `${c} size`);
        if (ts.isCallExpression(n) && c === "Buffer.concat") sizeArg("CDAS-NODE-BUFFER-ALLOC-SIZE", n, args[1], "Buffer.concat total length");
        if (ts.isCallExpression(n) && c === "Buffer.from") { sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[1], "Buffer.from byte offset"); sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[2], "Buffer.from length"); }
        if (ts.isNewExpression(n) && ts.isIdentifier(callee)) {
          const k = callee.text;
          if ((BOUNDARY_RULES.array_buffers as readonly string[]).includes(k)) sizeArg("CDAS-NODE-BUFFER-ALLOC-SIZE", n, args[0], `new ${k} byte length`);
          if (k === "Buffer") sizeArg("CDAS-NODE-BUFFER-ALLOC-SIZE", n, args[0], "new Buffer(...) argument (deprecated constructor)", true);
          if ((BOUNDARY_RULES.typed_arrays as readonly string[]).includes(k)) {
            if (args.length <= 1) sizeArg("CDAS-NODE-BUFFER-ALLOC-SIZE", n, args[0], `new ${k}(...) argument`, true);
            else { sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[1], `new ${k} byte offset`); sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[2], `new ${k} length`); }
          }
          if (k === "DataView") { sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[1], "new DataView byte offset"); sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[2], "new DataView byte length"); }
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(callee)) {
          if (readRe.test(last)) { sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[0], `${last} offset`); if (/^readU?Int(LE|BE)$/.test(last)) sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[1], `${last} byte length`); }
          if (writeRe.test(last)) { sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[1], `${last} offset`); if (/^writeU?Int(LE|BE)$/.test(last)) sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[2], `${last} byte length`); }
          if (dvRe.test(last)) sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[0], `DataView ${last} byte offset`);
          if ((BOUNDARY_RULES.buffer_range_methods as readonly string[]).includes(last) && knownBuffer(callee.expression)) {
            const idx = last === "copy" ? [1, 2, 3] : last === "fill" || last === "indexOf" || last === "lastIndexOf" || last === "includes" ? [1, 2] : last === "toString" ? [1, 2] : last === "write" ? [1, 2] : [0, 1];
            for (const i of idx) sizeArg("CDAS-NODE-BUFFER-OFFSET", n, args[i], `buffer .${last} argument ${i}`);
          }
        }
      }
    });

  }

  /* ----- C# (Roslyn helper facts; syntax only, so never STATICALLY_CONFIRMED) ----- */
  const testPath = new Set((input.files ?? []).filter((f) => f.test_evidence !== null).map((f) => f.path));
  const cs = (rule_id: BoundaryRuleId, status: BoundaryStatus, file: string, line: number, column: number, construct: string, message: string): void => {
    findings.push({ rule_id, family: "BUFFER", language: "csharp", status, origin_class: testPath.has(file) ? "test" : "production", location: { path: file, line, column, symbol: null },
      construct: short(construct), message, endpoint_ids: [], consumer_ids: [], attribution: { basis: "NONE", unattributed: ["C# buffer findings are not attributed to endpoints (no semantic model)"] }, trace: null });
  };
  const facts = input.csharp_facts ?? null;
  if (facts !== null) {
    for (const b of facts.boundary) {
      const rule: BoundaryRuleId = b.kind === "stackalloc" ? "CDAS-CS-BUFFER-STACKALLOC" : b.kind === "marshal-copy" ? "CDAS-CS-BUFFER-MARSHAL-COPY" : "CDAS-CS-BUFFER-SLICE";
      count(rule);
      if (b.kind === "marshal-copy") cs(rule, "UNRESOLVED", b.file, b.line, b.column, b.detail, "Marshal.Copy: the source and destination extents and the copied length are not verified syntactically (no semantic model)");
      else if (!b.constant_bounds) cs(rule, "UNRESOLVED", b.file, b.line, b.column, b.detail, b.kind === "stackalloc"
        ? "stackalloc size is not a numeric constant expression: its origin (possibly request data) is not traced (C# dataflow needs a semantic model); an unbounded size can overflow the stack"
        : "slice bounds are not numeric constant expressions: their origin and the length of the receiver are not resolved syntactically");
    }
    for (const i of facts.interop) if (i.kind === "unsafe-block" || i.kind === "fixed-statement" || i.kind === "unsafe-method" || i.kind === "unsafe-type") {
      count("CDAS-CS-BUFFER-UNSAFE");
      cs("CDAS-CS-BUFFER-UNSAFE", "OUTSIDE_CAPABILITY", i.file, i.line, i.column, i.symbol ?? i.detail, `${i.detail}: pointer arithmetic and the memory it reaches are outside syntax-only analysis`);
    }
  }

  /* ----- C++ (consumed from Stage 5B, not re-implemented) ----- */
  const cpp = input.cpp ?? null;
  const CPP_ATTRIBUTION = { basis: "NONE" as const, unattributed: ["C/C++ buffer findings are not attributed to endpoints"] };
  if (cpp !== null) {
    for (const o of cpp.observations) {
      if (o.category !== "memory-safety" && o.category !== "bounds-integer") continue;
      count("CDAS-CPP-BUFFER-API");
      const status: BoundaryStatus | null = o.request_derived.length > 0 ? "STATICALLY_CONFIRMED" : o.request_related.length > 0 || o.size_arithmetic ? "UNRESOLVED" : null;
      if (status === null) continue;
      const why = o.request_derived.length > 0 ? `argument(s) ${o.request_derived.join(", ")} reference request-derived data of the enclosing handler (Stage 5B, ${o.evidence_basis}); bounds checks are not evaluated`
        : o.request_related.length > 0 ? `argument(s) ${o.request_related.join(", ")} are reached only through unresolved call results (request influence not established, not excluded)`
        : "the size/count argument is arithmetic over non-constant operands (overflow not evaluated)";
      findings.push({ rule_id: "CDAS-CPP-BUFFER-API", family: "BUFFER", language: "cpp", status, origin_class: o.origin_class, location: o.location, construct: short(`${o.api} (${o.kind})`),
        message: `${o.api}: ${why}. Stage 5B observation ${o.observation_id}`, endpoint_ids: [], consumer_ids: [], attribution: CPP_ATTRIBUTION, trace: null });
    }
    for (const r of cpp.rules) {
      count(r.rule_id);
      findings.push({ rule_id: r.rule_id, family: "BUFFER", language: "cpp", status: r.status === "FAIL" ? "STATICALLY_CONFIRMED" : "UNRESOLVED", origin_class: r.origin_class, location: r.location,
        construct: r.observation_id, message: `${r.message} (Stage 5B ${r.status}, ${r.evidence_basis})`, endpoint_ids: [], consumer_ids: [], attribution: CPP_ATTRIBUTION, trace: null });
    }
  }

  // package.json scripts: NODE_TLS_REJECT_UNAUTHORIZED=0
  const envRe = /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0(?![0-9])/;
  const pkgUnparsed: string[] = [];
  for (const [path, text] of [...input.package_json.entries()].sort((a, b) => byCodeUnit(a[0], b[0]))) {
    let scripts: unknown;
    try { scripts = (JSON.parse(text) as { scripts?: unknown }).scripts; } catch (e) { logSwallowed("boundary_rules.cs_failed", e, {}, "INFO");  pkgUnparsed.push(path); continue; }
    if (scripts === null || typeof scripts !== "object") continue;
    for (const [name, cmd] of Object.entries(scripts as Record<string, unknown>).sort((a, b) => byCodeUnit(a[0], b[0]))) {
      if (typeof cmd !== "string" || !cmd.includes("NODE_TLS_REJECT_UNAUTHORIZED")) continue;
      evaluated.set("CDAS-NODE-TLS-ENV-DISABLED", evaluated.get("CDAS-NODE-TLS-ENV-DISABLED")! + 1);
      const at = text.indexOf(JSON.stringify(name));
      const line = at < 0 ? null : text.slice(0, at).split("\n").length;
      const location: Location = { path, line, column: null, symbol: `scripts.${name}` };
      const status: BoundaryStatus = envRe.test(cmd) ? "STATICALLY_CONFIRMED" : "UNRESOLVED";
      findings.push({ rule_id: "CDAS-NODE-TLS-ENV-DISABLED", family: "TRANSPORT", language: "node", status, origin_class: "production", location, construct: short(cmd), endpoint_ids: [], consumer_ids: [], trace: null,
        attribution: { basis: "NONE", unattributed: [`package.json script '${name}': process-wide setting, not attributable to a handler`] },
        message: status === "STATICALLY_CONFIRMED" ? `script '${name}' sets NODE_TLS_REJECT_UNAUTHORIZED=0: certificate validation is disabled for the process it starts`
          : `script '${name}' sets NODE_TLS_REJECT_UNAUTHORIZED to a value that is not a literal 0: not resolved statically` });
    }
  }

  const sorted = findings.sort((a, b) => byCodeUnit(`${a.location.path}:${String(a.location.line ?? 0).padStart(8, "0")}:${String(a.location.column ?? 0).padStart(6, "0")}|${a.rule_id}|${a.construct}`,
    `${b.location.path}:${String(b.location.line ?? 0).padStart(8, "0")}:${String(b.location.column ?? 0).padStart(6, "0")}|${b.rule_id}|${b.construct}`));
  const out: BoundaryFinding[] = sorted.map((f) => ({ finding_id: `BND-${hashJson({ r: f.rule_id, l: f.location, c: f.construct, m: f.message }).slice(0, 16)}`, ...f }));
  const ids = new Set<string>();
  for (const f of out) { let id = f.finding_id; for (let i = 2; ids.has(id); i++) id = `${f.finding_id}-${i}`; f.finding_id = id; ids.add(id); }

  const rule_summary = BOUNDARY_RULE_DEFS.map((d) => {
    const of = (o: "production" | "test", s: BoundaryStatus): number => out.filter((f) => f.rule_id === d.rule_id && f.origin_class === o && f.status === s).length;
    return { rule_id: d.rule_id, family: d.family, description: d.description, evaluated: evaluated.get(d.rule_id)!,
      confirmed: of("production", "STATICALLY_CONFIRMED"), unresolved: of("production", "UNRESOLVED"), outside_capability: of("production", "OUTSIDE_CAPABILITY"),
      test_confirmed: of("test", "STATICALLY_CONFIRMED"), test_unresolved: of("test", "UNRESOLVED"), test_outside_capability: of("test", "OUTSIDE_CAPABILITY") };
  });

  const analyses: Analysis[] = [];
  const A = (analysis_id: string, status: Analysis["status"], reason: string, units: string[], deferred_to: string | null = null): void => { analyses.push({ analysis_id, status, reason, units, deferred_to }); };
  const paths = input.modules.map((x) => x.path).sort(byCodeUnit);
  A("node.boundary.transport", "PARTIAL", "syntax-only: literal TLS options, NODE_TLS_REJECT_UNAUTHORIZED assignments and package.json scripts, checkServerIdentity overrides, literal http:// / ws:// URLs at outbound calls and URL-named properties (loopback hosts excluded), cookie options with secure/httpOnly false; each finding is attributed to the handlers whose execution contains it (enclosing handler / route middleware, lexical nesting, resolved callers; module-level and unresolved contexts listed as unattributed). Not covered: options built dynamically or passed through spreads, agents configured in packages, .env / container / CI environment, omitted cookie flags (runtime TRANSPORT HEADERS_SHOW covers declared cookies)", paths);
  A("node.boundary.buffer", "PARTIAL", "syntax-only: allocation sizes and offset/length arguments of Buffer / ArrayBuffer / typed-array / DataView APIs traced to request data with the Stage 6 request tracer; range methods (slice, subarray, copy, ...) only on receivers syntactically bound to a buffer construction. No type information: buffers received from packages or parameters are not recognised; bounds checks are not evaluated", paths);
  if (unparsed.length) A("node.boundary.parse", "INCONCLUSIVE", "sources with parse errors: constructs in unparsed regions may be missed", unparsed.sort(byCodeUnit));
  const csFiles = (input.files ?? []).filter((f) => f.language === "csharp").map((f) => f.path).sort(byCodeUnit);
  if (facts !== null) A("csharp.boundary.buffer", "PARTIAL", "Roslyn syntax only: non-constant stackalloc sizes, Marshal.Copy, Slice/AsSpan/AsMemory with non-constant bounds (UNRESOLVED: no semantic model, origins not traced), unsafe/fixed sites (OUTSIDE_CAPABILITY). Named constants are not resolved; Span constructors over pointers, Unsafe.* and MemoryMarshal.* are not inspected", csFiles);
  else if (csFiles.length) A("csharp.boundary.buffer", "NOT_PERFORMED", `C# buffer rules did not run: ${input.csharp_unavailable ?? "the C# helper produced no facts"}`, csFiles);
  const cppUnits = (input.files ?? []).filter((f) => f.language === "cpp" || f.language === "c" || f.language === "c-or-cpp-header").map((f) => f.path).sort(byCodeUnit);
  if (cpp !== null) {
    const cats = cpp.categories.filter((c) => c.id === "memory-safety" || c.id === "bounds-integer");
    A("cpp.boundary.buffer", cats.some((c) => c.status === "NOT_PERFORMED") ? "NOT_PERFORMED" : "PARTIAL", `consumed from Stage 5B (${cats.map((c) => `${c.id}: ${c.status}; not performed: ${c.not_performed.join(", ") || "none"}`).join(" | ")})`, cppUnits, cats[0]?.deferred_to ?? null);
  } else if (cppUnits.length) A("cpp.boundary.buffer", "NOT_PERFORMED", "no Stage 5B C++ analysis was supplied for this binding: C/C++ buffer findings are not reported", cppUnits, "Stage 5B");
  if (pkgUnparsed.length) A("node.boundary.package_json", "INCONCLUSIVE", "package.json that is not valid JSON: scripts not scanned", pkgUnparsed.sort(byCodeUnit));
  return { findings: out, rule_summary, analyses };
}

/** Stage 9c entry point (read-only; nothing is executed): Node boundary rules over the binding-verified inventory capture. */
export function runBoundaryRules(root: string, opts: RunInventoryOptions = {}, cpp: CppAnalysis | null = null): { report: BoundaryRules; binding: SourceBinding; capture: InventoryCapture } {
  let cap: InventoryCapture | null = null;
  const { inventory, binding } = runInventory(root, opts, (c) => { cap = c; });
  if (cap === null) throw new Error("inventory did not produce intermediate results");
  const c: InventoryCapture = cap;
  const tracer = makeRequestTracer({ graph: c.graph, endpoints: inventory.endpoints.filter((e) => e.language === "node"), consumers: inventory.consumers, scan: c.node.scan });
  const pkg = new Map<string, string>();
  for (const f of c.files) if (f.path === "package.json" || f.path.endsWith("/package.json")) { const t = c.read(f.path); if (t !== null) pkg.set(f.path, t); }
  if (cpp !== null && cpp.binding.subject_hash !== binding.subject_hash)
    throw new Error(`the Stage 5B C++ analysis is bound to subject ${cpp.binding.subject_hash}, not to the subject of this run ${binding.subject_hash}`);
  const a = analyzeBoundaries({ modules: c.graph.modules, tracer, package_json: pkg, csharp_facts: c.csharp_facts, csharp_unavailable: c.csharp_unavailable, files: c.files, cpp });
  const report = BoundaryRulesSchema.parse({
    schema: BOUNDARY_RULES_SCHEMA,
    cdas: { tool: BOUNDARY_RULES_TOOL_ID, stage: "9c", parser: { name: "typescript", version: ts.version }, rules_hash: boundaryRulesHash(), rules_version: BOUNDARY_RULES.version },
    binding: { subject_hash: binding.subject_hash, binding_hash: bindingHash(binding) },
    mode: "SYNTAX_ONLY",
    findings: a.findings, rule_summary: a.rule_summary, analyses: a.analyses,
  });
  return { report, binding, capture: c };
}

