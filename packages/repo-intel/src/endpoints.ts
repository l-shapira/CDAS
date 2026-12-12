import ts from "typescript";
import { hashJson } from "@cdas/core";
import type { Location } from "@cdas/findings";
import { chain, isFunctionLike, loc, requireOf, staticString, walk, type Module, type ModuleGraph } from "./ast.js";
import { FRAMEWORKS, nodeFrameworkForModule } from "./catalog.js";
import type { Analysis, Consumer, Endpoint } from "./schemas.js";

/**
 * Static Node/JS/TS endpoint inventory (Stage 4a; doc §0A.3, §55 item 8). Recognized registrations of the
 * SUPPORTED catalog frameworks are inventoried; everything route-like that cannot be resolved (dynamic paths,
 * computed methods, unresolved mounts/receivers, unsupported frameworks, raw http servers, syntax errors) becomes an
 * explicit INCONCLUSIVE endpoint or analysis entry. Nothing disappears, and absence of entries is not absence of
 * endpoints.
 */

const EXPRESS_METHODS = new Set(["get", "post", "put", "patch", "delete", "del", "options", "head", "all"]);
const FASTIFY_METHODS = new Set(["get", "post", "put", "patch", "delete", "options", "head", "all"]);
const NEST_HTTP = new Map([["Get", "GET"], ["Post", "POST"], ["Put", "PUT"], ["Patch", "PATCH"], ["Delete", "DELETE"], ["Options", "OPTIONS"], ["Head", "HEAD"], ["All", "ALL"]]);
const GRAPHQL_HANDLERS = new Set(["graphqlHTTP", "createHandler", "expressMiddleware", "createYoga", "graphqlExpress"]);

type Fw = "express" | "fastify";
interface Receiver { id: string; fw: Fw; kind: "app" | "router" | "scope"; parents: { parent: string; prefix: string | null; via: string }[] }

export interface HandlerRef { module: Module; nodes: ts.Node[] }

export interface NodeSurface {
  endpoints: Endpoint[];
  consumers: Consumer[];
  graphql_operations: { kind: string; name: string; source: string }[];
  analyses: Analysis[];
  frameworks: Map<string, Set<string>>;
  /** endpoint/consumer id → nodes to scan for chain indicators (handler, middlewares). */
  scan: Map<string, HandlerRef>;
}

const joinPath = (a: string, b: string): string => {
  const left = a.replace(/\/+$/, "");
  const r = b === "" || b === "/" ? left || "/" : `${left}${b.startsWith("/") ? "" : "/"}${b}`;
  return r.startsWith("/") ? r : `/${r}`;
};
const methodOf = (m: string): string => (m === "del" ? "DELETE" : m.toUpperCase());
const short = (s: string): string => (s.length > 80 ? `${s.slice(0, 77)}...` : s);

export function inventoryNode(graph: ModuleGraph): NodeSurface {
  const out: NodeSurface = { endpoints: [], consumers: [], graphql_operations: [], analyses: [], frameworks: new Map(), scan: new Map() };
  const receivers = new Map<string, Receiver>();
  const inconclusive = new Map<string, { reason: string; units: Set<string> }>();
  const flag = (id: string, reason: string, unit: string): void => {
    const e = inconclusive.get(id) ?? inconclusive.set(id, { reason, units: new Set() }).get(id)!;
    e.units.add(unit);
  };
  // Test sources are inventoried too (origin-tagged from their path evidence); nothing is silently dropped.
  const prod = graph.modules;

  /* ---------- frameworks used, unsupported frameworks, syntax errors ---------- */
  for (const m of graph.modules) {
    if (m.parse_errors > 0) flag("node.syntax", "files with syntax errors: their inventory may be incomplete", `${m.path} (${m.parse_errors} parse diagnostics)`);
    for (const b of m.imports.values()) {
      const fw = nodeFrameworkForModule(b.module);
      if (!fw) continue;
      (out.frameworks.get(fw.id) ?? out.frameworks.set(fw.id, new Set()).get(fw.id)!).add(m.path);
      if (fw.adapter === "UNSUPPORTED" && fw.id !== "node-http")
        flag(`node.unsupported.${fw.id}`, `imports '${fw.id}', which has no Stage 4a adapter: its routes/handlers are not inventoried`, m.path);
    }
  }

  /* ---------- receiver creation ---------- */
  const importOf = (m: Module, e: ts.Expression): { module: string; name: string } | null => {
    if (ts.isIdentifier(e)) return m.imports.get(e.text) ?? null;
    const r = requireOf(e);
    return r !== null ? { module: r, name: "*" } : null;
  };
  const creator = (m: Module, e0: ts.Expression): { fw: Fw; kind: "app" | "router" } | null => {
    let e = e0;
    while (ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e)) e = e.expression;
    if (!ts.isCallExpression(e)) return null;
    const c = e.expression;
    const direct = importOf(m, c);
    if (direct?.module === "express") return direct.name === "Router" ? { fw: "express", kind: "router" } : direct.name === "default" || direct.name === "*" ? { fw: "express", kind: "app" } : null;
    if (direct?.module === "fastify" && ["default", "*", "fastify", "Fastify"].includes(direct.name)) return { fw: "fastify", kind: "app" };
    if (ts.isPropertyAccessExpression(c) && c.name.text === "Router" && importOf(m, c.expression)?.module === "express") return { fw: "express", kind: "router" };
    return null;
  };
  for (const m of prod) {
    for (const [name, init] of m.vars) { const c = creator(m, init); if (c) receivers.set(`${m.path}#${name}`, { id: `${m.path}#${name}`, ...c, parents: [] }); }
    const d = m.exports.get("default");
    if (d && ts.isExpression(d)) { const c = creator(m, d); if (c) receivers.set(`${m.path}#default`, { id: `${m.path}#default`, ...c, parents: [] }); }
  }

  /* ---------- receiver resolution (scoped params, file vars, relative imports) ---------- */
  const scopeKey = (m: Module, fn: ts.Node, i: number): string => `${m.path}@${fn.getStart(m.sf)}:${i}`;
  const exported = (t: Module, key: string): string[] | null => {
    const n = t.exports.get(key);
    if (!n) return null;
    if (ts.isIdentifier(n) && receivers.has(`${t.path}#${n.text}`)) return [`${t.path}#${n.text}`];
    if (key !== "default" && receivers.has(`${t.path}#${key}`)) return [`${t.path}#${key}`];
    if (receivers.has(`${t.path}#default`) && key === "default") return [`${t.path}#default`];
    return null;
  };
  const resolveRecv = (m: Module, e: ts.Expression): string[] | null | undefined => {
    if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isTypeAssertionExpression(e)) return resolveRecv(m, e.expression);
    const req = requireOf(e);
    if (req !== null) { const t = graph.resolve(m, req); return t ? exported(t, "default") : t; }
    if (!ts.isIdentifier(e)) return null;
    for (let p: ts.Node | undefined = e.parent; p; p = p.parent) {
      if (isFunctionLike(p)) {
        const i = p.parameters.findIndex((x) => ts.isIdentifier(x.name) && x.name.text === e.text);
        if (i >= 0) { const k = scopeKey(m, p, i); return receivers.has(k) ? [k] : null; }
      }
    }
    if (receivers.has(`${m.path}#${e.text}`)) return [`${m.path}#${e.text}`];
    const b = m.imports.get(e.text);
    if (!b) return null;
    const t = graph.resolve(m, b.module);
    if (!t) return t;
    return exported(t, b.name === "*" ? "default" : b.name);
  };
  const link = (child: string, fw: Fw, parent: string, prefix: string | null, via: string): boolean => {
    const r = receivers.get(child) ?? receivers.set(child, { id: child, fw, kind: "scope", parents: [] }).get(child)!;
    if (r.parents.some((p) => p.parent === parent && p.prefix === prefix && p.via === via)) return false;
    r.parents.push({ parent, prefix, via });
    return true;
  };

  const graphqlMounts: { m: Module; node: ts.CallExpression; receiver: string; prefix: string | null; handler: string }[] = [];
  const nestPrefixes: { value: string | null; at: string }[] = [];
  const nestNotes: string[] = [];

  /* ---------- pass 2: mounts, plugins, receivers passed to functions (fixpoint) ---------- */
  const calls = (m: Module): ts.CallExpression[] => { const xs: ts.CallExpression[] = []; walk(m.sf, (n) => { if (ts.isCallExpression(n)) xs.push(n); }); return xs; };
  const callsByModule = new Map(prod.map((m) => [m, calls(m)]));
  for (let round = 0, changed = true; changed; round++) {
    if (round > 16) { flag("node.mounts", "mount/plugin resolution did not converge within 16 rounds", "(module graph)"); break; }
    changed = false;
    for (const [m, cs] of callsByModule) for (const call of cs) {
      const c = call.expression;
      // receiver passed as an argument: f(app) → f's parameter i is an alias of app
      call.arguments.forEach((a, i) => {
        const rs = ts.isIdentifier(a) ? resolveRecv(m, a) : null;
        if (!rs || ts.isPropertyAccessExpression(c)) return;
        const fn = graph.functionOf(m, c);
        if (fn) for (const r of rs) changed = link(scopeKey(fn.module, fn.fn, i), receivers.get(r)!.fw, r, "", `passed as argument at ${m.path}:${loc(m, call).line}`) || changed;
      });
      if (!ts.isPropertyAccessExpression(c)) continue;
      const rs = resolveRecv(m, c.expression);
      if (!rs) continue;
      const where = `${m.path}:${loc(m, call).line}`;
      for (const r of rs) {
        const fw = receivers.get(r)!.fw;
        if (fw === "express" && c.name.text === "use") {
          const args = [...call.arguments];
          let prefixes: (string | null)[] = [""];
          const first = args[0];
          if (first && args.length > 1) {
            const s = staticString(m, first);
            if (s !== null) { prefixes = [s]; args.shift(); }
            else if (ts.isArrayLiteralExpression(first)) { prefixes = first.elements.map((x) => staticString(m, x as ts.Expression)); args.shift(); }
            else if (ts.isTemplateExpression(first) || ts.isRegularExpressionLiteral(first)) { prefixes = [null]; args.shift(); }
            else if (ts.isIdentifier(first) && !resolveRecv(m, first) && graph.functionOf(m, first) === null && !m.imports.has(first.text)) { prefixes = [null]; args.shift(); }
          }
          for (const a of args) {
            const kids = resolveRecv(m, a);
            if (kids) { for (const k of kids) for (const p of prefixes) changed = link(k, "express", r, p, `use() at ${where}`) || changed; continue; }
            if (kids === undefined) flag("node.mounts", "use() argument imported from a relative module that does not resolve to a bound file", where);
            if (ts.isCallExpression(a)) {
              const callee = chain(a.expression) ?? "";
              const name = callee.split(".").pop() ?? "";
              if (GRAPHQL_HANDLERS.has(name)) for (const p of prefixes) graphqlMounts.push({ m, node: call, receiver: r, prefix: p, handler: name });
              else if (graph.functionOf(m, a.expression)) flag("node.mounts", "use() mounts the result of a repository function (may return a router); its routes are not attributed", where);
            } else if (ts.isIdentifier(a)) {
              const init = m.vars.get(a.text);
              if (init && ts.isCallExpression(init) && GRAPHQL_HANDLERS.has(chain(init.expression)?.split(".").pop() ?? ""))
                for (const p of prefixes) graphqlMounts.push({ m, node: call, receiver: r, prefix: p, handler: chain(init.expression)! });
            }
          }
        }
        if (fw === "fastify" && c.name.text === "register") {
          let plugin = call.arguments[0];
          if (!plugin) continue;
          let wrapped = false;
          if (ts.isCallExpression(plugin) && importOf(m, plugin.expression)?.module === "fastify-plugin") { wrapped = true; plugin = plugin.arguments[0]; }
          if (!plugin) continue;
          const fn = graph.functionOf(m, plugin);
          if (fn === null) continue; // package plugin (e.g. @fastify/cors): not a route source
          if (fn === undefined) { flag("node.mounts", "register() plugin from a relative module that does not resolve", where); continue; }
          const opts = call.arguments[1];
          let prefix: string | null = "";
          if (opts && ts.isObjectLiteralExpression(opts)) {
            const p = opts.properties.find((x) => ts.isPropertyAssignment(x) && x.name.getText(m.sf) === "prefix") as ts.PropertyAssignment | undefined;
            if (p) prefix = staticString(m, p.initializer);
          } else if (opts) prefix = null;
          if (wrapped) { prefix = null; flag("node.mounts", "fastify-plugin wrapper: encapsulation/prefix semantics not modelled; its routes are INCONCLUSIVE", where); }
          changed = link(scopeKey(fn.module, fn.fn, 0), "fastify", r, prefix, `register() at ${where}`) || changed;
        }
      }
    }
  }

  /* ---------- prefix expansion ---------- */
  const prefixes = (id: string, seen: Set<string> = new Set()): { prefix: string | null; chain: string[]; reason: string | null }[] => {
    const r = receivers.get(id)!;
    if (r.kind === "app") return [{ prefix: "", chain: [id], reason: null }];
    if (seen.has(id) || seen.size > 32) return [{ prefix: null, chain: [id], reason: "mount cycle or depth limit" }];
    if (r.parents.length === 0) return [{ prefix: null, chain: [id], reason: `${r.kind === "router" ? "router" : "receiver"} is not mounted from a recognized application: full path unknown` }];
    const next = new Set(seen).add(id);
    return r.parents.flatMap((p) => prefixes(p.parent, next).map((x) => ({
      prefix: x.prefix === null || p.prefix === null ? null : joinPath(x.prefix, p.prefix),
      chain: [...x.chain, `${p.prefix ?? "<unresolved prefix>"} (${p.via})`, id],
      reason: x.reason ?? (p.prefix === null ? `mount prefix not statically resolvable (${p.via})` : null),
    })));
  };

  /* ---------- handler resolution ---------- */
  const handlerOf = (m: Module, e: ts.Expression | undefined): { handler: Endpoint["handler"]; nodes: HandlerRef | null; reason: string | null } => {
    if (!e) return { handler: { kind: "none", name: null, location: null }, nodes: null, reason: "no handler argument" };
    if (isFunctionLike(e)) return { handler: { kind: "inline", name: null, location: loc(m, e) }, nodes: { module: m, nodes: [e] }, reason: null };
    if (ts.isCallExpression(e) && e.arguments[0]) {
      const inner = handlerOf(m, e.arguments[0]);
      if (inner.handler.kind !== "unresolved") return { ...inner, reason: `handler wrapped by ${short(chain(e.expression) ?? "call")}` };
    }
    let fn = graph.functionOf(m, e);
    if (fn === null && ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression)) {
      const t = graph.importTarget(m, e.expression.text);
      const n = t ? t.module.exports.get(e.name.text) : undefined;
      if (t && n) fn = graph.functionOf(t.module, ts.isExpression(n) ? n : (n as ts.Expression));
    }
    const name = chain(e) ?? short(e.getText(m.sf));
    if (fn) return { handler: { kind: "function", name, location: loc(fn.module, fn.fn) }, nodes: { module: fn.module, nodes: [fn.fn] }, reason: null };
    return { handler: { kind: "unresolved", name, location: null }, nodes: null, reason: `handler '${name}' not statically resolvable` };
  };

  const originOf = (path: string): { origin: "production" | "test"; origin_evidence: string | null } => {
    const ev = graph.byPath.get(path)?.test_evidence ?? null;
    return { origin: ev ? "test" : "production", origin_evidence: ev };
  };
  const emit = (e: Omit<Endpoint, "endpoint_id" | "documented_by" | "test_refs" | "client_refs" | "runtime" | "webhook" | "statically_analyzed" | "origin" | "origin_evidence">, nodes: HandlerRef | null, extra: ts.Node[] = [], em?: Module): void => {
    const endpoint_id = `EP-${hashJson({ f: e.framework, k: e.kind, m: e.method, p: e.path, r: e.route_path, at: e.registration, c: e.mount_chain }).slice(0, 16)}`;
    if (out.endpoints.some((x) => x.endpoint_id === endpoint_id)) return;
    const scan: ts.Node[] = [...(nodes?.nodes ?? [])];
    out.endpoints.push({ ...e, ...originOf(e.registration.path), endpoint_id, documented_by: [], test_refs: [], client_refs: [], runtime: "NOT_PERFORMED", webhook: null, statically_analyzed: nodes !== null });
    if (nodes) out.scan.set(endpoint_id, { module: nodes.module, nodes: scan });
    if (extra.length && em) out.scan.set(`${endpoint_id}:mw`, { module: em, nodes: extra });
  };

  const route = (m: Module, call: ts.CallExpression, recv: string, method: string | null, pathArgs: (string | null)[], pathReason: string | null, handlerExpr: ts.Expression | undefined, mws: ts.Expression[]): void => {
    const r = receivers.get(recv)!;
    const h = handlerOf(m, handlerExpr);
    for (const rp of pathArgs) for (const pre of prefixes(recv)) {
      const reasons = [pathReason, rp === null && !pathReason ? "route path not statically resolvable" : null, pre.reason, h.reason].filter((x): x is string => !!x);
      const full = rp === null || pre.prefix === null ? null : joinPath(pre.prefix, rp);
      emit({
        language: "node", framework: r.fw, kind: "http", method, path: full, route_path: rp,
        status: method !== null && full !== null ? "CLASSIFIED" : "INCONCLUSIVE", reasons,
        registration: loc(m, call), handler: h.handler,
        middlewares: mws.map((x) => short(chain(x) ?? (isFunctionLike(x) ? "(inline)" : x.getText(m.sf)))), mount_chain: pre.chain,
      }, h.nodes, mws, m);
    }
  };

  const pathsOf = (m: Module, a: ts.Expression | undefined): { paths: (string | null)[]; reason: string | null } => {
    if (!a) return { paths: [null], reason: "no path argument" };
    const s = staticString(m, a);
    if (s !== null) return { paths: [s], reason: null };
    if (ts.isArrayLiteralExpression(a)) return { paths: a.elements.map((x) => staticString(m, x as ts.Expression)), reason: a.elements.some((x) => staticString(m, x as ts.Expression) === null) ? "some array path elements are not static" : null };
    if (ts.isRegularExpressionLiteral(a)) return { paths: [null], reason: `regular-expression route ${a.text}: concrete paths not enumerable` };
    return { paths: [null], reason: `dynamic route path '${short(a.getText(m.sf))}'` };
  };

  /* ---------- pass 3: registrations ---------- */
  for (const [m, cs] of callsByModule) for (const call of cs) {
    const c = call.expression;
    if (ts.isElementAccessExpression(c)) {
      const rs = resolveRecv(m, c.expression);
      if (rs) for (const r of rs) emit({
        language: "node", framework: receivers.get(r)!.fw, kind: "http", method: null, path: null, route_path: null, status: "INCONCLUSIVE",
        reasons: [`computed registration method '${short(c.argumentExpression.getText(m.sf))}'`], registration: loc(m, call),
        handler: { kind: "unresolved", name: null, location: null }, middlewares: [], mount_chain: [r],
      }, null);
      continue;
    }
    if (!ts.isPropertyAccessExpression(c)) continue;
    const name = c.name.text;
    // express route chains: app.route('/x').get(h).post(h)
    if (EXPRESS_METHODS.has(name) && ts.isCallExpression(c.expression)) {
      let inner: ts.Expression = c.expression;
      while (ts.isCallExpression(inner) && ts.isPropertyAccessExpression(inner.expression) && EXPRESS_METHODS.has(inner.expression.name.text)) inner = inner.expression.expression;
      if (ts.isCallExpression(inner) && ts.isPropertyAccessExpression(inner.expression) && inner.expression.name.text === "route") {
        const rs = resolveRecv(m, inner.expression.expression);
        if (rs) {
          const p = pathsOf(m, inner.arguments[0]);
          const args = [...call.arguments];
          for (const r of rs) route(m, call, r, methodOf(name), p.paths, p.reason, args[args.length - 1], args.slice(0, -1));
          continue;
        }
      }
    }
    const rs = resolveRecv(m, c.expression);
    if (rs) {
      for (const r of rs) {
        const fw = receivers.get(r)!.fw;
        const args = [...call.arguments];
        if (fw === "express" && EXPRESS_METHODS.has(name) && args.length >= 2) {
          const p = pathsOf(m, args[0]);
          route(m, call, r, methodOf(name), p.paths, p.reason, args[args.length - 1], args.slice(1, -1));
        } else if (fw === "fastify" && FASTIFY_METHODS.has(name) && args.length >= 2) {
          const p = pathsOf(m, args[0]);
          let handler = args[args.length - 1];
          if (handler && ts.isObjectLiteralExpression(handler)) handler = propOf(m, handler, "handler");
          route(m, call, r, methodOf(name), p.paths, p.reason, handler, []);
        } else if (fw === "fastify" && name === "route" && args[0] && ts.isObjectLiteralExpression(args[0])) {
          const o = args[0];
          const me = propOf(m, o, "method");
          const methods = me === undefined ? [null] : ts.isArrayLiteralExpression(me) ? me.elements.map((x) => staticString(m, x as ts.Expression)) : [staticString(m, me)];
          const p = pathsOf(m, propOf(m, o, "url") ?? propOf(m, o, "path"));
          for (const mt of methods) route(m, call, r, mt === null ? null : mt.toUpperCase(), p.paths, mt === null ? "route method not statically resolvable" : p.reason, propOf(m, o, "handler"), []);
        }
      }
      continue;
    }
    // route-like call on an unresolved receiver
    const a0 = call.arguments[0];
    const last = call.arguments[call.arguments.length - 1];
    if (EXPRESS_METHODS.has(name) && call.arguments.length >= 2 && a0 && last && (isFunctionLike(last) || ts.isIdentifier(last))) {
      const s = staticString(m, a0);
      if (s !== null && s.startsWith("/")) emit({
        language: "node", framework: "unknown", kind: "http", method: methodOf(name), path: null, route_path: s, status: "INCONCLUSIVE",
        reasons: [`route-like registration on unresolved receiver '${short(c.expression.getText(m.sf))}'`],
        registration: loc(m, call), handler: handlerOf(m, last).handler, middlewares: [], mount_chain: [],
      }, handlerOf(m, last).nodes);
    }
    // raw node http servers whose routing is inside the request handler
    if (name === "createServer") {
      const imp = importOf(m, c.expression);
      if (imp && ["http", "https", "http2", "node:http", "node:https", "node:http2"].includes(imp.module)) {
        const arg = call.arguments.find((x) => !ts.isObjectLiteralExpression(x));
        if (!arg || !resolveRecv(m, arg)) emit({
          language: "node", framework: "node-http", kind: "http", method: null, path: null, route_path: null, status: "INCONCLUSIVE",
          reasons: ["raw node:http server: routing is inside the request handler and not statically enumerated"],
          registration: loc(m, call), handler: handlerOf(m, arg).handler, middlewares: [], mount_chain: [],
        }, handlerOf(m, arg).nodes);
      }
    }
    if (name === "applyMiddleware" && call.arguments[0] && ts.isObjectLiteralExpression(call.arguments[0])) {
      const p = propOf(m, call.arguments[0], "path");
      const s = p ? staticString(m, p) : "/graphql";
      gql(m, call, s, s === null ? "applyMiddleware path not static" : null, [], "apollo-server");
    }
    if (name === "setGlobalPrefix") nestPrefixes.push({ value: staticString(m, call.arguments[0]), at: `${m.path}:${loc(m, call).line}` });
    if (name === "enableVersioning") nestNotes.push(`URI versioning enabled at ${m.path}:${loc(m, call).line}: version segments are not applied to paths`);
  }
  for (const c of callsByModule) for (const call of c[1]) {
    if (ts.isIdentifier(call.expression) && call.expression.text === "startStandaloneServer")
      gql(c[0], call, "/", null, [], "@apollo/server(standalone)");
  }
  for (const g of graphqlMounts) for (const pre of prefixes(g.receiver))
    gql(g.m, g.node, g.prefix === null || pre.prefix === null ? null : joinPath(pre.prefix, g.prefix), [pre.reason, g.prefix === null ? "mount prefix not static" : null].filter((x): x is string => !!x).join("; ") || null, pre.chain, g.handler);

  function gql(m: Module, call: ts.CallExpression, path: string | null, reason: string | null, mchain: string[], fw: string): void {
    emit({
      language: "node", framework: fw, kind: "graphql", method: "ANY", path, route_path: path, status: path === null ? "INCONCLUSIVE" : "CLASSIFIED",
      reasons: reason ? [reason, "GraphQL operations are listed separately; per-operation coverage is not an HTTP endpoint count"] : ["GraphQL operations are listed separately; per-operation coverage is not an HTTP endpoint count"],
      registration: loc(m, call), handler: { kind: "none", name: fw, location: null }, middlewares: [], mount_chain: mchain,
    }, null);
  }

  /* ---------- NestJS decorators ---------- */
  for (const m of prod) walk(m.sf, (n) => {
    if (!ts.isClassDeclaration(n)) return;
    const decos = (x: ts.Node): { name: string; args: readonly ts.Expression[]; node: ts.Decorator }[] =>
      (ts.canHaveDecorators(x) ? ts.getDecorators(x) ?? [] : []).flatMap((d) => {
        const e = d.expression;
        const id = ts.isCallExpression(e) ? e.expression : e;
        if (!ts.isIdentifier(id)) return [];
        const b = m.imports.get(id.text);
        if (!b || !b.module.startsWith("@nestjs/")) return [];
        return [{ name: b.name === "default" || b.name === "*" ? id.text : b.name, args: ts.isCallExpression(e) ? e.arguments : [], node: d }];
      });
    const cls = decos(n);
    const ctl = cls.find((d) => d.name === "Controller");
    const gw = cls.find((d) => d.name === "WebSocketGateway");
    const resolver = cls.find((d) => d.name === "Resolver");
    const className = n.name?.text ?? "(anonymous)";
    for (const mem of n.members) {
      if (!ts.isMethodDeclaration(mem)) continue;
      const mname = mem.name.getText(m.sf);
      for (const d of decos(mem)) {
        const h: Endpoint["handler"] = { kind: "function", name: `${className}.${mname}`, location: loc(m, mem) };
        if (ctl && NEST_HTTP.has(d.name)) {
          const cpaths = nestPaths(m, ctl.args[0]);
          const mpaths = nestPaths(m, d.args[0]);
          const globals = nestPrefixes.length ? nestPrefixes : [{ value: "", at: "(no setGlobalPrefix)" }];
          for (const g of globals) for (const cp of cpaths.paths) for (const mp of mpaths.paths) {
            const local = cp === null || mp === null ? null : joinPath(joinPath("", cp), mp);
            const full = local === null || g.value === null ? null : joinPath(g.value, local);
            const reasons = [cpaths.reason, mpaths.reason, g.value === null ? `global prefix not static (${g.at})` : null, ...nestNotes].filter((x): x is string => !!x);
            emit({
              language: "node", framework: "nestjs", kind: "http", method: NEST_HTTP.get(d.name)!, path: full, route_path: local,
              status: full !== null ? "CLASSIFIED" : "INCONCLUSIVE", reasons, registration: loc(m, d.node), handler: h,
              middlewares: decos(mem).filter((x) => x.name === "UseGuards" || x.name === "UseInterceptors" || x.name === "UsePipes").map((x) => `@${x.name}(${x.args.map((a) => a.getText(m.sf)).join(", ")})`),
              mount_chain: [`@Controller(${ctl.args.map((a) => a.getText(m.sf)).join(", ")})`, `global prefix ${g.value ?? "<unresolved>"} (${g.at})`],
            }, { module: m, nodes: [mem] });
          }
        }
        if (gw && d.name === "SubscribeMessage") {
          const ev = staticString(m, d.args[0]);
          const ns = gw.args.map((a) => (ts.isObjectLiteralExpression(a) ? propOf(m, a, "namespace") : undefined)).find((x) => x);
          const nsv = ns ? staticString(m, ns) : "/";
          emit({
            language: "node", framework: "nestjs", kind: "websocket-message", method: ev, path: nsv, route_path: nsv,
            status: ev !== null && nsv !== null ? "CLASSIFIED" : "INCONCLUSIVE", reasons: [ev === null ? "event name not static" : null, nsv === null ? "namespace not static" : null].filter((x): x is string => !!x),
            registration: loc(m, d.node), handler: h, middlewares: [], mount_chain: [`@WebSocketGateway(${gw.args.map((a) => a.getText(m.sf)).join(", ")})`],
          }, { module: m, nodes: [mem] });
        }
        if (d.name === "MessagePattern" || d.name === "EventPattern") {
          const src = d.args[0] ? staticString(m, d.args[0]) ?? (ts.isObjectLiteralExpression(d.args[0]) ? d.args[0].getText(m.sf) : null) : null;
          consumer(m, d.node, "nestjs-microservices", src, src === null ? ["pattern not static"] : [], h, { module: m, nodes: [mem] });
        }
        if (resolver && (d.name === "Query" || d.name === "Mutation" || d.name === "Subscription")) {
          const opts = d.args.find((a) => ts.isObjectLiteralExpression(a)) as ts.ObjectLiteralExpression | undefined;
          const nm = opts ? propOf(m, opts, "name") : undefined;
          out.graphql_operations.push({ kind: d.name.toUpperCase(), name: (nm ? staticString(m, nm) : null) ?? mname, source: `${m.path}:${loc(m, d.node).line}` });
        }
      }
    }
  });

  function nestPaths(m: Module, a: ts.Expression | undefined): { paths: (string | null)[]; reason: string | null } {
    if (!a) return { paths: [""], reason: null };
    if (ts.isObjectLiteralExpression(a)) { const p = propOf(m, a, "path"); return p ? pathsOf(m, p) : { paths: [""], reason: null }; }
    return pathsOf(m, a);
  }

  /* ---------- websockets (ws, socket.io) ---------- */
  for (const m of prod) walk(m.sf, (n) => {
    if (ts.isNewExpression(n)) {
      const callee = n.expression;
      const imp = ts.isIdentifier(callee) ? m.imports.get(callee.text) : ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) ? (() => { const b = m.imports.get(callee.expression.text); return b ? { module: b.module, name: callee.name.text } : undefined; })() : undefined;
      const opts = n.arguments?.find((a) => ts.isObjectLiteralExpression(a)) as ts.ObjectLiteralExpression | undefined;
      if (imp?.module === "ws" && ["WebSocketServer", "Server"].includes(imp.name)) {
        const p = opts ? propOf(m, opts, "path") : undefined;
        const noServer = opts ? propOf(m, opts, "noServer") : undefined;
        const path = p ? staticString(m, p) : "*";
        const reasons = [p && path === null ? "ws path not static" : null, !p ? "no path option: accepts upgrades on every path of the attached server" : null, noServer ? "noServer: upgrade routing is manual and not analyzed" : null].filter((x): x is string => !!x);
        emit({ language: "node", framework: "ws", kind: "websocket", method: "UPGRADE", path: noServer ? null : path, route_path: path, status: path !== null && !noServer ? "CLASSIFIED" : "INCONCLUSIVE", reasons, registration: loc(m, n), handler: { kind: "none", name: null, location: null }, middlewares: [], mount_chain: [] }, null);
      }
      if (imp?.module === "socket.io" && imp.name === "Server") socketIo(m, n, opts);
      if (imp?.module === "bullmq" && imp.name === "Worker") {
        const q = n.arguments?.[0] ? staticString(m, n.arguments[0]) : null;
        const h = handlerOf(m, n.arguments?.[1]);
        consumer(m, n, "bullmq", q, [q === null ? "queue name not static" : null, h.reason].filter((x): x is string => !!x), h.handler, h.nodes);
      }
    }
    if (ts.isCallExpression(n)) {
      const imp = ts.isIdentifier(n.expression) ? m.imports.get(n.expression.text) : null;
      const req = requireOf(n.expression as ts.Expression);
      if (imp?.module === "socket.io" && (imp.name === "default" || imp.name === "*") || req === "socket.io") socketIo(m, n, n.arguments.find((a) => ts.isObjectLiteralExpression(a)) as ts.ObjectLiteralExpression | undefined);
      // message consumers
      if (ts.isPropertyAccessExpression(n.expression)) {
        const nm = n.expression.name.text;
        const usesKafka = [...m.imports.values()].some((b) => b.module === "kafkajs");
        const usesAmqp = [...m.imports.values()].some((b) => b.module === "amqplib" || b.module === "amqp-connection-manager");
        if (usesKafka && nm === "run" && n.arguments[0] && ts.isObjectLiteralExpression(n.arguments[0])) {
          const fn = propOf(m, n.arguments[0], "eachMessage") ?? propOf(m, n.arguments[0], "eachBatch");
          if (fn) {
            const recv = chain(n.expression.expression);
            const topics: string[] = [];
            let dyn = false;
            walk(m.sf, (x) => {
              if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) && x.expression.name.text === "subscribe" && chain(x.expression.expression) === recv && x.arguments[0] && ts.isObjectLiteralExpression(x.arguments[0])) {
                const t = propOf(m, x.arguments[0], "topic") ?? propOf(m, x.arguments[0], "topics");
                if (t && ts.isArrayLiteralExpression(t)) t.elements.forEach((e) => { const s = staticString(m, e as ts.Expression); if (s === null) dyn = true; else topics.push(s); });
                else if (t) { const s = staticString(m, t); if (s === null) dyn = true; else topics.push(s); }
              }
            });
            const h = handlerOf(m, fn);
            consumer(m, n, "kafkajs", topics.length ? topics.sort().join(",") : null, [topics.length === 0 ? "no static subscribe() topic for this consumer" : null, dyn ? "some topics are not static" : null, h.reason].filter((x): x is string => !!x), h.handler, h.nodes);
          }
        }
        if (usesAmqp && nm === "consume" && n.arguments.length >= 2) {
          const q = staticString(m, n.arguments[0]);
          const h = handlerOf(m, n.arguments[1]);
          consumer(m, n, "amqplib", q, [q === null ? "queue name not static" : null, h.reason].filter((x): x is string => !!x), h.handler, h.nodes);
        }
      }
    }
  });

  function socketIo(m: Module, n: ts.Node, opts: ts.ObjectLiteralExpression | undefined): void {
    const p = opts ? propOf(m, opts, "path") : undefined;
    const path = p ? staticString(m, p) : "/socket.io";
    emit({ language: "node", framework: "socket.io", kind: "websocket", method: "UPGRADE", path, route_path: path, status: path !== null ? "CLASSIFIED" : "INCONCLUSIVE", reasons: path === null ? ["socket.io path not static"] : [], registration: loc(m, n), handler: { kind: "none", name: null, location: null }, middlewares: [], mount_chain: [] }, null);
    // io.on('connection', socket => socket.on('event', h)) and io.of('/ns').on(...)
    const v = ts.isVariableDeclaration(n.parent) && ts.isIdentifier(n.parent.name) ? n.parent.name.text : null;
    if (!v) return;
    walk(m.sf, (x) => {
      if (!ts.isCallExpression(x) || !ts.isPropertyAccessExpression(x.expression) || x.expression.name.text !== "on") return;
      const ev = staticString(m, x.arguments[0]);
      if (ev !== "connection" && ev !== "connect") return;
      const target = x.expression.expression;
      let ns: string | null = "/";
      if (ts.isCallExpression(target) && ts.isPropertyAccessExpression(target.expression) && target.expression.name.text === "of" && chain(target.expression.expression) === v) ns = staticString(m, target.arguments[0]);
      else if (chain(target) !== v) return;
      const cb = x.arguments[1];
      if (!cb || !isFunctionLike(cb)) return;
      const sock = cb.parameters[0] && ts.isIdentifier(cb.parameters[0].name) ? cb.parameters[0].name.text : null;
      if (!sock) return;
      walk(cb, (y) => {
        if (!ts.isCallExpression(y) || !ts.isPropertyAccessExpression(y.expression) || y.expression.name.text !== "on" || chain(y.expression.expression) !== sock) return;
        const e = staticString(m, y.arguments[0]);
        const h = handlerOf(m, y.arguments[1]);
        emit({
          language: "node", framework: "socket.io", kind: "websocket-message", method: e, path: ns, route_path: ns,
          status: e !== null && ns !== null ? "CLASSIFIED" : "INCONCLUSIVE", reasons: [e === null ? "event name not static" : null, ns === null ? "namespace not static" : null, h.reason].filter((r): r is string => !!r),
          registration: loc(m, y), handler: h.handler, middlewares: [], mount_chain: [`io${ns && ns !== "/" ? `.of(${ns})` : ""}`],
        }, h.nodes);
      });
    });
  }

  function consumer(m: Module, n: ts.Node, fw: string, source: string | null, reasons: string[], handler: Endpoint["handler"], nodes: HandlerRef | null): void {
    const registration = loc(m, n);
    const consumer_id = `MC-${hashJson({ fw, source, registration }).slice(0, 16)}`;
    if (out.consumers.some((c) => c.consumer_id === consumer_id)) return;
    const status = source !== null && handler.kind !== "unresolved" ? "CLASSIFIED" : "INCONCLUSIVE";
    const empty = { status: "NOT_ANALYZED" as const, indicators: [] };
    out.consumers.push({ consumer_id, ...originOf(registration.path), framework: fw, source, status, reasons, registration, handler, chain: { schema_validation: empty, idempotency: empty, processing: empty }, runtime: "NOT_PERFORMED" });
    if (nodes) out.scan.set(consumer_id, nodes);
  }

  /* ---------- analysis ledger ---------- */
  for (const [id, e] of [...inconclusive].sort((a, b) => (a[0] < b[0] ? -1 : 1)))
    out.analyses.push({ analysis_id: id, status: "INCONCLUSIVE", reason: e.reason, units: [...e.units].sort(), deferred_to: null });
  const supported = FRAMEWORKS.filter((f) => f.language === "node" && f.adapter === "SUPPORTED").map((f) => f.id);
  out.analyses.push({
    analysis_id: "node.endpoints", status: prod.length ? "PARTIAL" : "NOT_PERFORMED",
    reason: prod.length
      ? `static inventory of catalog v1 adapters (${supported.join(", ")}); registrations outside these adapters are only visible as INCONCLUSIVE entries where recognizable, so absence of an entry is not absence of an endpoint`
      : "no JavaScript/TypeScript sources in scope",
    units: prod.map((m) => m.path), deferred_to: null,
  });
  out.endpoints.sort((a, b) => (a.endpoint_id < b.endpoint_id ? -1 : 1));
  out.consumers.sort((a, b) => (a.consumer_id < b.consumer_id ? -1 : 1));
  out.graphql_operations.sort((a, b) => (`${a.kind}|${a.name}|${a.source}` < `${b.kind}|${b.name}|${b.source}` ? -1 : 1));
  return out;
}

export function propOf(m: Module, o: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const p of o.properties) {
    if (ts.isPropertyAssignment(p) && p.name.getText(m.sf).replace(/^["']|["']$/g, "") === name) return p.initializer;
    if (ts.isShorthandPropertyAssignment(p) && p.name.text === name) return p.name;
    if (ts.isMethodDeclaration(p) && p.name.getText(m.sf) === name) return p as unknown as ts.Expression;
  }
  return undefined;
}

export const locationKey = (l: Location): string => `${l.path}:${l.line ?? 0}:${l.column ?? 0}`;
