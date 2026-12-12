import ts from "typescript";
import type { Location } from "@cdas/findings";
import { chain, loc, walk, type Module, type ModuleGraph } from "./ast.js";
import { SIGNATURE_HEADERS, TIMESTAMP_HEADERS, WEBHOOK_TERMS } from "./catalog.js";
import type { HandlerRef } from "./endpoints.js";
import { identifierWords } from "./lexicon.js";
import type { ChainStage, Consumer, Endpoint } from "./schemas.js";

/**
 * Webhooks as their own asset class (doc §55 item 9). Classification and chain indicators are static and lexical:
 * an indicator says "something that looks like signature verification appears in the handler", never that it works
 * or runs before processing. Chain ordering is a dataflow question (Stage 6); every runtime check is NOT_PERFORMED
 * until the Stage 8 sandbox and the Stage 9 webhook adversary exist.
 */

export const WEBHOOK_RUNTIME_CHECKS = [
  "valid signature", "invalid signature", "missing signature", "wrong secret", "wrong issuer", "wrong timestamp",
  "stale timestamp", "replay", "duplicate delivery", "modified payload", "modified headers", "wrong event type",
  "unexpected schema", "oversized payload", "malformed payload", "out-of-order event", "replayed event after successful processing",
];
const RUNTIME_REASON = "runtime webhook verification requires the Stage 8 sandbox and the Stage 9 webhook adversary";

type Stage = "authentication" | "trust" | "replay" | "schema_validation" | "idempotency";
interface Indicator { stage: Stage; indicator: string; location: Location }

const SIG_CALLS = ["createhmac", "createverify", "timingsafeequal", "constructevent", "verifysignature", "verifywebhook", "validaterequest", "verifyheader", "verifywebhooksignature"];

function scanNodes(ref: HandlerRef, graph: ModuleGraph, depth = 0, seen: Set<ts.Node> = new Set()): Indicator[] {
  const out: Indicator[] = [];
  const m = ref.module;
  for (const root of ref.nodes) {
    if (seen.has(root)) continue;
    seen.add(root);
    walk(root, (n) => {
      const at = (): Location => loc(m, n);
      if (ts.isCallExpression(n)) {
        const c = (chain(n.expression) ?? "").toLowerCase();
        const last = c.split(".").pop() ?? "";
        if (SIG_CALLS.includes(last) || (last === "verify" && /webhook|signature|svix|hmac/.test(c))) out.push({ stage: "authentication", indicator: `call ${chain(n.expression)}`, location: at() });
        if (/(^|\.)(express|bodyparser)\.raw$/.test(c) || c === "raw") out.push({ stage: "authentication", indicator: `raw body parser ${chain(n.expression)}`, location: at() });
        if (["parse", "safeparse", "parseasync", "validate", "validateorreject", "validatesync", "assert"].includes(last) && c.includes(".") && !c.startsWith("json.")) out.push({ stage: "schema_validation", indicator: `call ${chain(n.expression)}`, location: at() });
        // follow one level into repository functions the handler calls
        if (depth < 2) { const fn = graph.functionOf(m, n.expression); if (fn) out.push(...scanNodes({ module: fn.module, nodes: [fn.fn] }, graph, depth + 1, seen)); }
      }
      if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
        const s = n.text.toLowerCase();
        if (SIGNATURE_HEADERS.includes(s)) out.push({ stage: "authentication", indicator: `signature header '${n.text}'`, location: at() });
        if (TIMESTAMP_HEADERS.includes(s)) out.push({ stage: "replay", indicator: `timestamp header '${n.text}'`, location: at() });
      }
      if (ts.isPropertyAccessExpression(n) && chain(n.expression) === "process.env") {
        const w = identifierWords(n.name.text);
        if (w.includes("secret") || w.includes("webhook") || w.includes("signing")) out.push({ stage: "trust", indicator: `secret configuration process.env.${n.name.text}`, location: at() });
      }
      if (ts.isIdentifier(n) || (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.name))) {
        const w = identifierWords(ts.isIdentifier(n) ? n.text : n.name.text);
        if (w.some((x) => ["allowlist", "whitelist", "trusted", "issuer", "iss"].includes(x))) out.push({ stage: "trust", indicator: `identifier ${ts.isIdentifier(n) ? n.text : n.name.text}`, location: at() });
        if (w.some((x) => ["timestamp", "tolerance", "nonce", "replay"].includes(x))) out.push({ stage: "replay", indicator: `identifier ${ts.isIdentifier(n) ? n.text : n.name.text}`, location: at() });
        if (w.some((x) => ["idempotency", "idempotent", "dedupe", "deduplicate", "dedup", "processed"].includes(x))) out.push({ stage: "idempotency", indicator: `identifier ${ts.isIdentifier(n) ? n.text : n.name.text}`, location: at() });
      }
    });
  }
  // de-duplicate by stage+indicator+location
  const key = (i: Indicator): string => `${i.stage}|${i.indicator}|${i.location.path}:${i.location.line}:${i.location.column}`;
  return [...new Map(out.map((i) => [key(i), i])).values()].sort((a, b) => (key(a) < key(b) ? -1 : 1));
}

const stage = (inds: Indicator[], s: Stage, analyzed: boolean): ChainStage => {
  const xs = inds.filter((i) => i.stage === s).map((i) => ({ indicator: i.indicator, location: i.location }));
  return { status: !analyzed ? "NOT_ANALYZED" : xs.length ? "STATIC_INDICATOR" : "NO_INDICATOR_FOUND", indicators: xs };
};

export function annotateWebhooks(endpoints: Endpoint[], consumers: Consumer[], scan: Map<string, HandlerRef>, graph: ModuleGraph): void {
  for (const e of endpoints) {
    if (e.kind !== "http") continue;
    const refs = [scan.get(e.endpoint_id), scan.get(`${e.endpoint_id}:mw`)].filter((r): r is HandlerRef => !!r);
    const inds = refs.flatMap((r) => scanNodes(r, graph));
    const reasons: string[] = [];
    const pathWords = (e.path ?? e.route_path ?? "").split(/[^A-Za-z0-9]+/).flatMap(identifierWords);
    const hit = pathWords.find((w) => WEBHOOK_TERMS.includes(w));
    if (hit) reasons.push(`path segment '${hit}' matches webhook vocabulary`);
    const hw = identifierWords(e.handler.name ?? "").find((w) => WEBHOOK_TERMS.includes(w));
    if (hw) reasons.push(`handler name '${e.handler.name}' matches webhook vocabulary`);
    const sig = inds.find((i) => i.stage === "authentication" && /signature header|constructevent|verifywebhook|verifysignature/i.test(i.indicator));
    if (sig) reasons.push(`signature-verification indicator: ${sig.indicator}`);
    if (reasons.length === 0) continue;
    const analyzed = e.statically_analyzed;
    e.webhook = {
      classification: "CANDIDATE",
      reasons,
      chain: {
        authentication: stage(inds, "authentication", analyzed),
        trust: stage(inds, "trust", analyzed),
        replay: stage(inds, "replay", analyzed),
        schema_validation: stage(inds, "schema_validation", analyzed),
        idempotency: stage(inds, "idempotency", analyzed),
        processing: { status: analyzed ? "STATIC_INDICATOR" : "NOT_ANALYZED", indicators: analyzed && e.handler.location ? [{ indicator: `handler ${e.handler.name ?? "(inline)"}`, location: e.handler.location }] : [] },
      },
      chain_order: { status: "NOT_PERFORMED", reason: "whether authentication → trust → schema → dedupe precede processing is a dataflow question (Stage 6)" },
      runtime_checks: WEBHOOK_RUNTIME_CHECKS.map((check) => ({ check, status: "NOT_PERFORMED" as const, reason: RUNTIME_REASON })),
    };
  }
  for (const c of consumers) {
    const ref = scan.get(c.consumer_id);
    const analyzed = !!ref;
    const inds = ref ? scanNodes(ref, graph) : [];
    c.chain = {
      schema_validation: stage(inds, "schema_validation", analyzed),
      idempotency: stage(inds, "idempotency", analyzed),
      processing: { status: analyzed ? "STATIC_INDICATOR" : "NOT_ANALYZED", indicators: analyzed && c.handler.location ? [{ indicator: `handler ${c.handler.name ?? "(inline)"}`, location: c.handler.location }] : [] },
    };
  }
}

/* ---------- references from tests and clients ---------- */

export interface Reference { method: string | null; path: string; location: Location; from: "test" | "client" }

const HTTP = new Set(["get", "post", "put", "patch", "delete", "del", "options", "head"]);
const CLIENTS = /^(fetch|\$fetch|useFetch|axios|ky|got|superagent|request|supertest|http|https)$/;

export function collectReferences(graph: ModuleGraph): Reference[] {
  const out: Reference[] = [];
  for (const m of graph.modules) {
    const from = m.is_test ? "test" : "client";
    walk(m.sf, (n) => {
      if (!ts.isCallExpression(n)) return;
      const c = chain(n.expression) ?? "";
      const parts = c.split(".");
      const last = parts[parts.length - 1]!.toLowerCase();
      const root = parts[0]!.replace(/\(\)$/, "");
      let method: string | null = null;
      let arg: ts.Expression | undefined;
      if (HTTP.has(last) && n.arguments.length >= 1 && (m.is_test || CLIENTS.test(root))) {
        // in tests: supertest-style chains; in sources: only known HTTP client calls
        if (!m.is_test || n.arguments.length === 1 || CLIENTS.test(root) || c.includes("()")) { method = last === "del" ? "DELETE" : last.toUpperCase(); arg = n.arguments[0]; }
      } else if (parts.length === 1 && CLIENTS.test(root)) {
        arg = n.arguments[0];
        const o = n.arguments.find((a) => ts.isObjectLiteralExpression(a)) as ts.ObjectLiteralExpression | undefined;
        if (o) for (const p of o.properties) if (ts.isPropertyAssignment(p) && p.name.getText(m.sf) === "method") { const s = literal(p.initializer); if (s) method = s.toUpperCase(); }
        if (arg && ts.isObjectLiteralExpression(arg)) for (const p of arg.properties) if (ts.isPropertyAssignment(p) && p.name.getText(m.sf) === "url") arg = p.initializer;
      } else if (last === "inject" && n.arguments[0] && ts.isObjectLiteralExpression(n.arguments[0])) {
        for (const p of n.arguments[0].properties) {
          if (!ts.isPropertyAssignment(p)) continue;
          const k = p.name.getText(m.sf);
          if (k === "url" || k === "path") arg = p.initializer;
          if (k === "method") { const s = literal(p.initializer); if (s) method = s.toUpperCase(); }
        }
      } else return;
      if (!arg) return;
      const raw = literal(arg) ?? (ts.isTemplateExpression(arg) ? arg.head.text + arg.templateSpans.map((s) => `{}${s.literal.text}`).join("") : null);
      if (raw === null) return;
      const path = raw.replace(/^[a-z]+:\/\/[^/]+/i, "").replace(/[?#].*$/, "");
      if (!path.startsWith("/")) return;
      out.push({ method, path, location: loc(m, n), from });
    });
  }
  return out.sort((a, b) => (`${a.location.path}:${a.location.line}:${a.location.column}` < `${b.location.path}:${b.location.line}:${b.location.column}` ? -1 : 1));
}

const literal = (e: ts.Expression): string | null => (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) ? e.text : null);

/** Route template matching: `:id`, `{id}`, `*` and `{}` (reference substitution) match one segment. */
export function pathMatches(template: string, ref: string): boolean {
  const t = template.split("/").filter(Boolean), r = ref.split("/").filter(Boolean);
  if (t.length !== r.length) return false;
  return t.every((seg, i) => {
    const x = r[i]!;
    if (seg.startsWith(":") || /^\{[^}]*\}$/.test(seg) || seg === "*") return x.length > 0;
    if (x === "{}") return false;
    return seg === x;
  });
}

/** Normalize parameter syntax so `/a/:id` and `/a/{id}` compare equal. */
export const normalizeTemplate = (p: string): string =>
  `/${p.split("/").filter(Boolean).map((s) => (s.startsWith(":") || /^\{[^}]*\}$/.test(s) ? "{}" : s)).join("/")}`;

export { scanNodes as scanIndicators };
export type { Module };
