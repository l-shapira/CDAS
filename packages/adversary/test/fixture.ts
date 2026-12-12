import { fixtureRepo, tempDir, write } from "../../store/test/helpers.js";
import { decl, envelope, file as envelopeFile } from "../../repo-intel/test/decl.js";
import type { MutationFamily } from "../src/index.js";

export { tempDir };

/**
 * A tiny in-memory ledger service (node:http, no dependencies) with two behaviours selected at generation time.
 * `vulnerable = false` validates and rejects cleanly; `vulnerable = true` has the defects the Stage 8b families target:
 * no type/range/enum validation, rejection with a side effect, a crash on null memo, an IDOR on /accounts/:id,
 * a checkout that works without a cart and is not idempotent. Stage 8D additions: only known users authenticate
 * (vulnerable: any non-empty x-user), /transfers checks Content-Type, UTF-8 and a 65536-byte limit (vulnerable: none of
 * them, and a body nested 10+ levels deep sends it into a busy loop), /quote calls the PRICE_URL dependency with a
 * 1 s timeout and maps failures to 502/504 (vulnerable: no timeout, crashes on a 503 or a reset), /quote and /prefs
 * validate their x-currency header and theme cookie (vulnerable: ignored), the vulnerable app also handles PUT /transfers
 * like POST (no method guard) and crashes when an account id contains a quote (a simulated injection-sensitive lookup).
 */
export function appSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http');
const VULN = ${vulnerable ? "true" : "false"};
const state = { transfers: [], cart: null, orders: [], audit: [] };
const accounts = { A: { id: 'A', owner: 'alice', secret: 'acct-secret-A' }, B: { id: 'B', owner: 'bob', secret: 'acct-secret-B' } };
const send = (res, code, obj) => { if (!res.headersSent) { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); } };
const bad = (res, code, c) => send(res, code, { error: { code: c } });
const MAX_BODY = 65536;
const cookie = (req, name) => { for (const part of String(req.headers.cookie || '').split(';')) { const [k, v] = part.trim().split('='); if (k === name) return v; } return undefined; };
http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => { chunks.push(c); });
  req.on('end', () => {
    const raw = Buffer.concat(chunks);
    let data = raw.toString('utf8');
    const url = new URL(req.url, 'http://x');
    const user = req.headers['x-user'] || null;
    const authed = VULN ? !!user : (user === 'alice' || user === 'bob');
    const p = url.pathname;
    if (VULN && req.method === 'POST' && raw.includes('[[[[[[[[[[')) { for (;;) { /* resource exhaustion */ } }
    if (req.method === 'GET' && p === '/quote') {
      if (!authed) return bad(res, 401, 'AUTH');
      const cur = req.headers['x-currency'];
      if (!VULN && cur !== 'USD' && cur !== 'EUR') return bad(res, 400, 'CURRENCY');
      if (VULN) {
        http.get(process.env.PRICE_URL + '/price', (pr) => { let b = ''; pr.on('data', (c) => { b += c; }); pr.on('end', () => send(res, 200, { price: JSON.parse(b).price })); });
        return;
      }
      const up = http.get(process.env.PRICE_URL + '/price', { timeout: 1000 }, (pr) => {
        let b = ''; pr.on('data', (c) => { b += c; });
        pr.on('end', () => { if (pr.statusCode !== 200) return bad(res, 502, 'UPSTREAM'); try { return send(res, 200, { price: JSON.parse(b).price }); } catch (e) { return bad(res, 502, 'UPSTREAM'); } });
        pr.on('error', () => bad(res, 502, 'UPSTREAM'));
      });
      up.on('timeout', () => up.destroy(new Error('upstream timeout')));
      up.on('error', (e) => bad(res, e.message === 'upstream timeout' ? 504 : 502, 'UPSTREAM'));
      return;
    }
    if (req.method === 'GET' && p === '/prefs') {
      if (!authed) return bad(res, 401, 'AUTH');
      const theme = cookie(req, 'theme');
      if (!VULN && theme !== 'dark' && theme !== 'light') return bad(res, 400, 'THEME');
      return send(res, 200, { theme: theme === undefined ? null : theme });
    }
    if (!VULN && req.method === 'POST' && p === '/transfers') {
      if (raw.length > MAX_BODY) return bad(res, 413, 'TOO_LARGE');
      if (String(req.headers['content-type'] || '').split(';')[0].trim() !== 'application/json') return bad(res, 415, 'CONTENT_TYPE');
      try { data = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw); } catch (e) { return bad(res, 400, 'ENCODING'); }
    }
    if (req.method === 'GET' && p === '/health') return send(res, 200, { ok: true });
    if (req.method === 'GET' && p === '/state') return send(res, 200, { transfers: state.transfers, orders: state.orders, cart: state.cart, audit: state.audit });
    if (req.method === 'GET' && p.startsWith('/accounts/')) {
      if (!authed) return bad(res, 401, 'AUTH');
      if (VULN && decodeURIComponent(p.slice('/accounts/'.length)).includes("'")) throw new Error('simulated SQL syntax error');
      const a = accounts[p.slice('/accounts/'.length)];
      if (!a) return bad(res, 404, 'NOT_FOUND');
      if (!VULN && a.owner !== user) return bad(res, 403, 'FORBIDDEN');
      return send(res, 200, a);
    }
    if ((req.method === 'POST' || (VULN && req.method === 'PUT' && p === '/transfers')) && (p === '/transfers' || p === '/cart' || p === '/checkout')) {
      if (!authed) return bad(res, 401, 'AUTH');
      let b;
      try { b = JSON.parse(data || '{}'); } catch (e) { return bad(res, 400, 'JSON'); }
      if (p === '/transfers') {
        if (VULN) {
          const memoLen = b.memo.length;
          state.transfers.push({ id: state.transfers.length + 1, from: b.from, to: b.to, amount: b.amount, currency: b.currency, memo_length: memoLen });
          if (b.amount < 1) return bad(res, 400, 'AMOUNT');
          return send(res, 201, { id: state.transfers.length });
        }
        if (typeof b.from !== 'string' || b.from.length < 1 || typeof b.to !== 'string') return bad(res, 400, 'PARTY');
        if (!Number.isInteger(b.amount) || b.amount < 1 || b.amount > 1000000) return bad(res, 400, 'AMOUNT');
        if (b.currency !== 'USD' && b.currency !== 'EUR') return bad(res, 400, 'CURRENCY');
        if (b.memo !== null && (typeof b.memo !== 'string' || b.memo.length > 20)) return bad(res, 400, 'MEMO');
        state.transfers.push({ id: state.transfers.length + 1, from: b.from, to: b.to, amount: b.amount, currency: b.currency, memo_length: b.memo === null ? 0 : b.memo.length });
        state.audit.push({ event: 'transfer.created' });
        return send(res, 201, { id: state.transfers.length });
      }
      if (p === '/cart') {
        if (!VULN && (typeof b.item !== 'string' || b.item.length < 1)) return bad(res, 400, 'ITEM');
        state.cart = { item: b.item };
        return send(res, 201, { cart: state.cart });
      }
      if (!VULN && state.cart === null) return bad(res, 409, 'NO_CART');
      state.orders.push({ item: state.cart ? state.cart.item : null });
      if (!VULN) state.cart = null;
      return send(res, 201, { order: state.orders.length });
    }
    return bad(res, 404, 'NOT_FOUND');
  });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;
}

export const ADVERSARY_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3456, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 4000, error_code_pointer: "/error/code" },
  principals: {
    alice: { kind: "user", tenant: "T1", headers: { "x-user": "alice" } },
    bob: { kind: "user", tenant: "T2", headers: { "x-user": "bob" } },
    anon: { kind: "unauthenticated", headers: {} },
  },
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    { id: "state", method: "GET", path: "/state", principal: "alice", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    {
      id: "transfer", method: "POST", path: "/transfers", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob"],
      body: { from: "A", to: "B", amount: 100, currency: "USD", memo: "rent" },
      fields: [
        { pointer: "/from", type: "string", min_length: 1 },
        { pointer: "/amount", type: "integer", min: 1, max: 1000000 },
        { pointer: "/currency", type: "string", enum: ["USD", "EUR"] },
        { pointer: "/memo", type: "string", nullable: true, max_length: 20 },
      ],
    },
    { id: "account_a", method: "GET", path: "/accounts/A", principal: "alice", effect: "read", expect_status: [200], protected_values: ["acct-secret-A"] },
    { id: "cart", method: "POST", path: "/cart", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob"], body: { item: "book" }, fields: [{ pointer: "/item", type: "string", min_length: 1 }] },
    { id: "checkout", method: "POST", path: "/checkout", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob"], body: {} },
  ],
  state_probes: [{ id: "state", request: "state" }],
  sequences: [{ id: "purchase", steps: ["cart", "checkout"], idempotent_replay: true, requires_prior: true }],
};

const SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1" });

/** The Stage 8b/8c families: earlier tests keep exactly their original scope (the 8D families have their own tests). */
/**
 * A .cdas/sandbox.json that is present but refused (it asks for a network). Since 2026-10-31 a MISSING one falls back to the CDAS default
 * sandbox and runs, so tests that need a run that executes nothing use this instead.
 */
export const UNUSABLE_SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1", network: "bridge" });

export const FAMILIES_8C = ["TYPE", "NULLABILITY", "BOUNDS", "ENUM", "IDENTITY", "SEQUENCE", "MAGNITUDE"] as const satisfies readonly MutationFamily[];

/**
 * Stage 8D declaration for the same service: a header credential, a path parameter with declared alternative object ids, a
 * header field, a cookie field, a strict JSON body with a declared size limit, and a declared dependency.
 */
export const STAGE8D_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3456, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000, error_code_pointer: "/error/code" },
  principals: {
    alice: { kind: "user", tenant: "T1", headers: { "x-user": "alice" }, credential: { in: "header", name: "x-user" } },
    bob: { kind: "user", tenant: "T2", headers: { "x-user": "bob" } },
    anon: { kind: "unauthenticated", headers: {} },
  },
  dependencies: [{ id: "price", env: "PRICE_URL", port: 4100, ok_body: { price: 42 } }],
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    { id: "state", method: "GET", path: "/state", principal: "alice", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    {
      id: "transfer", method: "POST", path: "/transfers", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob"],
      strict_content_type: true, max_body_bytes: 65536,
      body: { from: "A", to: "B", amount: 100, currency: "USD", memo: "rent" },
      fields: [
        { pointer: "/from", type: "string", min_length: 1 },
        { pointer: "/amount", type: "integer", min: 1, max: 1000000 },
        { pointer: "/currency", type: "string", enum: ["USD", "EUR"] },
        { pointer: "/memo", type: "string", nullable: true, max_length: 20 },
      ],
    },
    {
      id: "account", method: "GET", path: "/accounts/{id}", path_params: { id: "A" }, principal: "alice", effect: "read", expect_status: [200], protected_values: ["acct-secret-A"],
      fields: [{ pointer: "/id", in: "path", type: "string", min_length: 1, identity_alternatives: [
        { kind: "other_user", value: "B", protected_values: ["acct-secret-B"] }, { kind: "deleted", value: "Z" },
      ] }],
    },
    {
      id: "quote", method: "GET", path: "/quote", principal: "alice", effect: "read", expect_status: [200], allowed_principals: ["alice", "bob"], headers: { "x-currency": "USD" },
      dependency: { id: "price", degraded_status: [502, 503, 504] },
      fields: [{ pointer: "/x-currency", in: "header", type: "string", enum: ["USD", "EUR"] }],
    },
    {
      id: "prefs", method: "GET", path: "/prefs", principal: "alice", effect: "read", expect_status: [200], allowed_principals: ["alice", "bob"], headers: { cookie: "theme=dark" },
      fields: [{ pointer: "/theme", in: "cookie", type: "string", enum: ["dark", "light"] }],
    },
  ],
  state_probes: [{ id: "state", request: "state" }],
  sequences: [],
};

export function appFiles(vulnerable: boolean, over: { adversary?: unknown } = {}): Record<string, string> {
  return {
    "server.js": appSource(vulnerable),
    "package.json": JSON.stringify({ name: "ledger-fixture", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": SANDBOX,
    ".cdas/adversary.json": JSON.stringify(over.adversary ?? ADVERSARY_CONFIG, null, 2),
  };
}

/** A plain directory with no Git metadata at all. */
export function localApp(vulnerable: boolean, over: { adversary?: unknown } = {}): string {
  const root = tempDir("adv-local");
  write(root, appFiles(vulnerable, over));
  return root;
}

/** A committed Git checkout with the same content. */
export function gitApp(vulnerable: boolean, over: { adversary?: unknown } = {}): string {
  return fixtureRepo(appFiles(vulnerable, over));
}

/* ---------- Stage 8c: magnitude envelope, linked outcomes, observation probes ---------- */

const AMOUNT_ENVELOPE = decl({
  declaration_id: "ENV-AMOUNT", category: "count", logical_type: { kind: "integer", bits: 64, signed: true },
  selector: { kind: "symbol", path: "server.js", symbol: "transfer.amount" },
  type_mappings: { csharp: "long", cpp: "std::int64_t", typescript: "bigint", javascript: "bigint" },
  envelope: envelope({
    envelope_id: "ENV-AMOUNT", quantity: { name: "transfer amount", unit: "unit", scale: "major", minor_per_major: null },
    applies_to: [{ field: "transfer.amount", sink: null }], hard: { min: "1", max: "1000000" }, plausible: [],
  }),
});

export const ENVELOPES_FILE = envelopeFile(AMOUNT_ENVELOPE);

const OUTCOME = (id: string, trigger: unknown, oracle: string[], expected: unknown[]): Record<string, unknown> => ({
  schema: "cdas.expected_outcome.v1", outcome_id: id, requirement_ids: ["REQ-1"], actor: "customer", trigger, oracle_classes: oracle, expected, mandatory: true, criticality: "critical",
});

export const REQUIREMENTS_FILE = JSON.stringify({
  schema: "cdas.requirements_file.v1", requirements_version: 1,
  requirements: [{ id: "REQ-1", title: "Transfers", kind: "FUNCTIONAL", statement: "Transfers are validated, persisted once and audited.", mandatory: true, criticality: "critical", depends_on: [] }],
  use_cases: [], acceptance_criteria: [], links: [],
  outcomes: [
    OUTCOME("OUT-TRANSFER", { kind: "http", method: "POST", route: "/transfers" }, ["RESPONSE", "STATE", "AUDIT", "SIDE_EFFECT"], [
      { type: "status_equals", args: { status: 201 } },
      { type: "field_equals", args: { pointer: "/id", value: 1 } },
      { type: "persisted_count", args: { entity: "transfer", count: 1 } },
      { type: "response_references_persisted", args: { entity: "transfer", response_pointer: "/id" } },
      { type: "audit_record_created", args: { event: "transfer.created" } },
      { type: "out_of_envelope_rejected_no_side_effect", args: { field: "amount", declaration_id: "ENV-AMOUNT", error_code: "AMOUNT" } },
    ]),
    OUTCOME("OUT-REJECT", { kind: "http", method: "POST", route: "/transfers" }, ["RESPONSE", "SIDE_EFFECT"], [
      { type: "status_equals", args: { status: 400 } },
      { type: "rejected_no_side_effect", args: { error_code: "AMOUNT" } },
    ]),
    OUTCOME("OUT-CHECKOUT", { kind: "http", method: "POST", route: "/checkout" }, ["SIDE_EFFECT"], [
      { type: "duplicate_has_no_additional_effect", args: { idempotency_key: "checkout" } },
    ]),
    OUTCOME("OUT-ORPHAN", { kind: "http", method: "GET", route: "/nothing" }, ["RESPONSE"], [{ type: "status_equals", args: { status: 200 } }]),
    OUTCOME("OUT-MESSAGE", { kind: "message", source: "queue" }, ["RESPONSE"], [{ type: "status_equals", args: { status: 200 } }]),
  ],
}, null, 2);

const asDecimal = (r: Record<string, unknown>): Record<string, unknown> => ({ ...r });

export const MAGNITUDE_CONFIG = (() => {
  const c = JSON.parse(JSON.stringify(ADVERSARY_CONFIG)) as typeof ADVERSARY_CONFIG & Record<string, unknown>;
  const reqs = c.requests as Record<string, unknown>[];
  const transfer = reqs.find((r) => r.id === "transfer") as { fields: Record<string, unknown>[]; outcome_id?: string };
  const amount = transfer.fields.find((f) => f.pointer === "/amount")!;
  Object.assign(amount, { decimal: true, envelope: "ENV-AMOUNT" });
  transfer.outcome_id = "OUT-TRANSFER";
  reqs.push(asDecimal({
    id: "transfer_zero", method: "POST", path: "/transfers", principal: "alice", effect: "write", expect_status: [400], allowed_principals: ["alice", "bob"], outcome_id: "OUT-REJECT",
    body: { from: "A", to: "B", amount: 0, currency: "USD", memo: "none" },
  }));
  reqs.push({ id: "checkout_dup", method: "POST", path: "/checkout", principal: "alice", effect: "write", expect_status: [201, 409], allowed_principals: ["alice", "bob"], body: {}, outcome_id: "OUT-CHECKOUT" });
  reqs.push({ id: "stray", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200], outcome_id: "OUT-MISSING" });
  c.state_probes = [{
    id: "state", request: "state",
    entities: { transfer: { items: "/transfers", id_pointer: "/id" } }, audit: { items: "/audit", event_pointer: "/event" },
  }] as never;
  c.sequences = [];
  return c;
})();

export function magnitudeFiles(vulnerable: boolean, over: { adversary?: unknown } = {}): Record<string, string> {
  return {
    ...appFiles(vulnerable, { adversary: over.adversary ?? MAGNITUDE_CONFIG }),
    ".cdas/envelopes.json": ENVELOPES_FILE,
    ".cdas/requirements.json": REQUIREMENTS_FILE,
    "docs/requirements.md": "# Requirements\n",
  };
}

export function localMagnitude(vulnerable: boolean, over: { adversary?: unknown } = {}): string {
  const root = tempDir("adv-mag-local");
  write(root, magnitudeFiles(vulnerable, over));
  return root;
}

export function gitMagnitude(vulnerable: boolean, over: { adversary?: unknown } = {}): string {
  return fixtureRepo(magnitudeFiles(vulnerable, over));
}
