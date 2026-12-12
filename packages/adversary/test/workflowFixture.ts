import { fixtureRepo, git, tempDir, write } from "../../store/test/helpers.js";

export { tempDir };

/**
 * Stage 9b fixtures. Two small services, each with a correct and a deliberately vulnerable mode.
 *
 * workflow (bearer tokens tok-alice T1, tok-bob T2, tok-carol T1):
 *  - POST /projects {name}: correct: name unique per tenant (409 inside the tenant), another tenant gets its own record;
 *    vulnerable: looks the name up across ALL tenants and overwrites the record it finds (the first tenant's record moves to the caller).
 *  - POST /withdraw {amount} (alice, balance 100): correct: check and debit in one synchronous step; vulnerable: check, wait, debit.
 *  - POST /orders, POST /orders/{id}/pay: correct: the order must exist, belong to the caller and be unpaid; vulnerable: none of the three
 *    (an unknown id is created as paid). A seeded order o-bob belongs to bob.
 *  - POST /payments with Idempotency-Key: correct: same key + same body answers the stored result, another body is 422, atomically;
 *    vulnerable: a different body under a used key is applied, and a new key is checked, then (after a wait) inserted.
 *  - POST /codes, POST /codes/use {code}, POST /codes/revoke: correct: owner-bound, single-use, revocable, expire after CODE_TTL_MS;
 *    vulnerable: any caller, any number of times, no revocation, no expiry.
 *
 * session (cookie sid + X-Device; alice s-alice/dev-alice T1, bob s-bob/dev-bob T2):
 *  - correct: the session is bound to its device, POST /notes needs the session's latest X-CSRF token (one-time; GET /csrf issues a new
 *    one and invalidates the previous), and POST /login issues a NEW session id (the pre-login cookie stays anonymous);
 *  - vulnerable: no device check, no CSRF check, and /login authenticates the pre-login session (fixation).
 */
export const TOKENS = { alice: "tok-alice", bob: "tok-bob", carol: "tok-carol" };

export function workflowSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http');
const VULN = ${vulnerable ? "true" : "false"};
const TTL = Number(process.env.CODE_TTL_MS || '600000');
const USERS = { 'tok-alice': { id: 'alice', tenant: 'T1' }, 'tok-bob': { id: 'bob', tenant: 'T2' }, 'tok-carol': { id: 'carol', tenant: 'T1' } };
const state = {
  projects: [], balance: 100, payments: [], idem: {}, codes: [], n: 0,
  orders: [{ id: 'o-bob', owner: 'bob', status: 'pending', paid: 0, note: 'bob-secret-order' }],
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const send = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
function auth(req) {
  const m = /^Bearer (.+)$/.exec(String(req.headers['authorization'] || ''));
  return m ? USERS[m[1]] || null : null;
}
http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', async () => {
    let body = {};
    const raw = Buffer.concat(chunks).toString('utf8');
    if (raw.length > 0) { try { body = JSON.parse(raw); } catch (e) { return send(res, 400, { error: 'json' }); } }
    const path = req.url.split('?')[0];
    if (req.method === 'GET') {
      if (path === '/health') return send(res, 200, { ok: true });
      if (path === '/state/projects') return send(res, 200, { items: state.projects });
      if (path === '/state/accounts') return send(res, 200, { alice: state.balance });
      if (path === '/state/orders') return send(res, 200, { items: state.orders });
      if (path === '/state/payments') return send(res, 200, { items: state.payments });
      if (path === '/state/codes') return send(res, 200, { items: state.codes.map((c) => ({ id: c.id, owner: c.owner, used: c.used, revoked: c.revoked })) });
      return send(res, 404, { error: 'route' });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method' });
    const u = auth(req);
    if (!u) return send(res, 401, { error: 'auth' });

    if (path === '/projects') {
      if (typeof body.name !== 'string') return send(res, 400, { error: 'name' });
      const rec = { name: body.name, tenant: u.tenant, owner: u.id, key: 'key-' + u.id + '-' + body.name };
      if (VULN) {
        const i = state.projects.findIndex((p) => p.name === body.name);
        if (i >= 0) state.projects[i] = rec; else state.projects.push(rec);
        return send(res, 201, rec);
      }
      if (state.projects.some((p) => p.name === body.name && p.tenant === u.tenant)) return send(res, 409, { error: 'name taken in tenant' });
      state.projects.push(rec);
      return send(res, 201, rec);
    }
    if (path === '/withdraw') {
      if (u.id !== 'alice') return send(res, 403, { error: 'account' });
      const amt = Number(body.amount);
      if (!(amt > 0)) return send(res, 400, { error: 'amount' });
      if (state.balance < amt) return send(res, 409, { error: 'funds' });
      if (VULN) await sleep(50);
      state.balance -= amt;
      return send(res, 200, { balance: state.balance });
    }
    if (path === '/orders') {
      const o = { id: 'o' + (++state.n), owner: u.id, status: 'pending', paid: 0 };
      state.orders.push(o);
      return send(res, 201, { id: o.id });
    }
    const pm = /^\\/orders\\/([^/]+)\\/pay$/.exec(path);
    if (pm) {
      const id = decodeURIComponent(pm[1]);
      const o = state.orders.find((x) => x.id === id);
      if (VULN) {
        if (!o) { state.orders.push({ id, owner: u.id, status: 'paid', paid: 1 }); return send(res, 200, { id, status: 'paid' }); }
        o.status = 'paid'; o.paid++;
        return send(res, 200, { id, status: 'paid' });
      }
      if (!o || o.owner !== u.id) return send(res, 404, { error: 'order' });
      if (o.status === 'paid') return send(res, 409, { error: 'already paid' });
      o.status = 'paid'; o.paid++;
      return send(res, 200, { id, status: 'paid' });
    }
    if (path === '/payments') {
      const key = String(req.headers['idempotency-key'] || '');
      if (key === '') return send(res, 400, { error: 'idempotency-key' });
      const prior = state.idem[key];
      if (prior) {
        if (prior.raw === raw) return send(res, 201, prior.rec);
        if (VULN) { prior.rec.amount = body.amount; prior.raw = raw; return send(res, 201, prior.rec); }
        return send(res, 422, { error: 'idempotency key reused with a different payload' });
      }
      if (VULN) await sleep(50);
      const rec = { id: 'p' + (++state.n), owner: u.id, amount: body.amount };
      state.payments.push(rec);
      state.idem[key] = { raw, rec };
      return send(res, 201, rec);
    }
    if (path === '/codes') {
      const c = { id: 'c' + (++state.n), code: 'code-' + state.n, owner: u.id, used: false, revoked: false, at: Date.now() };
      state.codes.push(c);
      return send(res, 201, { code: c.code });
    }
    if (path === '/codes/revoke') {
      if (!VULN) for (const c of state.codes) if (c.owner === u.id) c.revoked = true;
      return send(res, 200, { revoked: true });
    }
    if (path === '/codes/use') {
      const c = state.codes.find((x) => x.code === body.code);
      if (!c) return send(res, 404, { error: 'code' });
      if (!VULN) {
        if (c.owner !== u.id) return send(res, 403, { error: 'not your code' });
        if (c.used || c.revoked) return send(res, 409, { error: 'code no longer valid' });
        if (Date.now() - c.at > TTL) return send(res, 410, { error: 'code expired' });
      }
      c.used = true;
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'route' });
  });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;
}

export function sessionSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http');
const VULN = ${vulnerable ? "true" : "false"};
const sessions = { 's-alice': { user: 'alice', device: 'dev-alice', csrf: null }, 's-bob': { user: 'bob', device: 'dev-bob', csrf: null } };
const state = { notes: [], n: 0, issued: [] };
const send = (res, code, obj, cookie) => {
  const h = { 'content-type': 'application/json' };
  if (cookie) h['set-cookie'] = 'sid=' + cookie + '; Path=/; HttpOnly';
  res.writeHead(code, h); res.end(JSON.stringify(obj));
};
function sid(req) {
  for (const part of String(req.headers['cookie'] || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === 'sid') return part.slice(i + 1).trim();
  }
  return null;
}
function session(req) {
  const id = sid(req), s = id === null ? undefined : sessions[id];
  if (!s || !s.user) return null;
  if (!VULN && s.device && s.device !== req.headers['x-device']) return null;
  return s;
}
http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    let body = {};
    const raw = Buffer.concat(chunks).toString('utf8');
    if (raw.length > 0) { try { body = JSON.parse(raw); } catch (e) { return send(res, 400, { error: 'json' }); } }
    const path = req.url.split('?')[0];
    if (req.method === 'GET' && path === '/health') return send(res, 200, { ok: true });
    if (req.method === 'GET' && path === '/state/notes') return send(res, 200, { items: state.notes });
    if (req.method === 'GET' && path === '/session/start') {
      const id = 'pre-' + (++state.n);
      sessions[id] = { user: null, device: null, csrf: null };
      return send(res, 200, { started: true }, id);
    }
    if (req.method === 'POST' && path === '/login') {
      if (body.user !== 'alice' || body.password !== 'pw-alice') return send(res, 401, { error: 'credentials' });
      const pre = sid(req);
      if (VULN && pre !== null && sessions[pre]) { sessions[pre].user = 'alice'; return send(res, 200, { user: 'alice' }, pre); }
      const id = 's-' + (++state.n);
      sessions[id] = { user: 'alice', device: req.headers['x-device'] || null, csrf: null };
      return send(res, 200, { user: 'alice' }, id);
    }
    const s = session(req);
    if (!s) return send(res, 401, { error: 'auth' });
    if (req.method === 'GET' && path === '/me') return send(res, 200, { user: s.user });
    if (req.method === 'GET' && path === '/csrf') {
      const t = 'csrf-' + (++state.n);
      s.csrf = t;
      state.issued.push(t);
      return send(res, 200, { token: t });
    }
    if (req.method === 'POST' && path === '/notes') {
      if (!VULN) {
        const t = req.headers['x-csrf'];
        if (typeof t !== 'string' || t === '' || s.csrf === null || t !== s.csrf) return send(res, 403, { error: 'csrf' });
        s.csrf = null;
      }
      const note = { id: 'n' + (++state.n), owner: s.user, text: String(body.text) };
      state.notes.push(note);
      return send(res, 201, note);
    }
    return send(res, 404, { error: 'route' });
  });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;
}

const bearer = (t: string): Record<string, string> => ({ authorization: `Bearer ${t}` });
const anyone = ["anon", "alice", "bob", "carol"];
const state = (id: string, path: string): Record<string, unknown> =>
  ({ id, method: "GET", path, principal: "anon", effect: "read", allowed_principals: anyone, expect_status: [200] });

export const WORKFLOW_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3457, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: {
    alice: { kind: "user", tenant: "T1", subject: "alice", headers: bearer(TOKENS.alice), credential: { in: "header", name: "authorization" } },
    bob: { kind: "user", tenant: "T2", subject: "bob", headers: bearer(TOKENS.bob), credential: { in: "header", name: "authorization" } },
    carol: { kind: "user", tenant: "T1", subject: "carol", headers: bearer(TOKENS.carol), credential: { in: "header", name: "authorization" } },
    anon: { kind: "unauthenticated", headers: {} },
  },
  requests: [
    state("health", "/health"),
    state("projects_state", "/state/projects"),
    state("accounts_state", "/state/accounts"),
    state("orders_state", "/state/orders"),
    state("payments_state", "/state/payments"),
    state("codes_state", "/state/codes"),
    {
      id: "project_create", method: "POST", path: "/projects", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob", "carol"],
      body: { name: "apollo" }, protected_values: ["key-alice-apollo"],
      fields: [{
        pointer: "/name", type: "string", unique: "tenant",
        cross_scope: { probe: "projects", entity: "project", match_pointer: "/name", scope_pointer: "/tenant", record_pointers: ["/owner", "/key"], coverage: "all_scopes" },
      }],
    },
    { id: "withdraw", method: "POST", path: "/withdraw", principal: "alice", effect: "write", expect_status: [200], body: { amount: "60" } },
    { id: "order_create", method: "POST", path: "/orders", principal: "alice", effect: "write", expect_status: [201], body: { item: "book" } },
    {
      id: "order_pay", method: "POST", path: "/orders/{id}/pay", path_params: { id: "o-none" }, principal: "alice", effect: "write", expect_status: [200], body: {},
      fields: [{ pointer: "/id", in: "path", type: "string", identity_alternatives: [{ kind: "other_user", value: "o-bob", protected_values: ["bob-secret-order"] }] }],
    },
    {
      id: "pay_create", method: "POST", path: "/payments", principal: "alice", effect: "write", expect_status: [201], headers: { "idempotency-key": "idem-1" },
      body: { amount: "5.00" }, idempotency_key: { in: "header", name: "idempotency-key", different_payload: { pointer: "/amount", value: "6.00" } },
    },
    { id: "code_issue", method: "POST", path: "/codes", principal: "alice", effect: "write", expect_status: [201], body: {} },
    { id: "code_use", method: "POST", path: "/codes/use", principal: "alice", effect: "write", expect_status: [200], allowed_principals: ["alice", "bob"], body: { code: "code-none" } },
    { id: "code_revoke", method: "POST", path: "/codes/revoke", principal: "alice", effect: "write", expect_status: [200], body: {} },
  ],
  state_probes: [
    { id: "projects", request: "projects_state", entities: { project: { items: "/items" } } },
    { id: "accounts", request: "accounts_state" },
    { id: "orders", request: "orders_state" },
    { id: "payments", request: "payments_state", entities: { payment: { items: "/items" } } },
    { id: "codes", request: "codes_state" },
  ],
  sequences: [{
    id: "checkout", steps: ["order_create", "order_pay"],
    captures: [{ from_step: 0, pointer: "/id", name: "order", into: [{ step: 1, in: "path", name: "id" }] }],
    // the created order is items[1] on a fresh target (after the seeded o-bob): it may be paid at most once (review fix: a duplicate
    // payment leaves a serializable state, so only this invariant lets parallel_final detect it)
    parallel_final_invariants: [{ probe: "orders", pointer: "/items/1/paid", number_max: "1" }],
  }],
  races: [{ id: "withdraw_race", members: [{ request: "withdraw", copies: 5 }], rounds: 3, invariants: [{ probe: "accounts", pointer: "/alice", number_min: "0" }] }],
  artifacts: [{
    id: "email_code", issued_by: "code_issue", pointer: "/code", used_by: [{ request: "code_use", at: { in: "body", name: "code" } }],
    single_use: true, revoked_by: ["code_revoke"], ttl: { env: "CODE_TTL_MS", value: "300", wait_ms: 600 },
  }],
};

const cookieCred = { in: "cookie", name: "sid", bound_to: ["x-device"] };
export const SESSION_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3458, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: {
    alice: { kind: "user", tenant: "T1", subject: "alice", headers: { cookie: "sid=s-alice", "x-device": "dev-alice" }, credential: cookieCred },
    bob: { kind: "user", tenant: "T2", subject: "bob", headers: { cookie: "sid=s-bob", "x-device": "dev-bob" }, credential: cookieCred },
    anon: { kind: "unauthenticated", headers: {} },
  },
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    { id: "notes_state", method: "GET", path: "/state/notes", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    { id: "csrf_token", method: "GET", path: "/csrf", principal: "alice", effect: "read", allowed_principals: ["alice", "bob"], expect_status: [200] },
    { id: "note_create", method: "POST", path: "/notes", principal: "alice", effect: "write", allowed_principals: ["alice", "bob"], expect_status: [201], body: { text: "hello" } },
    { id: "session_start", method: "GET", path: "/session/start", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob"], expect_status: [200] },
    { id: "login", method: "POST", path: "/login", principal: "anon", effect: "write", allowed_principals: ["anon"], expect_status: [200], body: { user: "alice", password: "pw-alice" } },
    { id: "me", method: "GET", path: "/me", principal: "alice", effect: "read", allowed_principals: ["alice", "bob"], expect_status: [200] },
  ],
  state_probes: [{ id: "notes", request: "notes_state", entities: { note: { items: "/items" } } }],
  session_fixation: [{ id: "fixation", start: "session_start", cookie: "sid", login: "login", check: "me" }],
  csrf: { in: "header", name: "x-csrf", issued_by: "csrf_token", pointer: "/token", rotated_by: ["csrf_token"], single_use: true },
};

const SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1" });

export type Fixture = "workflow" | "session";

export function fixtureFiles(kind: Fixture, vulnerable: boolean, adversary?: unknown): Record<string, string> {
  return {
    "server.js": kind === "workflow" ? workflowSource(vulnerable) : sessionSource(vulnerable),
    "package.json": JSON.stringify({ name: `${kind}-fixture`, version: "1.0.0", private: true }),
    ".cdas/sandbox.json": SANDBOX,
    ".cdas/adversary.json": JSON.stringify(adversary ?? (kind === "workflow" ? WORKFLOW_CONFIG : SESSION_CONFIG), null, 2),
    "docs/requirements.md": "# Requirements\n",
  };
}

export function localFixture(kind: Fixture, vulnerable: boolean, adversary?: unknown): string {
  const root = tempDir(`${kind}-local`);
  write(root, fixtureFiles(kind, vulnerable, adversary));
  return root;
}

/** The same files committed in a Git repository (plain directory vs git checkout comparison). */
export function gitFixture(kind: Fixture, vulnerable: boolean): string {
  const root = fixtureRepo(fixtureFiles(kind, vulnerable));
  git(root, "status", "--porcelain");
  return root;
}
