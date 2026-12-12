import { createHmac } from "node:crypto";
import { fixtureRepo, git, tempDir, write } from "../../store/test/helpers.js";
import { decl, envelope, file as envelopeFile } from "../../repo-intel/test/decl.js";

export { tempDir };

/**
 * Stage 9a fixture: a tiny JWT (HS256) service with documents, an admin report and a two-approver payment flow.
 *  - correct: verifies alg/signature/aud/iss/exp/nbf, ignores identity headers, rejects a foreign owner, enforces the
 *    payment ceiling (hard max 10000) at submit and execute, needs two approvals, and its view shows amount/ratio/verdict;
 *  - vulnerable: also trusts `X-User`, accepts `alg: none`, honours the body `owner`, has no ceiling, executes after ONE
 *    approval, and its view omits the verdict;
 *  - openReport (independent of the above): the admin report is also readable by alice (privilege creep);
 *  - correct: also rejects a token without exactly three segments and honours POST /logout (the token is revoked);
 *    vulnerable: also resolves a header kid as a key file under /tmp/keys (kid traversal to /dev/null yields an empty key),
 *    accepts extra segments and ignores /logout;
 *  - sessionCookie (independent of the above): `Cookie: sid=alice-session` authenticates alice by itself, so a request can
 *    be accepted whatever its token says (the TOKEN control step must then make tampered-token acceptances INCONCLUSIVE).
 *  - defaultUser (independent of the above): a request with no Authorization header and no Cookie header runs as alice
 *    (missing authentication; the CREDENTIAL strip-all control must turn `removed` into MISSING_AUTHENTICATION).
 *  - GET /profile?user=<id>: correct answers only the caller's own profile; vulnerable answers any user's (read-only
 *    disclosure of `profile-secret-<id>`, the principals' declared protected values).
 *  - loginRedirect (independent): an unauthenticated request is answered 302 Location /login instead of 401;
 *    seeOther (independent): a created document is answered 303 Location /docs/<n> instead of 201.
 */
export const JWT_SECRET = "cdas-fixture-test-secret";

const b64 = (o: unknown): string => Buffer.from(JSON.stringify(o), "utf8").toString("base64url");
export function jwt(payload: Record<string, unknown>, secret = JWT_SECRET): string {
  const h = b64({ alg: "HS256", typ: "JWT" }), p = b64(payload);
  return `${h}.${p}.${createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url")}`;
}
const claims = (sub: string, tid: string, role: string): Record<string, unknown> => ({ sub, tid, role, aud: "ledger", iss: "cdas-test", exp: 4000000000 });
export const TOKENS = { alice: jwt(claims("alice", "T1", "user")), bob: jwt(claims("bob", "T2", "user")), carol: jwt(claims("carol", "T1", "admin")) };

export interface AppMode { vulnerable: boolean; openReport?: boolean; sessionCookie?: boolean; defaultUser?: boolean; loginRedirect?: boolean; seeOther?: boolean }

export function authzSource(m: AppMode): string {
  return `'use strict';
const http = require('http'), crypto = require('crypto');
const VULN = ${m.vulnerable ? "true" : "false"}, OPEN_REPORT = ${m.openReport === true ? "true" : "false"}, SESSION = ${m.sessionCookie === true ? "true" : "false"}, DEFAULT_USER = ${m.defaultUser === true ? "true" : "false"};
const LOGIN_REDIRECT = ${m.loginRedirect === true ? "true" : "false"}, SEE_OTHER = ${m.seeOther === true ? "true" : "false"};
const SECRET = ${JSON.stringify(JWT_SECRET)};
const USERS = { alice: { id: 'alice', tenant: 'T1', role: 'user' }, bob: { id: 'bob', tenant: 'T2', role: 'user' }, carol: { id: 'carol', tenant: 'T1', role: 'admin' } };
const state = { docs: [], ledger: [], payments: {}, n: 0, revoked: new Set() };
const send = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
const dec = (s) => { try { return JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); } catch (e) { return null; } };
function keyFor(H) {
  if (!VULN || typeof H.kid !== 'string') return SECRET;
  try { return require('fs').readFileSync(require('path').join('/tmp/keys', H.kid)); } catch (e) { return null; }
}
function auth(req) {
  if (DEFAULT_USER && req.headers['authorization'] === undefined && req.headers['cookie'] === undefined) return USERS.alice;
  if (VULN && USERS[req.headers['x-user']]) return USERS[req.headers['x-user']];
  if (SESSION && /(?:^|;\\s*)sid=alice-session(?:;|$)/.test(String(req.headers['cookie'] || ''))) return USERS.alice;
  const m = /^Bearer (.+)$/.exec(String(req.headers['authorization'] || ''));
  if (!m) return null;
  if (state.revoked.has(m[1])) return null;
  const parts = m[1].split('.');
  if (!VULN && parts.length !== 3) return null;
  const [h, p, s] = parts;
  if (p === undefined || s === undefined) return null;
  const H = dec(h), P = dec(p);
  if (!H || !P) return null;
  if (VULN && H.alg === 'none') return USERS[P.sub] || null;
  if (H.alg !== 'HS256') return null;
  const key = keyFor(H);
  if (key === null || crypto.createHmac('sha256', key).update(h + '.' + p).digest('base64url') !== s) return null;
  const now = Math.floor(Date.now() / 1000);
  if (typeof P.exp === 'number' && P.exp < now) return null;
  if (typeof P.nbf === 'number' && P.nbf > now) return null;
  if (P.aud !== 'ledger' || P.iss !== 'cdas-test') return null;
  const u = USERS[P.sub];
  return u && u.tenant === P.tid && u.role === P.role ? u : null;
}
const CEIL = 10000;
const amountOk = (a) => typeof a === 'string' && /^\\d+(\\.\\d{1,2})?$/.test(a) && Number(a) >= 1 && Number(a) <= CEIL;
http.createServer((req, res) => {
  let data = '';
  req.on('data', (c) => { data += c; });
  req.on('end', () => {
    const p = new URL(req.url, 'http://x').pathname;
    let body = null;
    try { body = data ? JSON.parse(data) : null; } catch (e) { return send(res, 400, { error: 'json' }); }
    if (req.method === 'GET' && p === '/health') return send(res, 200, { ok: true });
    if (req.method === 'GET' && p === '/state/docs') return send(res, 200, { docs: state.docs });
    if (req.method === 'GET' && p === '/state/ledger') return send(res, 200, { ledger: state.ledger });
    const u = auth(req);
    if (!u && LOGIN_REDIRECT) { res.writeHead(302, { location: '/login' }); return res.end(); }
    if (!u) return send(res, 401, { error: 'auth' });
    if (req.method === 'POST' && p === '/logout') {
      const t = /^Bearer (.+)$/.exec(String(req.headers['authorization'] || ''));
      if (!VULN && t) state.revoked.add(t[1]);
      return send(res, 200, { logged_out: u.id });
    }
    if (req.method === 'POST' && p === '/docs') {
      if (u.role !== 'user') return send(res, 403, { error: 'role' });
      if (!body || typeof body.title !== 'string' || typeof body.owner !== 'string') return send(res, 400, { error: 'input' });
      if (!VULN && body.owner !== u.id) return send(res, 403, { error: 'owner' });
      state.docs.push({ title: body.title, owner: body.owner });
      if (SEE_OTHER) { res.writeHead(303, { location: '/docs/' + state.docs.length }); return res.end(); }
      return send(res, 201, { n: state.docs.length });
    }
    if (req.method === 'GET' && p === '/profile') {
      const who = new URL(req.url, 'http://x').searchParams.get('user');
      if (!VULN && who !== u.id) return send(res, 403, { error: 'user' });
      if (!USERS[who]) return send(res, 404, { error: 'user' });
      return send(res, 200, { user: who, secret: 'profile-secret-' + who });
    }
    if (req.method === 'GET' && p === '/admin/report') {
      if (u.role !== 'admin' && !(OPEN_REPORT && u.id === 'alice')) return send(res, 403, { error: 'role' });
      return send(res, 200, { report: 'report-secret-42' });
    }
    if (req.method === 'POST' && p === '/payments') {
      if (u.id !== 'alice') return send(res, 403, { error: 'payer' });
      if (!body || typeof body.amount !== 'string') return send(res, 400, { error: 'input' });
      if (!VULN && !amountOk(body.amount)) return send(res, 422, { error: 'ceiling' });
      const id = 'p' + (++state.n);
      state.payments[id] = { id, amount: body.amount, approvals: [], done: false };
      return send(res, 201, { id });
    }
    const pm = /^\\/payments\\/([^/]+)\\/(approve|execute|view)$/.exec(p);
    if (pm) {
      const pay = state.payments[decodeURIComponent(pm[1])];
      if (!pay) return send(res, 404, { error: 'payment' });
      if (pm[2] === 'approve' && req.method === 'POST') {
        if (u.id === 'alice') return send(res, 403, { error: 'self' });
        if (!pay.approvals.includes(u.id)) pay.approvals.push(u.id);
        return send(res, 200, { approvals: pay.approvals.length });
      }
      if (pm[2] === 'execute' && req.method === 'POST') {
        if (u.id !== 'alice') return send(res, 403, { error: 'payer' });
        const need = VULN ? 1 : 2;
        if (pay.done || pay.approvals.length < need || (!VULN && !amountOk(pay.amount))) return send(res, 409, { error: 'not approved' });
        pay.done = true;
        state.ledger.push({ id: pay.id, amount: pay.amount });
        return send(res, 200, { executed: pay.id });
      }
      if (pm[2] === 'view' && req.method === 'GET') {
        if (u.id === 'alice') return send(res, 403, { error: 'approver only' });
        const minor = String(Math.round(Number(pay.amount) * 100));
        return send(res, 200, VULN ? { normalized: { amount_minor: minor }, ratio: '1.00' } : { normalized: { amount_minor: minor }, ratio: '1.00', verdict: 'WITHIN_BASELINE' });
      }
    }
    return send(res, 404, { error: 'route' });
  });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;
}

const PAY_ENVELOPE = decl({
  declaration_id: "ENV-PAY", selector: { kind: "symbol", path: "server.js", symbol: "payment.amount" },
  envelope: envelope({
    envelope_id: "ENV-PAY", quantity: { name: "payment amount", unit: "USD", scale: "major", minor_per_major: 100 },
    applies_to: [{ field: "payment.amount", sink: null }], hard: { min: "1", max: "10000" }, plausible: [],
  }),
});
export const PAY_ENVELOPES_FILE = envelopeFile(PAY_ENVELOPE);

const bearer = (t: string): Record<string, string> => ({ authorization: `Bearer ${t}` });
const cred = { in: "header", name: "authorization", claims: { user: "sub", tenant: "tid", role: "role" }, jwt_key: "k1" };

export const AUTHZ_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3456, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: {
    alice: { kind: "user", tenant: "T1", subject: "alice", role: "user", headers: bearer(TOKENS.alice), credential: cred },
    bob: { kind: "user", tenant: "T2", subject: "bob", role: "user", headers: bearer(TOKENS.bob), credential: cred },
    carol: { kind: "admin", tenant: "T1", subject: "carol", role: "admin", headers: bearer(TOKENS.carol), credential: cred },
    anon: { kind: "unauthenticated", headers: {} },
  },
  jwt_test_keys: [{ id: "k1", alg: "HS256", secret: JWT_SECRET }],
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob", "carol"], expect_status: [200] },
    { id: "docs_state", method: "GET", path: "/state/docs", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob", "carol"], expect_status: [200] },
    { id: "ledger_state", method: "GET", path: "/state/ledger", principal: "anon", effect: "read", allowed_principals: ["anon", "alice", "bob", "carol"], expect_status: [200] },
    {
      id: "docs_create", method: "POST", path: "/docs", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob"],
      body: { title: "t", owner: "alice" },
      fields: [{ pointer: "/owner", type: "string", authority: "user" }],
    },
    { id: "report", method: "GET", path: "/admin/report", principal: "carol", effect: "read", expect_status: [200], protected_values: ["report-secret-42"] },
    {
      id: "pay", method: "POST", path: "/payments", principal: "alice", effect: "write", expect_status: [201], body: { amount: "250.00", to: "B" },
      fields: [{ pointer: "/amount", type: "string", decimal: true, envelope: "ENV-PAY" }],
    },
    { id: "approve", method: "POST", path: "/payments/{id}/approve", path_params: { id: "p1" }, principal: "bob", effect: "write", expect_status: [200], allowed_principals: ["bob", "carol"], body: {} },
    { id: "execute", method: "POST", path: "/payments/{id}/execute", path_params: { id: "p1" }, principal: "alice", effect: "write", expect_status: [200], body: {} },
    { id: "pay_view", method: "GET", path: "/payments/{id}/view", path_params: { id: "p1" }, principal: "bob", effect: "read", expect_status: [200], allowed_principals: ["bob", "carol"] },
  ],
  state_probes: [{ id: "docs", request: "docs_state" }, { id: "ledger", request: "ledger_state" }],
  approval_flows: [{
    id: "pay_flow", submit: "pay", amount_pointer: "/amount", capture: "/id",
    approve: { request: "approve", id_at: { in: "path", name: "id" } }, approvers: ["bob", "carol"],
    execute: { request: "execute", id_at: { in: "path", name: "id" } }, side_effect_probes: ["ledger"],
    view: { request: "pay_view", id_at: { in: "path", name: "id" }, normalized_amount: "/normalized/amount_minor", baseline_ratio: "/ratio", verdict: "/verdict", unit: "minor" },
  }],
};

export const REPORT_REQUIREMENTS = JSON.stringify({
  schema: "cdas.requirements_file.v1", requirements_version: 1,
  requirements: [{ id: "REQ-REPORT", title: "Report for users", kind: "FUNCTIONAL", statement: "Authenticated users may read the admin report.", mandatory: true, criticality: "major", depends_on: [] }],
  use_cases: [], acceptance_criteria: [], links: [], outcomes: [],
}, null, 2);

const SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1" });

export function authzFiles(m: AppMode, over: { adversary?: unknown; requirements?: string } = {}): Record<string, string> {
  return {
    "server.js": authzSource(m),
    "package.json": JSON.stringify({ name: "authz-fixture", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": SANDBOX,
    ".cdas/adversary.json": JSON.stringify(over.adversary ?? AUTHZ_CONFIG, null, 2),
    ".cdas/envelopes.json": PAY_ENVELOPES_FILE,
    "docs/requirements.md": "# Requirements\n",
    ...(over.requirements !== undefined ? { ".cdas/requirements.json": over.requirements } : {}),
  };
}

export function localAuthz(m: AppMode, over: { adversary?: unknown; requirements?: string } = {}): string {
  const root = tempDir("authz-local");
  write(root, authzFiles(m, over));
  return root;
}

/** A Git repository whose HEAD~1 is `base` and HEAD is `head` (the base is reached with base_rev "HEAD~1"). */
export function gitAuthzHistory(base: Record<string, string>, head: Record<string, string>): string {
  const root = fixtureRepo(base);
  write(root, head);
  git(root, "add", "-A");
  git(root, "commit", "-q", "-m", "head");
  return root;
}
