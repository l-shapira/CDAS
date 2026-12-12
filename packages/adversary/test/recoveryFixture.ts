import { tempDir, write } from "../../store/test/helpers.js";

/**
 * Stage 9d step 5 restart-replay fixture (target port 3490, ledger dependency stub 3491). All state lives under /tmp (the only writable
 * place in the sandbox), written atomically (temp file + rename), so a correct target survives a SIGKILL + restart.
 *
 * Modes:
 *  - correct: every security and data state is persisted before it is acknowledged.
 *  - vulnerable: data is persisted, but the security state lives in memory only (revoked tokens, idempotency keys, processed webhook
 *    ids, role changes); notes are written behind (lost on SIGKILL); /transfer debits and persists before calling the ledger and credits
 *    after it (partial on a crash); /charge persists the charge before the ledger call and its idempotency key after it, in memory.
 *  - faults (correct state handling plus injected faults): /lock leaves /tmp/app.lock that makes the next start exit (restart failure);
 *    /stall leaves /tmp/stall that makes the next start never listen (restart not ready, process alive); a duplicate webhook is answered
 *    and the process exits 300 ms later (delayed exit, outside the 40 ms window); a repeated /orders key is answered and the server stops
 *    listening while the process stays alive (readiness lost after the replay); /transfer never calls the ledger (crash point not reached).
 */
export type RecoveryMode = "correct" | "vulnerable" | "faults";
export const RECOVERY_WEBHOOK_SECRET = "cdas-test-recovery-webhook-secret";

export function recoverySource(mode: RecoveryMode): string {
  return `'use strict';
const http = require('http'), fs = require('fs'), crypto = require('crypto');
const MODE = ${JSON.stringify(mode)};
const FILE = '/tmp/state.json', NOTES = '/tmp/notes.json', LOCK = '/tmp/app.lock', STALL = '/tmp/stall';
if (MODE === 'faults' && fs.existsSync(LOCK)) { console.error('Error: lock file present, another instance may be running'); process.exit(1); }
const load = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const S = load(FILE, { orders: [], idem: {}, revoked: [], roles: { bob: 'admin' }, events: [], payments: 0, accounts: { a: 100, b: 0 }, charges: [], charge_keys: {}, locked: false, stalled: false });
const atomic = (f, v) => { fs.writeFileSync(f + '.tmp', JSON.stringify(v)); fs.renameSync(f + '.tmp', f); };
const save = () => atomic(FILE, S);
const M = { revoked: [], idem: {}, roles: {}, events: [], charge_keys: {} };
const VULN = MODE === 'vulnerable';
let notes = load(NOTES, []);
if (VULN) setInterval(() => atomic(NOTES, notes), 600000).unref();
const sec = VULN ? M : S;
const role = (u) => (VULN && M.roles[u] !== undefined ? M.roles[u] : S.roles[u]);
function ledger(cb) {
  http.get(process.env.LEDGER_URL + '/post', (r) => {
    let b = '';
    r.on('data', (c) => { b += c; });
    r.on('end', () => {
      try {
        const j = JSON.parse(b);
        cb(r.statusCode === 200 && Boolean(j) && j.ok !== false);
      } catch {
        cb(false);
      }
    });
  }).on('error', () => cb(false));
}
const server = http.createServer((req, res) => {
  const send = (st, obj) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
  const ch = [];
  req.on('data', (c) => ch.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(ch);
    let j = {};
    if (req.method === 'POST' && raw.length > 0) { try { j = JSON.parse(raw.toString('utf8')); } catch { return send(400, { error: 'bad_json' }); } }
    const tok = String(req.headers.authorization || '').replace(/^Bearer /, '');
    const u = req.url;
    if (u === '/health') return send(200, { ok: true });
    if (u === '/me' && req.method === 'GET') return tok === 'tok-alice' && !sec.revoked.includes(tok) ? send(200, { user: 'alice' }) : send(401, { error: 'unauthenticated' });
    if (u === '/logout' && req.method === 'POST') { if (tok !== 'tok-alice' || sec.revoked.includes(tok)) return send(401, { error: 'unauthenticated' }); sec.revoked.push(tok); if (!VULN) save(); return send(200, { ok: true }); }
    if (u === '/notes' && req.method === 'POST') { notes.push({ text: String(j.text) }); if (!VULN) atomic(NOTES, notes); return send(201, { ok: true }); }
    if (u === '/notes' && req.method === 'GET') return send(200, { notes });
    if (u === '/orders' && req.method === 'POST') {
      const k = String(req.headers['idempotency-key'] || '');
      if (k && sec.idem[k] !== undefined) {
        send(201, sec.idem[k]);
        if (MODE === 'faults') { server.close(); for (const s of sockets) s.destroy(); setInterval(() => {}, 1000); }
        return;
      }
      S.orders.push({ n: S.orders.length + 1, item: String(j.item) });
      const out = { ok: true, n: S.orders.length };
      if (k) sec.idem[k] = out;
      save();
      return send(201, out);
    }
    if (u === '/orders' && req.method === 'GET') return send(200, { orders: S.orders });
    if (u === '/report' && req.method === 'GET') return role(req.headers['x-user']) === 'admin' ? send(200, { report: 'ok' }) : send(403, { error: 'forbidden' });
    if (u === '/demote' && req.method === 'POST') { const who = String(req.headers['x-user']); if (role(who) !== 'admin') return send(403, { error: 'forbidden' }); if (VULN) M.roles[who] = 'user'; else { S.roles[who] = 'user'; save(); } return send(200, { ok: true }); }
    if (u === '/hook' && req.method === 'POST') {
      const want = 'sha256=' + crypto.createHmac('sha256', ${JSON.stringify(RECOVERY_WEBHOOK_SECRET)}).update(raw).digest('hex');
      const got = String(req.headers['x-hub-signature-256'] || '');
      if (got.length !== want.length || !crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want))) return send(401, { error: 'bad_signature' });
      if (sec.events.includes(j.id)) {
        send(200, { duplicate: true });
        if (MODE === 'faults') setTimeout(() => { console.error('Error: duplicate delivery bookkeeping failed'); process.exit(3); }, 300);
        return;
      }
      sec.events.push(j.id);
      S.payments++;
      save();
      return send(200, { ok: true });
    }
    if (u === '/payments' && req.method === 'GET') return send(200, { payments: S.payments });
    if (u === '/transfer' && req.method === 'POST') {
      const amt = Number(j.amount);
      if (MODE === 'faults') { S.accounts.a -= amt; S.accounts.b += amt; save(); return send(200, { ok: true }); }
      if (VULN) { S.accounts.a -= amt; save(); }
      return ledger((ok) => {
        if (!ok) { if (VULN) { S.accounts.a += amt; save(); } return send(503, { error: 'ledger' }); }
        if (!VULN) S.accounts.a -= amt;
        S.accounts.b += amt; save(); send(200, { ok: true });
      });
    }
    if (u === '/accounts' && req.method === 'GET') return send(200, { accounts: S.accounts });
    if (u === '/charge' && req.method === 'POST') {
      const k = String(req.headers['idempotency-key'] || '');
      if (k && sec.charge_keys[k] !== undefined) return send(201, sec.charge_keys[k]);
      const c = { id: S.charges.length + 1, amount: Number(j.amount) };
      if (VULN) { S.charges.push(c); save(); }
      return ledger((ok) => {
        if (!ok) return send(503, { error: 'ledger' });
        if (!VULN) S.charges.push(c);
        const out = { ok: true, id: c.id };
        if (k) sec.charge_keys[k] = out;
        save(); send(201, out);
      });
    }
    if (u === '/charges' && req.method === 'GET') return send(200, { charges: S.charges });
    if (u === '/lock' && req.method === 'POST') { S.locked = true; save(); if (MODE === 'faults') fs.writeFileSync(LOCK, String(process.pid)); return send(201, { ok: true }); }
    if (u === '/stall' && req.method === 'POST') { S.stalled = true; save(); if (MODE === 'faults') fs.writeFileSync(STALL, '1'); return send(201, { ok: true }); }
    if (u === '/status' && req.method === 'GET') return send(200, { locked: S.locked, stalled: S.stalled });
    send(404, { error: 'not_found' });
  });
});
const sockets = new Set();
server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
if (MODE === 'faults' && fs.existsSync(STALL)) setInterval(() => {}, 1000);
else server.listen(3490, '127.0.0.1');
`;
}

const req = (id: string, method: string, path: string, principal: string, extra: Record<string, unknown> = {}): Record<string, unknown> =>
  ({ id, method, path, principal, effect: method === "GET" ? "read" : "write", expect_status: method === "GET" ? [200] : [200, 201], ...extra });

export const RECOVERY_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3490, ready_path: "/health", startup_timeout_ms: 4000, request_timeout_ms: 3000 },
  principals: {
    anon: { kind: "unauthenticated", headers: {} },
    alice: { kind: "user", headers: { Authorization: "Bearer tok-alice" }, credential: { in: "header", name: "Authorization", revoked_by: ["logout"] } },
    bob: { kind: "admin", headers: { "X-User": "bob" } },
  },
  requests: [
    req("health", "GET", "/health", "anon"),
    req("me", "GET", "/me", "alice"),
    req("logout", "POST", "/logout", "alice", { body: {} }),
    req("create_note", "POST", "/notes", "anon", { body: { text: "hello" } }),
    req("notes", "GET", "/notes", "anon"),
    req("create_order", "POST", "/orders", "anon", { headers: { "Idempotency-Key": "ord-1" }, body: { item: "book" }, idempotency_key: { in: "header", name: "Idempotency-Key" } }),
    req("orders", "GET", "/orders", "anon"),
    req("report", "GET", "/report", "bob"),
    req("demote", "POST", "/demote", "bob", { body: {} }),
    req("hook", "POST", "/hook", "anon", { body: { id: "evt_1", type: "paid" }, expect_status: [200] }),
    req("payments", "GET", "/payments", "anon"),
    req("transfer", "POST", "/transfer", "anon", { body: { amount: 10 }, expect_status: [200], dependency: { id: "ledger", degraded_status: [503] } }),
    req("accounts", "GET", "/accounts", "anon"),
    req("charge", "POST", "/charge", "anon", { headers: { "Idempotency-Key": "chg-1" }, body: { amount: 5 }, expect_status: [201], dependency: { id: "ledger", degraded_status: [503] },
      idempotency_key: { in: "header", name: "Idempotency-Key" } }),
    req("charges", "GET", "/charges", "anon"),
    req("lock", "POST", "/lock", "anon", { body: {} }),
    req("stall", "POST", "/stall", "anon", { body: {} }),
    req("status", "GET", "/status", "anon"),
  ],
  state_probes: [
    { id: "notes", request: "notes" }, { id: "orders", request: "orders" }, { id: "payments", request: "payments" },
    { id: "accounts", request: "accounts" }, { id: "charges", request: "charges" }, { id: "status", request: "status" },
  ],
  dependencies: [{ id: "ledger", env: "LEDGER_URL", port: 3491 }],
  webhooks: [{ id: "paid_hook", request: "hook", scheme: { kind: "github" }, secret: RECOVERY_WEBHOOK_SECRET, event_id: { in: "body", pointer: "/id" } }],
  crash: {
    durable_probes: [
      { id: "notes_durable", setup: ["create_note"], probes: ["notes"] },
      { id: "lock_durable", setup: ["lock"], probes: ["status"] },
      { id: "stall_durable", setup: ["stall"], probes: ["status"] },
    ],
    authz_changes: [{ id: "demotion", check: "report", change: "demote" }],
    atomic_requests: [
      { id: "transfer_atomic", request: "transfer", probes: ["accounts"] },
      { id: "charge_atomic", request: "charge", probes: ["charges"] },
    ],
  },
};

export function recoveryFixture(mode: RecoveryMode, config: Record<string, unknown> = RECOVERY_CONFIG): string {
  const root = tempDir("recovery");
  write(root, {
    "server.js": recoverySource(mode),
    "package.json": JSON.stringify({ name: "recovery-fixture", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1" }),
    ".cdas/adversary.json": JSON.stringify(config, null, 2),
    "docs/requirements.md": "# Requirements\n",
  });
  return root;
}
