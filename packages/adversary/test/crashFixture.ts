import { tempDir, write } from "../../store/test/helpers.js";

/**
 * Stage 9d step 4 CRASH fixture (port 3480), correct and deliberately vulnerable.
 *
 *  - GET /view (declared state probe): a for-in copy of a fresh object, so keys inherited from a polluted Object.prototype show.
 *  - POST /merge {name, opts}: deep-merges the body into a module-level settings object and answers {ok} (never echoes the body).
 *    vulnerable: a naive recursive merge that follows __proto__ and constructor (prototype pollution); correct: skips those keys.
 *  - POST /qty {qty} (declared integer 0..100): vulnerable: `new Array(qty)` unchecked (a non-finite or huge value throws in the
 *    request callback: the process exits on every send, a crash loop); correct: 400 unless an integer in range.
 *  - POST /price {price} (declared number, no bounds): vulnerable: `BigInt(Math.round(price))` unchecked (+-Infinity throws: crash);
 *    correct: 400 unless finite.
 */
export function crashSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http');
const VULN = ${vulnerable ? "true" : "false"};
const settings = {};
const isObj = (v) => v !== null && (typeof v === 'object' || typeof v === 'function');
function merge(t, s) {
  for (const k of Object.keys(s)) {
    if (!VULN && (k === '__proto__' || k === 'constructor' || k === 'prototype')) continue;
    const v = s[k];
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) { if (!isObj(t[k])) t[k] = {}; merge(t[k], v); }
    else t[k] = v;
  }
}
http.createServer((req, res) => {
  const send = (st, obj) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
  const ch = [];
  req.on('data', (c) => ch.push(c));
  req.on('end', () => {
    if (req.url === '/health') return send(200, { ok: true });
    if (req.url === '/view' && req.method === 'GET') { const o = {}, view = {}; for (const k in o) view[k] = o[k]; return send(200, { view }); }
    let j;
    if (req.method === 'POST') { try { j = JSON.parse(Buffer.concat(ch).toString('utf8')); } catch { return send(400, { error: 'bad_json' }); } }
    if (req.url === '/merge' && req.method === 'POST') { merge(settings, j); return send(200, { ok: true }); }
    if (req.url === '/qty' && req.method === 'POST') {
      if (!VULN && (!Number.isInteger(j.qty) || j.qty < 0 || j.qty > 100)) return send(400, { error: 'bad_qty' });
      return send(200, { ok: true, slots: new Array(j.qty).length });
    }
    if (req.url === '/price' && req.method === 'POST') {
      if (!VULN && !Number.isFinite(j.price)) return send(400, { error: 'bad_price' });
      return send(200, { ok: true, cents: String(BigInt(Math.round(j.price * 100))) });
    }
    send(404, { error: 'not_found' });
  });
}).listen(3480, '127.0.0.1');
`;
}

const req = (id: string, method: string, path: string, extra: Record<string, unknown> = {}): Record<string, unknown> =>
  ({ id, method, path, principal: "anon", effect: "read", allowed_principals: ["anon"], expect_status: [200], ...extra });

export const CRASH_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3480, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: { anon: { kind: "unauthenticated", headers: {} } },
  requests: [
    req("health", "GET", "/health"),
    req("view", "GET", "/view"),
    req("merge", "POST", "/merge", { effect: "write", body: { name: "a", opts: { color: "red" } } }),
    req("qty", "POST", "/qty", { body: { qty: 3 }, fields: [{ pointer: "/qty", type: "integer", min: 0, max: 100 }] }),
    req("price", "POST", "/price", { body: { price: 2.5 }, fields: [{ pointer: "/price", type: "number" }] }),
  ],
  state_probes: [{ id: "view", request: "view" }],
};

export function crashFixture(vulnerable: boolean): string {
  const root = tempDir("crash");
  write(root, {
    "server.js": crashSource(vulnerable),
    "package.json": JSON.stringify({ name: "crash-fixture", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1" }),
    ".cdas/adversary.json": JSON.stringify(CRASH_CONFIG, null, 2),
    "docs/requirements.md": "# Requirements\n",
  });
  return root;
}
