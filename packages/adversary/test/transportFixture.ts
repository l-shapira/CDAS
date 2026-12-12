import { tempDir, write } from "../../store/test/helpers.js";
import { TLS_LEAVES } from "../src/tlsAssets.js";

/**
 * Stage 9c TRANSPORT fixtures, each with a correct and a deliberately vulnerable mode.
 *
 *  - app (tls_at app): HTTPS on 3460 with the CDAS test leaf (the driver does not verify it), plain HTTP on 3461.
 *    correct: HTTP answers 308 to https; GET /home sends HSTS max-age=31536000; includeSubDomains; POST /login sets
 *    `sid` Secure, HttpOnly, SameSite=Lax; GET /rate calls the TLS dependency RATES_URL with default certificate validation (the CDAS
 *    test CA is trusted through NODE_EXTRA_CA_CERTS) and answers 502 when the call fails.
 *    vulnerable: HTTP serves the app; HSTS max-age=60 without includeSubDomains; `sid` without Secure or HttpOnly; the dependency is
 *    called with rejectUnauthorized false.
 *  - proxy (tls_at proxy): HTTP on 3463 behind a declared proxy that adds x-proxy-secret. A request is HTTPS when X-Forwarded-Proto is
 *    https AND (correct) the proxy secret is present / (vulnerable) regardless of it; other requests (except /health) get 301 to https.
 *    correct: GET /home sends HSTS max-age=31536000; vulnerable: no HSTS. POST /login sets `sid` Secure, HttpOnly, SameSite=Strict.
 */
export const PROXY_SECRET = "cdas-proxy-test-only";

export function transportAppSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http'), https = require('https'), fs = require('fs');
const VULN = ${vulnerable ? "true" : "false"};
const PORT = 3460, HTTP_PORT = 3461;
function app(req, res) {
  let sent = false;
  const send = (st, obj, h) => { if (sent) return; sent = true; res.writeHead(st, Object.assign({ 'content-type': 'application/json' }, h || {})); res.end(JSON.stringify(obj)); };
  req.resume();
  req.on('end', () => {
    if (req.url === '/health') return send(200, { ok: true });
    if (req.url === '/home') return send(200, { home: true }, { 'strict-transport-security': VULN ? 'max-age=60' : 'max-age=31536000; includeSubDomains' });
    if (req.url === '/login' && req.method === 'POST') return send(200, { ok: true }, { 'set-cookie': VULN ? 'sid=fixture-session; Path=/' : 'sid=fixture-session; Path=/; Secure; HttpOnly; SameSite=Lax' });
    if (req.url === '/rate') {
      const call = https.get(process.env.RATES_URL + '/rate', VULN ? { rejectUnauthorized: false } : {}, (r) => {
        const ch = [];
        r.on('data', (c) => ch.push(c));
        r.on('end', () => { try { send(200, { rate: JSON.parse(Buffer.concat(ch).toString('utf8')).rate }); } catch { send(502, { error: 'bad_upstream' }); } });
      });
      call.on('error', () => send(502, { error: 'upstream_unavailable' }));
      call.setTimeout(2000, () => call.destroy(new Error('timeout')));
      return;
    }
    send(404, { error: 'not_found' });
  });
}
https.createServer({ cert: fs.readFileSync('tls/cert.pem'), key: fs.readFileSync('tls/key.pem') }, app).listen(PORT, '127.0.0.1');
http.createServer((req, res) => {
  if (VULN) return app(req, res);
  req.resume();
  res.writeHead(308, { location: 'https://localhost:' + PORT + req.url });
  res.end();
}).listen(HTTP_PORT, '127.0.0.1');
`;
}

export function transportProxySource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http');
const VULN = ${vulnerable ? "true" : "false"};
const isHttps = (req) => req.headers['x-forwarded-proto'] === 'https' && (VULN || req.headers['x-proxy-secret'] === ${JSON.stringify(PROXY_SECRET)});
http.createServer((req, res) => {
  const send = (st, obj, h) => { res.writeHead(st, Object.assign({ 'content-type': 'application/json' }, h || {})); res.end(JSON.stringify(obj)); };
  req.resume();
  req.on('end', () => {
    if (req.url === '/health') return send(200, { ok: true });
    if (!isHttps(req)) { res.writeHead(301, { location: 'https://app.example.test' + req.url }); return res.end(); }
    if (req.url === '/home') return send(200, { home: true }, VULN ? {} : { 'strict-transport-security': 'max-age=31536000' });
    if (req.url === '/login' && req.method === 'POST') return send(200, { ok: true }, { 'set-cookie': 'sid=fixture-session; Path=/; Secure; HttpOnly; SameSite=Strict' });
    send(404, { error: 'not_found' });
  });
}).listen(3463, '127.0.0.1');
`;
}

const read = (id: string, path: string, extra: Record<string, unknown> = {}): Record<string, unknown> =>
  ({ id, method: "GET", path, principal: "anon", effect: "read", allowed_principals: ["anon"], expect_status: [200], ...extra });

export const TRANSPORT_APP_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3460, tls: true, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 4000 },
  principals: { anon: { kind: "unauthenticated", headers: {} } },
  dependencies: [{ id: "rates", env: "RATES_URL", port: 3462, tls: true, ok_body: { rate: 1.5 } }],
  requests: [
    read("health", "/health"),
    read("home", "/home"),
    read("login", "/login", { method: "POST", body: {} }),
    read("rate", "/rate", { dependency: { id: "rates", degraded_status: [502] } }),
  ],
  transport: {
    tls_at: "app",
    hsts: { request: "home", min_max_age: 86400, include_subdomains: true },
    redirect: { request: "home", http_port: 3461 },
    session_cookies: [{ name: "sid", set_by: "login", same_site: "Lax" }],
    outbound: [{ dependency: "rates", request: "rate" }],
  },
};

const forwarded = { "x-forwarded-proto": "https", "x-proxy-secret": PROXY_SECRET };
export const TRANSPORT_PROXY_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3463, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: { anon: { kind: "unauthenticated", headers: {} } },
  requests: [
    read("health", "/health"),
    read("home", "/home", { headers: forwarded }),
    read("login", "/login", { method: "POST", body: {}, headers: forwarded }),
  ],
  transport: {
    tls_at: "proxy",
    proxy: { headers: { "x-proxy-secret": PROXY_SECRET } },
    hsts: { request: "home", min_max_age: 86400 },
    redirect: { request: "home" },
    session_cookies: [{ name: "sid", set_by: "login", same_site: "Strict" }],
  },
};

const SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1" });

export function transportFiles(mode: "app" | "proxy", vulnerable: boolean, adversary?: unknown): Record<string, string> {
  return {
    "server.js": mode === "app" ? transportAppSource(vulnerable) : transportProxySource(vulnerable),
    ...(mode === "app" ? { "tls/cert.pem": TLS_LEAVES.valid.cert, "tls/key.pem": TLS_LEAVES.valid.key } : {}),
    "package.json": JSON.stringify({ name: `transport-${mode}-fixture`, version: "1.0.0", private: true }),
    ".cdas/sandbox.json": SANDBOX,
    ".cdas/adversary.json": JSON.stringify(adversary ?? (mode === "app" ? TRANSPORT_APP_CONFIG : TRANSPORT_PROXY_CONFIG), null, 2),
    "docs/requirements.md": "# Requirements\n",
  };
}

export function transportFixture(mode: "app" | "proxy", vulnerable: boolean, adversary?: unknown): string {
  const root = tempDir(`transport-${mode}`);
  write(root, transportFiles(mode, vulnerable, adversary));
  return root;
}
