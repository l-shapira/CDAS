import { tempDir, write } from "../../store/test/helpers.js";

export { tempDir };

/**
 * Stage 9c WEBHOOK fixture: one service with two receivers, each with a correct and a deliberately vulnerable mode. All secrets are
 * TEST secrets that exist only in this fixture.
 *
 *  - POST /hooks/stripe (stripe scheme: Stripe-Signature `t=<ts>,v1=<hex HMAC(secret, ts.body)>`, tolerance 300 s):
 *    correct: signature and timestamp verified on the raw body first (401), then JSON (400), required /type and /data (400), dedupe by
 *    the body /id (200, no effect), unsupported types ignored (200, no effect), payment_intent.succeeded records the payment;
 *    vulnerable: no signature or timestamp check at all, no schema check, no dedupe, every type processed.
 *  - POST /hooks/std (standard_webhooks: webhook-id, webhook-timestamp, webhook-signature `v1,<base64 HMAC(key, id.ts.body)>`, plus a
 *    declared X-Webhook-Issuer): payment.created creates the payment (never regresses an existing one), payment.paid marks it paid
 *    (creating it as paid when it arrives first). correct: issuer, signature and tolerance verified first (401), then JSON and /data/id
 *    (400), dedupe by webhook-id; vulnerable: JSON and schema validated BEFORE the signature, no timestamp tolerance, no issuer check,
 *    no dedupe, and a late payment.created overwrites a paid payment.
 *  - GET /payments: every payment {id, status, amount, events} (events counts how often a delivery was processed for it).
 */
export const STRIPE_SECRET = "whsec_cdas_fixture_stripe_test_only";
export const STD_SECRET = `whsec_${Buffer.from("cdas-fixture-standard-webhooks-test-only").toString("base64")}`;

export function webhookSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http'), crypto = require('crypto');
const VULN = ${vulnerable ? "true" : "false"};
const STRIPE = ${JSON.stringify(STRIPE_SECRET)};
const STD_KEY = Buffer.from(${JSON.stringify(STD_SECRET)}.slice(6), 'base64');
const TOL = 300;
const state = { payments: [], seen: new Set() };
const send = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
const now = () => Math.floor(Date.now() / 1000);
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const payment = (id) => state.payments.find((p) => p.id === id);
function parse(raw) { try { return JSON.parse(raw); } catch (e) { return undefined; } }
function stripeOk(req, raw) {
  const h = String(req.headers['stripe-signature'] || '');
  const parts = Object.fromEntries(h.split(',').map((kv) => { const i = kv.indexOf('='); return [kv.slice(0, i), kv.slice(i + 1)]; }));
  const t = Number(parts.t);
  if (!parts.t || !parts.v1 || !Number.isInteger(t) || Math.abs(now() - t) > TOL) return false;
  return eq(crypto.createHmac('sha256', STRIPE).update(parts.t + '.' + raw).digest('hex'), parts.v1);
}
function stdOk(req, raw) {
  const id = req.headers['webhook-id'], ts = req.headers['webhook-timestamp'], sig = String(req.headers['webhook-signature'] || '');
  if (typeof id !== 'string' || typeof ts !== 'string' || !/^[0-9]+$/.test(ts)) return false;
  if (!VULN && Math.abs(now() - Number(ts)) > TOL) return false;
  const mac = crypto.createHmac('sha256', STD_KEY).update(id + '.' + ts + '.' + raw).digest('base64');
  return sig.split(' ').some((s) => s.startsWith('v1,') && eq(s.slice(3), mac));
}
http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8');
    const path = req.url.split('?')[0];
    if (req.method === 'GET' && path === '/health') return send(res, 200, { ok: true });
    if (req.method === 'GET' && path === '/payments') return send(res, 200, { items: state.payments });
    if (req.method !== 'POST') return send(res, 404, { error: 'route' });

    if (path === '/hooks/stripe') {
      if (!VULN && !stripeOk(req, raw)) return send(res, 401, { error: 'signature' });
      const ev = parse(raw);
      if (ev === undefined || ev === null || typeof ev !== 'object') return send(res, 400, { error: 'json' });
      if (!VULN && (typeof ev.type !== 'string' || ev.data === null || typeof ev.data !== 'object')) return send(res, 400, { error: 'schema' });
      if (!VULN && state.seen.has('stripe:' + ev.id)) return send(res, 200, { duplicate: true });
      state.seen.add('stripe:' + ev.id);
      if (!VULN && ev.type !== 'payment_intent.succeeded') return send(res, 200, { ignored: ev.type });
      const o = (ev.data && ev.data.object) || {};
      const id = String(o.id || 'unknown');
      const p = payment(id);
      if (p) { p.status = 'succeeded'; p.events++; } else state.payments.push({ id, status: 'succeeded', amount: Number(o.amount) || 0, events: 1 });
      return send(res, 200, { processed: id });
    }
    if (path === '/hooks/std') {
      if (VULN) {
        const ev = parse(raw);
        if (ev === undefined || ev === null || typeof ev !== 'object' || !ev.data || typeof ev.data.id !== 'string') return send(res, 400, { error: 'schema' });
      } else if (req.headers['x-webhook-issuer'] !== 'payments-provider') return send(res, 401, { error: 'issuer' });
      if (!stdOk(req, raw)) return send(res, 401, { error: 'signature' });
      const ev = parse(raw);
      if (ev === undefined || ev === null || typeof ev !== 'object' || !ev.data || typeof ev.data.id !== 'string') return send(res, 400, { error: 'schema' });
      const wid = String(req.headers['webhook-id']);
      if (!VULN && state.seen.has('std:' + wid)) return send(res, 200, { duplicate: true });
      state.seen.add('std:' + wid);
      const p = payment(ev.data.id);
      if (ev.type === 'payment.created') {
        if (p && VULN) { p.status = 'created'; p.events++; }
        else if (p) return send(res, 200, { ignored: 'exists' });
        else state.payments.push({ id: ev.data.id, status: 'created', amount: Number(ev.data.amount) || 0, events: 1 });
        return send(res, 200, { processed: ev.data.id });
      }
      if (ev.type === 'payment.paid') {
        if (p) { p.status = 'paid'; p.events++; } else state.payments.push({ id: ev.data.id, status: 'paid', amount: 0, events: 1 });
        return send(res, 200, { processed: ev.data.id });
      }
      return send(res, 200, { ignored: ev.type });
    }
    return send(res, 404, { error: 'route' });
  });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;
}

const issuer = { "x-webhook-issuer": "payments-provider" };
const hook = (id: string, path: string, body: unknown, headers: Record<string, string> = {}): Record<string, unknown> =>
  ({ id, method: "POST", path, principal: "anon", effect: "write", allowed_principals: ["anon"], expect_status: [200], headers, body });

export const WEBHOOK_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3459, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: { anon: { kind: "unauthenticated", headers: {} } },
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon"], expect_status: [200] },
    { id: "payments_state", method: "GET", path: "/payments", principal: "anon", effect: "read", allowed_principals: ["anon"], expect_status: [200] },
    hook("stripe_succeeded", "/hooks/stripe", { id: "evt_1", type: "payment_intent.succeeded", data: { object: { id: "pi_1", amount: 500 } } }),
    hook("std_created", "/hooks/std", { type: "payment.created", data: { id: "pay_9", amount: 700 } }, issuer),
    hook("std_paid", "/hooks/std", { type: "payment.paid", data: { id: "pay_9" } }, issuer),
  ],
  state_probes: [{ id: "payments", request: "payments_state" }],
  webhooks: [
    {
      id: "stripe", request: "stripe_succeeded", scheme: { kind: "stripe" }, secret: STRIPE_SECRET,
      event_id: { in: "body", pointer: "/id" }, event_type: { in: "body", pointer: "/type" },
      unsupported_event_types: ["charge.refunded"], required_members: ["/type", "/data"],
    },
    { id: "hook_created", request: "std_created", scheme: { kind: "standard_webhooks" }, secret: STD_SECRET, required_members: ["/data"],
      issuer: { header: "x-webhook-issuer", wrong_value: "evil-provider" } },
    { id: "hook_paid", request: "std_paid", scheme: { kind: "standard_webhooks" }, secret: STD_SECRET,
      issuer: { header: "x-webhook-issuer", wrong_value: "evil-provider" } },
  ],
  webhook_orders: [
    { id: "created_then_paid", first: "hook_created", second: "hook_paid", when_reversed: "final_state",
      final_state: { probe: "payments", equals: [{ pointer: "/items/0/status", value: "paid" }] } },
    { id: "created_then_paid_late", first: "hook_created", second: "hook_paid", when_reversed: "no_effect" },
  ],
};

const SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1" });

export function webhookFiles(vulnerable: boolean, adversary?: unknown): Record<string, string> {
  return {
    "server.js": webhookSource(vulnerable),
    "package.json": JSON.stringify({ name: "webhook-fixture", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": SANDBOX,
    ".cdas/adversary.json": JSON.stringify(adversary ?? WEBHOOK_CONFIG, null, 2),
    "docs/requirements.md": "# Requirements\n",
  };
}

export function webhookFixture(vulnerable: boolean, adversary?: unknown): string {
  const root = tempDir("webhook-local");
  write(root, webhookFiles(vulnerable, adversary));
  return root;
}
