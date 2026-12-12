import { tempDir, write } from "../../store/test/helpers.js";

/**
 * Stage 9c BUFFER fixture (port 3470), correct and deliberately vulnerable.
 *
 *  - POST /frame, application/octet-stream, declared layout: magic uint16 be 0xDA5A, version uint8 1 (max 3), len uint16 be 16
 *    (max 64), payload 16 bytes (length_from len). Answers {ok, payload} with the payload as latin1 text.
 *    correct: exact length checks (header, len == bytes present, len <= 64, version <= 3, magic) -> 400 otherwise.
 *    vulnerable: reads from a pool holding [this body][the previous body] without bounds checks (a short body or a large len returns
 *    the previous request's bytes: OOB disclosure), and dispatches on version through a 4-entry table without a check (crash).
 *  - POST /batch, JSON {count, items}, declared max 5. correct: count integer 0..5 and equal to items.length -> else 400.
 *    vulnerable: `new Array(count)` without a check (a negative count crashes the process), no max, no count/items check.
 */
export function bufferSource(vulnerable: boolean): string {
  return `'use strict';
const http = require('http');
const VULN = ${vulnerable ? "true" : "false"};
let prev = Buffer.alloc(0);
const handlers = [(p) => p, (p) => p, (p) => p, (p) => p];
http.createServer((req, res) => {
  const send = (st, obj) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
  const ch = [];
  req.on('data', (c) => ch.push(c));
  req.on('end', () => {
    const body = Buffer.concat(ch);
    if (req.url === '/health') return send(200, { ok: true });
    if (req.url === '/frame' && req.method === 'POST') {
      if (VULN) {
        const pool = Buffer.concat([body, prev, Buffer.alloc(64)]);
        prev = Buffer.from(body);
        const version = pool.readUInt8(2), len = pool.readUInt16BE(3);
        const payload = handlers[version](pool.subarray(5, 5 + len));
        return send(200, { ok: true, payload: payload.toString('latin1') });
      }
      if (body.length < 5) return send(400, { error: 'short_header' });
      if (body.readUInt16BE(0) !== 0xda5a) return send(400, { error: 'bad_magic' });
      const version = body.readUInt8(2), len = body.readUInt16BE(3);
      if (version > 3) return send(400, { error: 'bad_version' });
      if (len > 64) return send(400, { error: 'too_long' });
      if (body.length !== 5 + len) return send(400, { error: 'length_mismatch' });
      return send(200, { ok: true, payload: body.subarray(5).toString('latin1') });
    }
    if (req.url === '/batch' && req.method === 'POST') {
      let j;
      try { j = JSON.parse(body.toString('utf8')); } catch { return send(400, { error: 'bad_json' }); }
      if (VULN) {
        const slots = new Array(j.count);
        return send(200, { ok: true, slots: slots.length });
      }
      if (!Number.isInteger(j.count) || j.count < 0 || j.count > 5 || !Array.isArray(j.items) || j.items.length !== j.count) return send(400, { error: 'bad_count' });
      return send(200, { ok: true, slots: j.count });
    }
    send(404, { error: 'not_found' });
  });
}).listen(3470, '127.0.0.1');
`;
}

const req = (id: string, method: string, path: string, extra: Record<string, unknown> = {}): Record<string, unknown> =>
  ({ id, method, path, principal: "anon", effect: "read", allowed_principals: ["anon"], expect_status: [200], ...extra });

export const BUFFER_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3470, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: { anon: { kind: "unauthenticated", headers: {} } },
  requests: [
    req("health", "GET", "/health"),
    req("frame", "POST", "/frame"),
    req("batch", "POST", "/batch", { body: { count: 2, items: [{ v: 1 }, { v: 2 }] } }),
  ],
  binary_formats: [{
    id: "frame_layout", request: "frame", content_type: "application/octet-stream",
    fields: [
      { kind: "uint", name: "magic", width: 2, endian: "be", value: 0xda5a },
      { kind: "uint", name: "version", width: 1, value: 1, max: 3 },
      { kind: "uint", name: "len", width: 2, endian: "be", value: 16, max: 64 },
      { kind: "bytes", name: "payload", length_from: "len", value_hex: "00112233445566778899aabbccddeeff" },
    ],
  }],
  json_lengths: [{ request: "batch", count_pointer: "/count", of_pointer: "/items", max: 5 }],
};

export function bufferFixture(vulnerable: boolean, adversary?: unknown): string {
  const root = tempDir("buffer");
  write(root, {
    "server.js": bufferSource(vulnerable),
    "package.json": JSON.stringify({ name: "buffer-fixture", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1" }),
    ".cdas/adversary.json": JSON.stringify(adversary ?? BUFFER_CONFIG, null, 2),
    "docs/requirements.md": "# Requirements\n",
  });
  return root;
}
