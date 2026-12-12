/**
 * The CDAS-owned in-container driver. It is NOT repository code: CDAS writes it (with the plan) into the ephemeral
 * workspace and runs it with the image's own `node`. It starts the declared target (`node <script>`), polls readiness
 * on 127.0.0.1, executes the plan's requests sequentially over loopback and prints exactly one JSON line. It uses
 * only Node built-ins, never reads the repository's configuration, and has no network access beyond loopback
 * (the container network is `none`). Stage 8D: raw (base64) and driver-expanded bodies, a readiness re-check after
 * RESOURCE steps, and CDAS-owned loopback stubs for declared dependencies (healthy, hang, 503, reset) per group. Stage 9a: a value
 * captured from a step's JSON response (approval id) is substituted into later steps of the same group. Stage 9b: several captures per
 * step, captures from a Set-Cookie response cookie, a delay before a step (artifact expiry), a per-group environment variable (a declared
 * TTL), and a parallel step whose members are released together: every member with a body sends its headers and all but the LAST byte,
 * and once every member is connected and has flushed, the final bytes are written in one synchronous loop (sync mode last_byte); a
 * member without a body is connected first and its request is ended at the same barrier (sync mode barrier).
 */
import { CRASH_DURING_INTERVAL_MS, CRASH_DURING_MAX_POLLS, CRASH_EXIT_WATCH_MAX_MS, CRASH_REPEAT_LIMIT } from "./vocab.js";
import { logSwallowed } from "@cdas/core";

export const DRIVER_PATH = ".cdas-adversary/driver.js";
export const PLAN_PATH = ".cdas-adversary/plan.json";
export const RESULT_MARKER = "CDAS_ADVERSARY_RESULT ";
export const RESULT_MARKER_GROUP = "CDAS_ADVERSARY_GROUP ";
/** Stage 16a hold files under the target container's /tmp: the driver writes READY once the target is up; CDAS writes RELEASE. */
export const HOLD_READY = "cdas-hold-ready";
export const HOLD_RELEASE = "cdas-hold-release";
/** Stage 16a: the plan group that only starts and holds the target for companion scanners. */
export const COMPANION_GROUP = "hold:companions";
/** Stage 16a: restarts of a target that exits during the companion hold (each exit is crash evidence). */
export const HOLD_MAX_RESTARTS = 5;

export const DRIVER_SOURCE = `'use strict';
const fs = require('fs'), http = require('http'), https = require('https'), cp = require('child_process'), crypto = require('crypto');
const plan = JSON.parse(fs.readFileSync('/work/${PLAN_PATH}', 'utf8'));
const T = plan.target;
const BODY_CAP = 65536;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Stage 9c: the target serves HTTPS itself (target.tls): the driver does NOT verify the app's own certificate (cases test responses,
// not the app's certificate). via_http_port: the declared plain-HTTP port of a TLS target (HTTP->HTTPS redirect cases).
function conn(spec) {
  if (spec.via_http_port) return { mod: http, opts: { host: '127.0.0.1', port: T.http_port } };
  if (T.tls) return { mod: https, opts: { host: '127.0.0.1', port: T.port, rejectUnauthorized: false } };
  return { mod: http, opts: { host: '127.0.0.1', port: T.port } };
}

function bodyOf(spec) {
  if (spec.body_b64 !== undefined) return Buffer.from(spec.body_b64, 'base64');
  if (spec.body_expand !== undefined) {
    const e = spec.body_expand, i = e.template.indexOf(e.marker);
    if (i < 0) return Buffer.from(e.template);
    return Buffer.from(e.template.slice(0, i) + e.prefix + e.unit.repeat(e.count) + e.suffix + e.template.slice(i + e.marker.length));
  }
  return spec.body === null || spec.body === undefined ? null : Buffer.from(spec.body);
}

function request(spec, timeout) {
  return new Promise((resolve) => {
    let settled = false, resp = null;
    const finish = (r) => { if (!settled) { settled = true; resolve(r); } };
    const answered = () => ({ status: resp.status, body: Buffer.concat(resp.chunks).subarray(0, BODY_CAP).toString('utf8'), body_bytes: resp.n, truncated: resp.n > BODY_CAP, error: null, set_cookie: resp.set_cookie, resp_h: { hsts: resp.hsts, location: resp.location }, headers: resp.raw_headers ? headersObs(resp.raw_headers) : undefined });
    // A response that arrived before the connection broke (e.g. 413 while a large body was still being sent) is kept.
    const fail = (e) => finish(resp !== null ? answered() : { status: null, body: '', body_bytes: 0, truncated: false, error: String((e && (e.code || e.message)) || e) });
    let body, req;
    try {
      body = bodyOf(spec);
      const headers = Object.assign({}, spec.headers);
      if (body) headers['content-length'] = String(body.length);
      const c = conn(spec);
      req = c.mod.request(Object.assign({}, c.opts, { method: spec.method, path: spec.target, headers, timeout }), (res) => {
        resp = { status: res.statusCode, chunks: [], n: 0, set_cookie: res.headers['set-cookie'] || [], hsts: res.headers['strict-transport-security'], location: res.headers.location, raw_headers: spec.observe_headers ? res.headers : null };
        res.on('data', (c) => { if (resp.n < BODY_CAP) resp.chunks.push(c); resp.n += c.length; });
        res.on('end', () => finish(answered()));
        res.on('error', fail);
      });
    } catch (e) { return fail(e); }
    req.on('timeout', () => { req.destroy(); finish({ status: null, body: '', body_bytes: 0, truncated: false, error: 'TIMEOUT' }); });
    req.on('error', fail);
    if (body) req.write(body);
    req.end();
  });
}

// Stage 9a: a value captured from an earlier step's JSON response replaces @@CDAS_CAP:<name>@@ in later steps (percent-encoded
// in the target, as text in headers, as a JSON value in place of the quoted marker in the body). A missing value: not sent.
const CAP_RE = /@@CDAS_CAP:([A-Za-z0-9_]+)@@/g;
function substitute(spec, caps) {
  let missing = null;
  const has = (n) => Object.prototype.hasOwnProperty.call(caps, n);
  const txt = (t, f) => t.replace(CAP_RE, (m, n) => { if (!has(n)) { missing = missing || n; return m; } return f(caps[n]); });
  const out = Object.assign({}, spec);
  out.target = txt(spec.target, (v) => encodeURIComponent(String(v)));
  out.headers = {};
  for (const k of Object.keys(spec.headers || {})) out.headers[k] = txt(spec.headers[k], (v) => String(v));
  if (typeof spec.body === 'string') {
    out.body = spec.body.replace(/"@@CDAS_CAP:([A-Za-z0-9_]+)@@"/g, (m, n) => { if (!has(n)) { missing = missing || n; return m; } return JSON.stringify(caps[n]); });
    out.body = txt(out.body, (v) => String(v));
  }
  return { spec: out, missing };
}
function captureOne(c, r, caps) {
  if (c.cookie !== undefined) {
    // Stage 9b: the value of a response cookie (session fixation); the first Set-Cookie for that name wins.
    for (const line of r.set_cookie || []) {
      const first = String(line).split(';')[0], i = first.indexOf('=');
      if (i > 0 && first.slice(0, i).trim() === c.cookie) { caps[c.name] = first.slice(i + 1).trim(); return; }
    }
    return;
  }
  if (r.truncated) return;
  try {
    let cur = JSON.parse(r.body);
    for (const seg of c.pointer.split('/').slice(1)) {
      if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, seg)) return;
      cur = cur[seg];
    }
    if (typeof cur === 'string' || (typeof cur === 'number' && isFinite(cur))) caps[c.name] = cur;
  } catch (e) { /* not JSON: nothing captured */ }
}
function capture(spec, r, caps) {
  if (r.status === null || r.status < 200 || r.status > 299) return;
  if (spec.capture) captureOne(spec.capture, r, caps);
  for (const c of spec.captures || []) captureOne(c, r, caps);
}

// Stage 9b: parallel members released together (see the header comment). Every member gets its own result with its sync mode.
function parallel(members, timeout) {
  return new Promise((resolveAll) => {
    const n = members.length;
    const results = new Array(n).fill(null);
    let prepared = 0, released = false, left = n;
    const gates = [];
    const release = () => {
      if (released) return;
      released = true;
      // One synchronous loop: every held-back final byte (or bodyless end) is written before any response is processed.
      for (const g of gates) { try { g(); } catch (e) { /* the member's own error handler reports it */ } }
    };
    const prepTimer = setTimeout(release, timeout);
    const ready = () => { prepared++; if (prepared === n) { clearTimeout(prepTimer); release(); } };
    members.forEach((spec, k) => {
      let settled = false, resp = null, readied = false, body = null, req, sync = 'barrier';
      const markReady = () => { if (!readied) { readied = true; ready(); } };
      const finish = (r) => {
        if (settled) return;
        settled = true;
        markReady();
        r.sid = spec.sid;
        r.sync = sync;
        results[k] = r;
        if (--left === 0) resolveAll(results);
      };
      const answered = () => ({ status: resp.status, body: Buffer.concat(resp.chunks).subarray(0, BODY_CAP).toString('utf8'), body_bytes: resp.n, truncated: resp.n > BODY_CAP, error: null });
      const fail = (e) => finish(resp !== null ? answered() : { status: null, body: '', body_bytes: 0, truncated: false, error: String((e && (e.code || e.message)) || e) });
      const onConnect = () => req.on('socket', (sk) => { if (sk.connecting) sk.once('connect', markReady); else markReady(); });
      try {
        body = bodyOf(spec);
        sync = body && body.length > 0 ? 'last_byte' : 'barrier';
        const headers = Object.assign({}, spec.headers);
        if (body) headers['content-length'] = String(body.length);
        const c = conn(spec);
        req = c.mod.request(Object.assign({}, c.opts, { method: spec.method, path: spec.target, headers, timeout, agent: false }), (res) => {
          resp = { status: res.statusCode, chunks: [], n: 0 };
          res.on('data', (c) => { if (resp.n < BODY_CAP) resp.chunks.push(c); resp.n += c.length; });
          res.on('end', () => finish(answered()));
          res.on('error', fail);
        });
      } catch (e) { return fail(e); }
      req.on('timeout', () => { req.destroy(); finish({ status: null, body: '', body_bytes: 0, truncated: false, error: 'TIMEOUT' }); });
      req.on('error', fail);
      if (sync === 'last_byte') {
        const last = body.subarray(body.length - 1);
        gates.push(() => { if (!settled) req.end(last); });
        req.flushHeaders();
        if (body.length > 1) req.write(body.subarray(0, body.length - 1), () => markReady());
        else onConnect();
      } else {
        gates.push(() => { if (!settled) req.end(); });
        onConnect();
      }
    });
  });
}

// Stage 9c: a declared webhook delivery is signed here, at send time, over the final body bytes (timestamps must be current). The keys
// come from the plan (the declared TEST secrets and CDAS's published foreign secret); no signature or secret is ever printed.
function signed(spec, sigTs) {
  const g = spec.sign, k = (plan.webhook_keys || [])[g.key];
  if (!k) return spec;
  const body = bodyOf(spec) || Buffer.alloc(0);
  const now = Math.floor(Date.now() / 1000);
  let ts = g.ts === 'stale' ? now - k.skew_s : g.ts === 'future' ? now + k.skew_s : now;
  if (g.ts === 'reuse' && sigTs[g.id] !== undefined) ts = sigTs[g.id];
  sigTs[g.id] = ts;
  const content = g.signed_body !== undefined ? Buffer.from(g.signed_body) : body;
  const pre = k.signed === 'body' ? '' : k.signed === 'ts.body' ? ts + '.' : g.id + '.' + ts + '.';
  const key = Buffer.from(g.mutate === 'wrong_secret' ? plan.webhook_foreign_b64 : k.key_b64, 'base64');
  let mac = crypto.createHmac('sha256', key).update(Buffer.concat([Buffer.from(pre), content])).digest(k.encoding);
  // The FIRST character carries only data bits in hex and base64 (a base64 last character can carry padding bits a decoder ignores).
  if (g.mutate === 'flip') mac = (k.encoding === 'hex' ? (mac[0] === '0' ? '1' : '0') : (mac[0] === 'A' ? 'B' : 'A')) + mac.slice(1);
  const sendTs = g.mutate === 'modify_ts' ? ts + 1 : ts;
  const h = Object.assign({}, spec.headers);
  if (g.mutate !== 'omit') h[k.signature] = k.format === 'stripe' ? 't=' + sendTs + ',v1=' + mac : k.prefix + mac;
  if (k.timestamp) h[k.timestamp] = String(sendTs);
  if (k.id) h[k.id] = g.mutate === 'modify_id' ? g.id + '-x' : g.id;
  return Object.assign({}, spec, { headers: h });
}

// Stage 9c TRANSPORT: what the response said about the channel. Set-Cookie: name and attributes only (never the value);
// Location: its scheme only; Strict-Transport-Security: the header text (at most 300 characters).
function transportObs(r) {
  const h = r.resp_h || {};
  const cookies = (r.set_cookie || []).map((line) => {
    const parts = String(line).split(';').map((x) => x.trim());
    const name = parts[0].split('=')[0].trim();
    const attrs = parts.slice(1).map((a) => { const i = a.indexOf('='); return [(i < 0 ? a : a.slice(0, i)).trim().toLowerCase(), i < 0 ? null : a.slice(i + 1).trim()]; });
    const ss = attrs.find((a) => a[0] === 'samesite');
    return { name: name.slice(0, 64), secure: attrs.some((a) => a[0] === 'secure'), http_only: attrs.some((a) => a[0] === 'httponly'), same_site: ss ? String(ss[1] || '').slice(0, 16) : null };
  });
  const lc = h.location === undefined ? null : String(h.location).toLowerCase();
  const loc = lc === null ? null : lc.startsWith('https://') ? 'https' : lc.startsWith('http://') ? 'http' : 'relative';
  return { hsts: h.hsts === undefined ? null : String(h.hsts).slice(0, 300), location: loc, cookies };
}

// Stage 16b item 2 (observe_headers): every response header's name and value, Set-Cookie excluded (cookies keep names and
// attributes only, never values, via transportObs above). Capped at 50 headers / 300 characters each, sorted by name for determinism.
function headersObs(raw) {
  const names = Object.keys(raw || {}).filter((n) => n !== 'set-cookie').sort();
  return names.slice(0, 50).map((n) => ({ name: n, value: String(Array.isArray(raw[n]) ? raw[n].join(', ') : raw[n]).slice(0, 300) }));
}

// Declared dependencies are served by CDAS-owned stubs on loopback; the case decides how each misbehaves.
function stubs(modes) {
  return (plan.dependencies || []).map((d) => {
    const mode = (modes && modes[d.id]) || 'ok';
    const sockets = new Set();
    // Stage 9c: a TLS dependency is served over HTTPS with the CDAS test leaf the step names (default: valid).
    const leaf = (m) => ({ cert: plan.tls_leaves[m].cert, key: plan.tls_leaves[m].key });
    const handler = (req, res) => {
      x.hits++;
      req.resume();
      // Stage 9d crash point: the target is killed the moment it calls the armed dependency (before the stub answers).
      if (armed !== null && armed.dep === d.id && !armed.fired) { armed.fired = true; killTarget(armed.st); req.socket.destroy(); return; }
      if (mode === 'hang') return;
      if (mode === 'reset') { req.socket.destroy(); return; }
      if (mode === 'status_503') { res.writeHead(503, { 'content-type': 'text/plain' }); res.end('unavailable'); return; }
      // Stage 9d step 6: Dependency corruption modes (D6)
      if (mode === 'invalid_json') {
        res.writeHead(d.ok_status, { 'content-type': 'application/json' });
        res.end('{"cdas_corrupt": true, malformed_json_bytes_without_closing');
        return;
      }
      if (mode === 'truncated') {
        const full = JSON.stringify(d.ok_body === undefined ? { ok: true, data: 'cdas_test_payload' } : d.ok_body);
        res.writeHead(d.ok_status, { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(full)) });
        res.write(full.slice(0, Math.max(1, Math.floor(full.length / 2))));
        req.socket.destroy();
        return;
      }
      if (mode === 'protocol_drop') {
        req.socket.write('HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\n');
        req.socket.destroy();
        return;
      }
      if (mode === 'corrupt_headers') {
        req.socket.write('HTTP/1.1 200 OK\\r\\nCORRUPT_HEADER_WITHOUT_COLON_OR_VALID_SYNTAX\\r\\n\\r\\n');
        req.socket.end('corrupt headers payload');
        return;
      }
      res.writeHead(d.ok_status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(d.ok_body === undefined ? {} : d.ok_body));
    };
    const srv = d.tls ? https.createServer(leaf('valid'), handler) : http.createServer(handler);
    const x = { d, srv, sockets, hits: 0, tls_mode: 'valid', leaf };
    srv.on(d.tls ? 'secureConnection' : 'connection', (k) => { sockets.add(k); k.on('close', () => sockets.delete(k)); });
    return x;
  });
}
// Stage 9c: before a step that names TLS stub modes, every open connection is closed (no reuse of an earlier handshake) and the
// stub presents the named leaf; returns the request counts to diff after the step.
function setTls(list, modes) {
  for (const x of list) {
    if (!x.d.tls) continue;
    const m = (modes && modes[x.d.id]) || 'valid';
    for (const k of x.sockets) k.destroy();
    if (m !== x.tls_mode) { x.srv.setSecureContext(x.leaf(m)); x.tls_mode = m; }
  }
  return list.map((x) => x.hits);
}
async function listenStubs(list) {
  for (const x of list) {
    const ok = await new Promise((r) => { x.srv.once('error', () => r(false)); x.srv.listen(x.d.port, '127.0.0.1', () => r(true)); });
    if (!ok) return 'dependency stub ' + x.d.id + ' could not listen on 127.0.0.1:' + x.d.port;
  }
  return null;
}
async function closeStubs(list) {
  for (const x of list) {
    for (const k of x.sockets) k.destroy();
    await new Promise((r) => { try { x.srv.close(() => r()); } catch (e) {  r(); } });
  }
}

// Known reset state: the only writable place is the /tmp tmpfs, so every target starts from an empty one.
function reset() {
  let left = 0;
  try {
    for (const n of fs.readdirSync('/tmp')) {
      try { fs.rmSync('/tmp/' + n, { recursive: true, force: true }); } catch (e) { /* counted below */ }
    }
    left = fs.readdirSync('/tmp').length;
  } catch (e) {  left = -1; }
  return left;
}

// Stage 9d exit evidence. The oom_kill counter of the container's cgroup v2 (memory.events) covers every process in the container
// (driver and target), so a delta is recorded as such; an unreadable counter is recorded with the reason, never as zero.
function oomKills() {
  try {
    const m = /^oom_kill (\\d+)$/m.exec(fs.readFileSync('/sys/fs/cgroup/memory.events', 'utf8'));
    return m ? Number(m[1]) : 'UNAVAILABLE: memory.events has no oom_kill line';
  } catch (e) { return 'UNAVAILABLE: ' + String(e && (e.code || e.message) || e); }
}
function exitEvidence(st, sid, phase) {
  const now = oomKills();
  const delta = typeof now === 'number' && typeof st.oom0 === 'number' ? now - st.oom0 : null;
  return {
    observed_at: sid, phase, exit_code: st.code, signal: st.signal, killed_by_cdas: st.killed_by_cdas,
    uptime_ms: (st.t1 === null ? Date.now() : st.t1) - st.t0, stderr_tail: st.err.slice(-1000), stderr_bytes: st.err_n,
    stderr_markers: (st.carry ? st.marks.concat(FATAL_MARK.test(st.carry) && st.marks.length < 8 ? [st.carry.slice(0, 200)] : []) : st.marks),
    oom_kill_delta: delta, oom_source: delta !== null ? 'cgroup_v2:/sys/fs/cgroup/memory.events (whole container)' : (typeof st.oom0 === 'number' ? now : st.oom0),
  };
}
// Records the exit of this target instance once (phase: when the driver saw it). A CDAS stop at the end of a group is never recorded.
function noteExit(res, st, sid, phase) {
  if (!st.exited || st.reported) return null;
  st.reported = true;
  const e = exitEvidence(st, sid, phase);
  res.exits.push(e);
  return e;
}
async function waitExit(st, ms) { for (let i = 0; i < ms / 25 && !st.exited; i++) await sleep(25); }
// Runtime fatal-error lines are kept wherever they occur in stderr (a native stack dump can push them out of the tail). Fixed CDAS list.
const FATAL_MARK = /FATAL ERROR|JavaScript heap out of memory|Reached heap limit|Maximum call stack size exceeded|Segmentation fault|\\[UnhandledPromiseRejection|^\\s*(?:Uncaught )?[A-Za-z]*Error\\b/;
function markLine(st, l) { if (st.marks.length < 8 && FATAL_MARK.test(l)) st.marks.push(l.slice(0, 200)); }
function killTarget(st) {
  if (st.exited) return;
  st.killed_by_cdas = true;
  try { st.child.kill('SIGKILL'); } catch (e) { /* already gone */ }
}
// The armed kill_on_dep_hit crash point of the current step (null when none).
let armed = null;
// Stage 9d CRASH: readiness polls while a judged request is in flight. Sequential (one poll at a time), ${CRASH_DURING_INTERVAL_MS} ms apart, at most
// ${CRASH_DURING_MAX_POLLS}; evidence only (an unanswered poll is reported, never turned into a liveness failure here). Returns the stop function.
function during(st) {
  const p = { polls: 0, answered: 0, unanswered: 0, max_ms: 0, target_exited: false };
  let stopped = false;
  const loop = (async () => {
    while (!stopped && p.polls < ${CRASH_DURING_MAX_POLLS}) {
      const t = Date.now();
      const r = await request({ method: 'GET', target: T.ready_path, headers: {}, body: null }, T.request_timeout_ms);
      p.polls++;
      p.max_ms = Math.max(p.max_ms, Date.now() - t);
      if (r.status !== null) p.answered++; else p.unanswered++;
      if (!stopped) await sleep(${CRASH_DURING_INTERVAL_MS});
    }
  })();
  return async () => { stopped = true; await loop; p.target_exited = st.exited; return p; };
}

function start(extra) {
  const st = { child: null, exited: false, log: '', err: '', err_n: 0, t0: Date.now(), t1: null, code: null, signal: null, killed_by_cdas: false, reported: false, oom0: oomKills(), carry: '', marks: [], ready_status: null };
  const env = { PATH: process.env.PATH || '', HOME: '/tmp', TMPDIR: '/tmp', PORT: String(T.port), HOST: '127.0.0.1' };
  for (const d of plan.dependencies || []) env[d.env] = (d.tls ? 'https' : 'http') + '://127.0.0.1:' + d.port;
  // Stage 9c: the CDAS test CA (published, never trusted outside the sandbox) is trusted by a Node target for TLS dependencies.
  if (plan.tls_ca_path) env.NODE_EXTRA_CA_CERTS = '/work/' + plan.tls_ca_path;
  // Stage 9b: a declared TTL variable for this group only (CDAS validated the name: never PATH/HOME/TMPDIR/PORT/HOST/NODE_* or a dependency's).
  for (const k of Object.keys(extra || {})) if (!Object.prototype.hasOwnProperty.call(env, k)) env[k] = String(extra[k]);
  // An ASP.NET target listens where ASPNETCORE_URLS says (PORT is a Node convention); ICU is not in the image, so globalization is invariant.
  // The cdas_build image may hold a newer runtime than the app targets (SDK 10 builds net8.0): roll forward to the newest one installed.
  if (T.argv[0] === 'dotnet') Object.assign(env, { ASPNETCORE_URLS: 'http://127.0.0.1:' + T.port, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_NOLOGO: '1', DOTNET_gcServer: '0', DOTNET_ROLL_FORWARD: 'Major' });
  // node runs as this same binary; dotnet and python3 are found on the image PATH; './<binary>' is relative to /work.
  const exe = T.argv[0] === 'node' ? process.execPath : T.argv[0];
  // CHECK before starting: Node says ENOENT for a missing program AND a missing working folder, so test both and say which.
  let child;
  try {
    if (!fs.existsSync('/work')) throw new Error('the working folder /work does not exist inside the container (the project was not mounted)');
    child = cp.spawn(exe, T.argv.slice(1), { cwd: '/work', env, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    st.exited = true;
    st.log += 'spawn error: could not start ' + String(exe) + ': ' + e.message;
    return st;
  }
  st.child = child;
  const add = (b) => { if (st.log.length < 2000) st.log += b.toString('utf8').slice(0, 2000 - st.log.length); };
  child.stdout.on('data', add);
  child.stderr.on('data', (b) => {
    add(b);
    st.err_n += b.length;
    const t = b.toString('utf8');
    st.err = (st.err + t).slice(-1000);
    const lines = (st.carry + t).split('\\n');
    st.carry = lines.pop().slice(-4096);
    for (const l of lines) markLine(st, l);
  });
  child.on('exit', (code, signal) => { st.exited = true; st.code = code; st.signal = signal; st.t1 = Date.now(); });
  child.on('error', (e) => {
    st.exited = true;
    const why = e.code === 'ENOENT'
      ? (fs.existsSync('/work') ? 'the program ' + String(exe) + ' was not found on PATH (' + String(env.PATH).slice(0, 300) + '); install it in the image or fix the start command' : 'the working folder /work is missing')
      : e.message;
    st.log += 'spawn error: ' + why;
  });
  return st;
}

async function ready(st) {
  const deadline = Date.now() + T.startup_timeout_ms;
  while (Date.now() < deadline) {
    if (st.exited) return false;
    const r = await request({ method: 'GET', target: T.ready_path, headers: {}, body: null }, 1000);
    // the status this instance answered when it became ready: the healthy reference an explicit unhealthy re-check is compared with
    if (r.status !== null) { st.ready_status = r.status; return true; }
    await sleep(100);
  }
  return false;
}

async function stop(st) {
  if (!st || st.exited) return;
  killTarget(st);
  await waitExit(st, 2000);
}

// Stage 9d step 5: the explicit delayed-exit observation window (bounded by ${CRASH_EXIT_WATCH_MAX_MS} ms). Every exit in it is the target's own
// (CDAS kills nothing while watching). before_window: the target had already exited when the window began.
async function watchExit(st, ms) {
  const w = Math.min(Math.max(0, Math.floor(ms)), ${CRASH_EXIT_WATCH_MAX_MS});
  const t = Date.now(), before = st.exited;
  while (Date.now() - t < w && !st.exited) await sleep(25);
  return { window_ms: w, exited: st.exited, before_window: before, after_ms: st.exited ? Math.max(0, (st.t1 === null ? Date.now() : st.t1) - t) : null };
}
// Stage 9d step 6: file corruption helper (empty, truncated, invalid, deleted)
function corruptFile(targetPath, variant) {
  try {
    if (!fs.existsSync(targetPath)) return { path: targetPath, variant, success: false, error: 'FILE_NOT_FOUND' };
    const stat = fs.statSync(targetPath);
    if (!stat.isFile()) return { path: targetPath, variant, success: false, error: 'NOT_A_REGULAR_FILE' };
    if (variant === 'empty') {
      fs.writeFileSync(targetPath, Buffer.alloc(0));
    } else if (variant === 'truncated') {
      const orig = fs.readFileSync(targetPath);
      fs.writeFileSync(targetPath, orig.subarray(0, Math.max(1, Math.floor(orig.length / 2))));
    } else if (variant === 'invalid') {
      fs.writeFileSync(targetPath, Buffer.from([0xff, 0xfe, 0x00, 0xba, 0xad, 0xde, 0xad, 0xbe, 0xef]));
    } else if (variant === 'deleted') {
      fs.unlinkSync(targetPath);
    }
    return { path: targetPath, variant, success: true, error: null };
  } catch (e) {
    return { path: targetPath, variant, success: false, error: String(e && (e.code || e.message) || e) };
  }
}
function corruptScope(declaredFiles, fallbackTmp, variant) {
  const targets = [];
  if (Array.isArray(declaredFiles) && declaredFiles.length > 0) {
    for (const f of declaredFiles) targets.push(f.startsWith('/') ? f : '/work/' + f);
  } else if (fallbackTmp) {
    try {
      for (const n of fs.readdirSync('/tmp')) {
        const p = '/tmp/' + n;
        try { if (fs.statSync(p).isFile()) targets.push(p); } catch (e) { /* skip */ }
      }
    } catch (e) { /* /tmp unreadable */ }
  }
  const results = targets.map((t) => corruptFile(t, variant));
  return { targets, results };
}

// Stage 9d: restart after a crash point, timing readiness (the restarted target keeps /tmp: recovery is what is tested). Step 5: whether
// the restarted process exited on its own before readiness (its exit evidence is recorded), and an optional exit watch once ready.
async function restart(g, res, sid, watchMs) {
  const t = Date.now();
  const st = start(g.env);
  res.restarts++;
  const ok = await ready(st);
  const rec = { ready: ok, ready_ms: Date.now() - t, exited: st.exited };
  if (st.exited) noteExit(res, st, sid, 'restart');
  if (ok && typeof watchMs === 'number' && watchMs > 0) {
    rec.watch = await watchExit(st, watchMs);
    noteExit(res, st, sid, 'exit_watch');
  }
  return { st, rec };
}


async function main() {
  const out = { groups: [] };
  const perGroupMs = plan.budgets && plan.budgets.per_group_ms;
  for (const g of plan.groups) {
    const groupStart = Date.now();
    const res = { id: g.id, started: false, start_log: '', restarts: 0, steps: [], reset_ok: false, exits: [] };
    res.reset_ok = reset() === 0;
    if (!res.reset_ok) { res.start_log = 'could not reset /tmp to a known empty state'; out.groups.push(res); process.stdout.write('${RESULT_MARKER_GROUP}' + JSON.stringify(res) + '\\n'); continue; }
    const deps = stubs(g.deps);
    const depErr = await listenStubs(deps);
    if (depErr !== null) { res.start_log = depErr; await closeStubs(deps); out.groups.push(res); process.stdout.write('${RESULT_MARKER_GROUP}' + JSON.stringify(res) + '\\n'); continue; }
    // g.deps is an object { <dependency id>: <mode> }, present only on DEPENDENCY case groups; a group is failing-dependency
    // only when some declared dependency is in a non-'ok' mode.
    const depFailing = g.deps !== null && typeof g.deps === 'object' && Object.values(g.deps).some((m) => m !== 'ok');
    let st = start(g.env);
    res.started = await ready(st);
    if (!res.started) { res.start_log = st.log; await stop(st); await closeStubs(deps); out.groups.push(res); process.stdout.write('${RESULT_MARKER_GROUP}' + JSON.stringify(res) + '\\n'); continue; }
    const caps = {}, sigTs = {};
    for (const s0 of g.steps) {
      if (perGroupMs && (Date.now() - groupStart >= perGroupMs)) {
        res.budget_exhausted = 'per_group_ms (' + perGroupMs + ' ms)';
        break;
      }
      const reqTimeout = perGroupMs ? Math.max(10, Math.min(T.request_timeout_ms, perGroupMs - (Date.now() - groupStart))) : T.request_timeout_ms;
      if (s0.par !== undefined) {
        const subs = s0.par.map((m) => substitute(m, caps)).map((x) => (x.spec.sign ? { spec: signed(x.spec, sigTs), missing: x.missing } : x));
        const miss = subs.find((x) => x.missing !== null);
        const none = (x, error, exited) => ({ sid: x.spec.sid, status: null, body: '', body_bytes: 0, truncated: false, error, target_exited: exited, sync: null });
        if (miss !== undefined) { for (const x of subs) res.steps.push(none(x, 'CAPTURE_MISSING:' + miss.missing, st.exited)); continue; }
        if (st.exited) {
          noteExit(res, st, s0.sid, 'before_step');
          st = start(g.env);
          res.restarts++;
          if (!(await ready(st))) { for (const x of subs) res.steps.push(none(x, 'TARGET_NOT_RESTARTED', true)); continue; }
        }
        const rs = await parallel(subs.map((x) => x.spec), reqTimeout);
        if (rs.some((r) => r.error !== null || r.status >= 500)) await sleep(40);
        for (const r of rs) { r.target_exited = st.exited; res.steps.push(r); }
        noteExit(res, st, s0.sid, 'after_step');
        continue;
      }
      // Stage 9d crash point between steps: SIGKILL by CDAS, optionally corrupt files, then restart.
      if (s0.kill === true) {
        const r = { sid: s0.sid, status: null, body: '', body_bytes: 0, truncated: false, error: null, target_exited: true, kill: { fired: false, reason: null }, restart: null, corruption: null };
        if (st.exited) { noteExit(res, st, s0.sid, 'before_step'); r.kill.reason = 'TARGET_ALREADY_EXITED'; }
        else { killTarget(st); await waitExit(st, 2000); r.kill.fired = st.exited; if (!st.exited) r.kill.reason = 'TARGET_DID_NOT_EXIT_AFTER_SIGKILL'; noteExit(res, st, s0.sid, 'kill_step'); }
        if (!st.exited) { r.error = 'KILL_FAILED'; res.steps.push(r); continue; }
        // Stage 9d step 6: if corruption is requested across the crash boundary, corrupt the target state files before restart
        if (s0.corrupt !== undefined && typeof s0.corrupt === 'object') {
          r.corruption = corruptScope(s0.corrupt.files, s0.corrupt.fallback_tmp === true, s0.corrupt.variant);
        }
        const x = await restart(g, res, s0.sid, s0.exit_watch_ms);
        st = x.st;
        r.restart = x.rec;
        if (!x.rec.ready) r.error = 'TARGET_NOT_RESTARTED';
        res.steps.push(r);
        continue;
      }
      // Stage 9d step 6: standalone file corruption step (e.g. at startup or without a kill)
      if (s0.corrupt !== undefined && typeof s0.corrupt === 'object' && s0.kill !== true) {
        const cRes = corruptScope(s0.corrupt.files, s0.corrupt.fallback_tmp === true, s0.corrupt.variant);
        const r = { sid: s0.sid, status: null, body: '', body_bytes: 0, truncated: false, error: null, target_exited: st.exited, corruption: cRes };
        res.steps.push(r);
        continue;
      }

      const sub = substitute(s0, caps);
      const s = sub.spec;
      if (sub.missing !== null) { res.steps.push({ sid: s.sid, status: null, body: '', body_bytes: 0, truncated: false, error: 'CAPTURE_MISSING:' + sub.missing, target_exited: st.exited }); continue; }
      if (st.exited) {
        noteExit(res, st, s.sid, 'before_step');
        st = start(g.env);
        res.restarts++;
        if (!(await ready(st))) { res.steps.push({ sid: s.sid, status: null, body: '', body_bytes: 0, truncated: false, error: 'TARGET_NOT_RESTARTED', target_exited: true }); continue; }
      }
      // Stage 9b: a declared wait before this step (artifact expiry after a declared short TTL).
      if (typeof s.delay_ms === 'number' && s.delay_ms > 0) await sleep(Math.min(s.delay_ms, 60000));
      const before = s.tls_stub ? setTls(deps, s.tls_stub) : null;
      if (typeof s.kill_on_dep_hit === 'string') armed = { dep: s.kill_on_dep_hit, st, fired: false };
      // Stage 9c: signed after any wait, so the timestamp is the send time.
      const stopDuring = s.probe_during === true ? during(st) : null;
      const r = await request(s.sign ? signed(s, sigTs) : s, reqTimeout);
      if (stopDuring !== null) r.during = await stopDuring();
      if (armed !== null) {
        // Stage 9d: fired = the target called the armed dependency and CDAS killed it there; not fired = the crash point was never reached.
        const fired = armed.fired;
        armed = null;
        if (fired) await waitExit(st, 2000);
        r.dep_kill = { dep: s.kill_on_dep_hit, fired, exited: fired && st.exited, restart: null };
        if (r.dep_kill.exited) {
          noteExit(res, st, s.sid, 'dep_hit');
          const x = await restart(g, res, s.sid, s.exit_watch_ms);
          st = x.st;
          r.dep_kill.restart = x.rec;
        }
      }
      if (before !== null) { r.stub_hits = {}; deps.forEach((x, i) => { if (x.d.tls) r.stub_hits[x.d.id] = x.hits - before[i]; }); }
      if (s.observe_transport && r.status !== null) r.transport = transportObs(r);
      // Give a dying target 40 ms to exit (a later exit is not observed): after an error or a 5xx, and in a failing-dependency
      // group after any answer, since a declared degraded status may be any code.
      if (r.dep_kill === undefined && (r.error !== null || r.status >= 500 || depFailing)) await sleep(40);
      r.sid = s.sid;
      // a target CDAS killed at its dependency call exited (killed_by_cdas in the exit evidence), even though a restarted one now runs
      r.target_exited = r.dep_kill !== undefined && r.dep_kill.exited ? true : st.exited;
      if (r.dep_kill === undefined || !r.dep_kill.exited) noteExit(res, st, s.sid, 'after_step');
      // Stage 9d step 5: the explicit delayed-exit window after the response (a fired dependency kill watches its restart instead).
      if (typeof s.exit_watch_ms === 'number' && s.exit_watch_ms > 0 && (r.dep_kill === undefined || !r.dep_kill.exited)) {
        r.exit_watch = await watchExit(st, s.exit_watch_ms);
        noteExit(res, st, s.sid, 'exit_watch');
      }
      capture(s, r, caps);
      delete r.set_cookie;
      delete r.resp_h;
      if (s.liveness) {
        // Stage 9d: readiness latency is recorded as a signal only; it never establishes a liveness failure by itself (R4).
        const t = Date.now();
        // Stage 9d readiness reconciliation: the re-check's own status, whether the process had exited on its own by then (an
        // independently confirmed exit) and the instance's startup readiness status; an unanswered re-check alone is never a liveness verdict.
        const lr = await request({ method: 'GET', target: T.ready_path, headers: {}, body: null }, reqTimeout);
        r.live_after = !st.exited && lr.status !== null;
        r.live_ms = Date.now() - t;
        r.live_status = st.exited ? null : lr.status;
        r.live_exited = st.exited && !st.killed_by_cdas;
        r.ready_status = typeof st.ready_status === 'number' ? st.ready_status : null;
        noteExit(res, st, s.sid, 'liveness_check');
      }
      // Stage 9d crash loop: only when the target exited and CDAS did not kill it, restart and re-send the same request, at most
      // min(repeat_on_exit, ${CRASH_REPEAT_LIMIT}) times; stops at the first send without an exit, at the limit, or when a restart is not ready.
      if (typeof s.repeat_on_exit === 'number' && s.repeat_on_exit > 0) {
        const limit = Math.min(Math.floor(s.repeat_on_exit), ${CRASH_REPEAT_LIMIT});
        const own = () => st.exited && !st.killed_by_cdas;
        const rep = { limit, attempts: 1, exits: own() ? 1 : 0, stopped: own() ? null : 'NO_EXIT', restarts: [] };
        while (rep.stopped === null) {
          if (rep.attempts - 1 >= limit) { rep.stopped = 'LIMIT'; break; }
          const x = await restart(g, res, s.sid, 0);
          st = x.st;
          rep.restarts.push(x.rec);
          if (!x.rec.ready) { rep.stopped = 'TARGET_NOT_RESTARTED'; await stop(st); break; }
          const r2 = await request(s.sign ? signed(s, sigTs) : s, reqTimeout);
          rep.attempts++;
          if (r2.error !== null || r2.status >= 500) await sleep(40);
          if (own()) { rep.exits++; noteExit(res, st, s.sid, 'repeat_step'); } else rep.stopped = 'NO_EXIT';
        }
        r.repeat = rep;
      }
      res.steps.push(r);
    }
    // Stage 16a: hold the started target for CDAS companion scanners (they share this container's loopback only). The ready file
    // tells CDAS the target is up; CDAS writes the release file when its companions are done, or the hold ends at max_ms.
    // A target that exits during the hold (a scanner request crashed it) is recorded as exit evidence and restarted, at most
    // HOLD_MAX_RESTARTS times, so the scan goes on; CDAS reports every such exit as a crash finding.
    if (g.hold) {
      const h = { released: false, target_exited: st.exited, restarts: 0, restart_failed: false };
      if (!st.exited) {
        fs.writeFileSync('/tmp/${HOLD_READY}', String(T.port));
        const until = g.hold.max_ms == null ? Infinity : Date.now() + g.hold.max_ms;
        while (Date.now() < until && !fs.existsSync('/tmp/${HOLD_RELEASE}')) {
          if (st.exited) {
            noteExit(res, st, 'hold', 'restart');
            h.target_exited = true;
            if (h.restarts >= ${HOLD_MAX_RESTARTS}) break;
            st = start(g.env);
            h.restarts++;
            if (!(await ready(st))) { noteExit(res, st, 'hold', 'restart'); h.restart_failed = true; break; }
          }
          await sleep(250);
        }
        h.released = fs.existsSync('/tmp/${HOLD_RELEASE}');
      }
      res.hold = h;
    }
    await stop(st);
    await closeStubs(deps);
    out.groups.push(res);
    process.stdout.write('${RESULT_MARKER_GROUP}' + JSON.stringify(res) + '\\n');
  }
  // Exit only after the write callback: process.exit() on a pipe can truncate a large stdout write.
  process.stdout.write('${RESULT_MARKER}' + JSON.stringify(out) + '\\n', () => process.exit(0));
}
main().catch((e) => { process.stdout.write('${RESULT_MARKER}' + JSON.stringify({ driver_error: String(e && e.message || e) }) + '\\n', () => process.exit(0)); });
`;

export interface DriverStepResult {
  sid: string;
  status: number | null;
  body: string;
  body_bytes: number;
  truncated: boolean;
  error: string | null;
  target_exited: boolean;
  /** Present only for steps with a readiness re-check (RESOURCE cases). */
  live_after?: boolean;
  /** Stage 9b: present only for members of a parallel step: how the member was released (null: it was never sent). */
  sync?: "last_byte" | "barrier" | null;
  /** Stage 9c TRANSPORT: requests each TLS dependency stub received during this step (only for steps that name TLS stub modes). */
  stub_hits?: Record<string, number>;
  /** Stage 9c TRANSPORT: response channel attributes (only for steps with observe_transport); never a cookie value. */
  transport?: TransportObservation;
  /** Stage 9d: duration of the readiness re-check (steps with liveness). A signal only; never a liveness verdict by itself. */
  live_ms?: number;
  /** Stage 9d: the readiness re-check's status (null: no answer, or the process had exited). Steps with liveness only. */
  live_status?: number | null;
  /** Stage 9d: the target process had exited on its own (not by CDAS) by the time of the readiness re-check: a confirmed exit. */
  live_exited?: boolean;
  /** Stage 9d: the status this target instance answered at its startup readiness poll (the reference for an explicit unhealthy re-check). */
  ready_status?: number | null;
  /** Stage 9d: a `kill` step (crash point between steps): whether CDAS's SIGKILL took effect, and the restart (keeps /tmp). */
  kill?: { fired: boolean; reason: string | null };
  restart?: RestartRecord | null;
  /** Stage 9d: a `kill_on_dep_hit` step: fired = the target called the dependency and CDAS killed it there (else the point was not reached). */
  dep_kill?: { dep: string; fired: boolean; exited: boolean; restart: RestartRecord | null };
  /** Stage 9d CRASH: readiness polls made while the request was in flight (steps with probe_during). Evidence; never a liveness verdict by itself. */
  during?: DuringPolls;
  /** Stage 9d CRASH crash loop (steps with repeat_on_exit): sends of the same request (the first included) and exits not caused by CDAS. */
  repeat?: RepeatRecord;
  /** Stage 9d step 5: the explicit delayed-exit window after this step's response (steps with exit_watch_ms and no fired dependency kill). */
  exit_watch?: ExitWatch;
  /** Stage 9d step 6: file corruption applied at this step (corrupted targets and results). */
  corruption?: FileCorruptionExecutionResult | null;
  /**
   * Stage 16b item 2 (observe_headers): response header names and values, capped at 50 headers / 300 characters each and
   * sorted by name for determinism (only for steps with `observe_headers`). `Set-Cookie` is excluded here: cookies keep
   * names and attributes only, never values, via `transport.cookies` (same rule as TRANSPORT today).
   */
  headers?: { name: string; value: string }[];
}
export interface FileCorruptionResult {
  path: string;
  variant: "empty" | "truncated" | "invalid" | "deleted";
  success: boolean;
  error: string | null;
}
export interface FileCorruptionExecutionResult {
  targets: string[];
  results: FileCorruptionResult[];
}
/** Stage 9d step 5: an explicit delayed-exit observation window: its length, whether the target exited in it (or before it) and when. */
export interface ExitWatch { window_ms: number; exited: boolean; before_window: boolean; after_ms: number | null }

/** `exited`: the restarted process exited on its own before readiness; `watch`: the exit window once ready (step 5 crash points only). */
export interface RestartRecord { ready: boolean; ready_ms: number; exited?: boolean; watch?: ExitWatch }
export interface DuringPolls { polls: number; answered: number; unanswered: number; max_ms: number; target_exited: boolean }
export interface RepeatRecord { limit: number; attempts: number; exits: number; stopped: "NO_EXIT" | "LIMIT" | "TARGET_NOT_RESTARTED"; restarts: RestartRecord[] }
/**
 * Stage 9d observed exit of one target instance (`cdas.crash_evidence.v1` input). Evidence only: it carries no cause and no verdict.
 * `phase` says when the driver saw it; `oom_kill_delta` is the container cgroup counter delta (null with `oom_source` naming why).
 */
export interface ExitEvidence {
  observed_at: string;
  phase: "before_step" | "after_step" | "kill_step" | "dep_hit" | "liveness_check" | "repeat_step" | "restart" | "exit_watch";
  exit_code: number | null;
  signal: string | null;
  killed_by_cdas: boolean;
  uptime_ms: number;
  stderr_tail: string;
  stderr_bytes: number;
  /** Runtime fatal-error lines (fixed CDAS pattern list) from anywhere in stderr, at most 8 of 200 characters each. */
  stderr_markers: string[];
  oom_kill_delta: number | null;
  oom_source: string;
}
export interface TransportObservation {
  hsts: string | null;
  location: "https" | "http" | "relative" | null;
  cookies: { name: string; secure: boolean; http_only: boolean; same_site: string | null }[];
}
export interface DriverGroupResult {
  id: string;
  started: boolean;
  start_log: string;
  restarts: number;
  reset_ok: boolean;
  steps: DriverStepResult[];
  exits?: ExitEvidence[];
  budget_exhausted?: string;
  /** Stage 16a: present when the group held its target for companion scanners. */
  hold?: { released: boolean; target_exited: boolean; restarts: number; restart_failed: boolean };
}
export type DriverOutput = { groups: DriverGroupResult[]; partial?: boolean } | { driver_error: string };

export function parseDriverOutput(stdout: string): DriverOutput | null {
  const line = stdout.split(/\r?\n/).reverse().find((l) => l.startsWith(RESULT_MARKER));
  if (line !== undefined) {
    try {
      return JSON.parse(line.slice(RESULT_MARKER.length)) as DriverOutput;
    } catch (e) { logSwallowed("driver.parse_driver_output_failed", e, {}, "INFO");
      // Fall through to checking group markers
    }
  }
  const groupLines = stdout.split(/\r?\n/).filter((l) => l.startsWith(RESULT_MARKER_GROUP));
  if (groupLines.length > 0) {
    const groups: DriverGroupResult[] = [];
    for (const gl of groupLines) {
      try {
        groups.push(JSON.parse(gl.slice(RESULT_MARKER_GROUP.length)) as DriverGroupResult);
      } catch (e) { logSwallowed("driver.parse_driver_output_failed_2", e, {}, "INFO");
        // ignore unparseable line
      }
    }
    if (groups.length > 0) {
      return { groups, partial: true };
    }
  }
  return null;
}
