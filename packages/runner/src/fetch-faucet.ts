import { execFile } from "node:child_process";
import { withDockerAction } from "./docker-queue.js";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { dockerActionIdleVerifier, dockerExec, type DockerCli } from "./docker.js";
import type { D6RegistryFetcher } from "./env-d6-lock.js";
import { NODE_IMAGES } from "./node-images.js";
import { checkSpawnInputs, describeSpawnFailure, logSwallowed } from "@cdas/core";

/**
 * Stage 10.9 "faucet": the only moment the network is open. Order of events, always:
 *   1. create a Docker --internal network (no route out);
 *   2. start one allowlisting proxy attached to that network and to the default bridge (its only route out);
 *   3. start one fetch container on the internal network only; its single way out is HTTPS_PROXY=the proxy;
 *   4. run the fetches, then remove the fetch container, the proxy and the network and VERIFY nothing labelled cdas.faucet is left.
 * No container that runs reviewed code is ever created while any of this exists, and none is ever attached to this network.
 * The fetch container never sees source code or credential files: it mounts only the copied manifests, read-only.
 */

export const FAUCET_LABEL = "cdas.faucet=1";
export const REGISTRY_HOSTS = ["nuget.org", "api.nuget.org", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org"] as const;
/** Added only when a native fetch (vcpkg, Conan) runs; used inside the --internal fetch network only. */
export const CONAN_HOSTS = ["center2.conan.io"] as const;
export const VCPKG_HOSTS = [
  "github.com",
  "api.github.com",
  "codeload.github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "raw.githubusercontent.com",
  "github-releases.githubusercontent.com",
  "gitlab.com",
  "gitlab.freedesktop.org",
  "sourceforge.net",
  "downloads.sourceforge.net",
  "ftp.gnu.org",
  "ftpmirror.gnu.org",
  "sourceware.org",
  "www.mirrorservice.org",
  "cmake.org",
  "www.openssl.org",
  "openssl.org",
  "www.postgresql.org",
  "ftp.postgresql.org",
  "www.sqlite.org",
  "zlib.net"
] as const;
export const PROXY_PORT = 3128;
/** `byteCap` is the total for one download session (the proxy cuts the connection past it); `fileCap` is the most one single file may be (the host holds it as one base64 string). */
export const FAUCET_DEFAULTS = { timeoutMs: 30 * 60_000, byteCap: 10240 * 1024 * 1024, fileCap: 1945 * 1024 * 1024, memoryMb: 512, pids: 128 } as const;

/** The proxy. Plain JavaScript run by the approved Node image. HTTPS tunnels only; hostname allowlist only; no admin interface. */
export const PROXY_SCRIPT = String.raw`'use strict';
const net = require('net'), os = require('os'), dns = require('dns').promises, http = require('http');
const ALLOW = new Set((process.env.CDAS_ALLOW || '').split(',').filter(Boolean));
const CAP = Number(process.env.CDAS_BYTE_CAP || 0), LIFE = Number(process.env.CDAS_LIFETIME_MS || 0), CIDR = process.env.CDAS_LISTEN_CIDR || '';
const log = (o) => process.stdout.write(JSON.stringify(o) + '\n');
let total = 0;
const ipv4 = (s) => { const p = s.split('.').map(Number); return p.length === 4 && p.every((n) => n >= 0 && n <= 255) ? p : null; };
function inCidr(ip, cidr) { const [b, m] = cidr.split('/'); const a = ipv4(ip), c = ipv4(b); if (!a || !c) return false; const bits = Number(m); const x = ((a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]) >>> 0, y = ((c[0] << 24) | (c[1] << 16) | (c[2] << 8) | c[3]) >>> 0; const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0; return (x & mask) === (y & mask); }
function privateAddr(ip) {
  const v = ip.toLowerCase().replace(/^::ffff:/, '');
  const p = ipv4(v);
  if (p) return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] >= 224;
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe8') || v.startsWith('fe9') || v.startsWith('fea') || v.startsWith('feb');
}
const server = http.createServer((req, res) => { log({ ev: 'refused', why: 'plain-http', host: '' }); res.writeHead(405); res.end(); });
server.on('connect', async (req, client, head) => {
  const m = /^([^:\s]+):(\d+)$/.exec(req.url || '');
  const refuse = (why, host) => { log({ ev: 'refused', why, host: host || '' }); try { client.end('HTTP/1.1 403 Forbidden\r\n\r\n'); } catch (e) { } };
  if (!m) return refuse('bad-target', '');
  const host = m[1].toLowerCase(), port = Number(m[2]);
  if (port !== 443) return refuse('port-not-443', host);
  if (net.isIP(host) || host.includes('[') ) return refuse('ip-literal', host);
  if (host === 'host.docker.internal' || host === 'localhost' || host.endsWith('.internal') || host.endsWith('.local')) return refuse('local-name', host);
  if (!ALLOW.has(host)) return refuse('not-allowlisted', host);
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); } catch (e) { return refuse('dns-failed', host); }
  if (!addrs.length || addrs.some((a) => privateAddr(a.address))) return refuse('private-address', host);
  const up = net.connect(port, addrs[0].address);
  let bytes = 0;
  const count = (b) => { bytes += b.length; total += b.length; if (CAP && total > CAP) { log({ ev: 'cap', total }); client.destroy(); up.destroy(); } };
  up.on('connect', () => { log({ ev: 'allowed', host }); client.write('HTTP/1.1 200 Connection Established\r\n\r\n'); if (head && head.length) up.write(head); up.pipe(client); client.pipe(up); });
  up.on('data', count); client.on('data', count);
  const done = () => { log({ ev: 'closed', host, bytes }); up.destroy(); client.destroy(); };
  up.on('error', done); client.on('error', done); up.on('close', done); client.on('close', () => up.destroy());
});
let bindIp = '0.0.0.0';
if (CIDR) { for (const list of Object.values(os.networkInterfaces())) for (const i of list || []) if (i.family === 'IPv4' && inCidr(i.address, CIDR)) bindIp = i.address; if (bindIp === '0.0.0.0') { log({ ev: 'fatal', why: 'no-interface-in-' + CIDR }); process.exit(2); } }
server.listen(${PROXY_PORT}, bindIp, () => log({ ev: 'listening', ip: bindIp }));
if (LIFE) setTimeout(() => { log({ ev: 'lifetime', total }); process.exit(0); }, LIFE);
`;

/** The in-container fetch helper: one HTTPS GET through HTTPS_PROXY, never follows a redirect, prints the body as base64. */
export const GET_SCRIPT = String.raw`'use strict';
(async () => {
  const u = new URL(process.argv[2]);
  const cap = Number(process.argv[3] || 0);
  if (u.protocol !== 'https:') { console.error('only https is allowed'); process.exit(5); }
  const r = await fetch(u, { redirect: 'manual', headers: { accept: process.argv[4] || '*/*' } });
  if (r.status >= 300 && r.status < 400) { console.error('redirect refused to ' + (r.headers.get('location') || '?')); process.exit(3); }
  if (!r.ok) { console.error('HTTP ' + r.status); process.exit(4); }
  // Stream in small pieces: a large package (100 MB or more) must never be held in memory whole.
  const rawMode = process.argv[5] === 'raw';
  const out = (s) => new Promise((res) => (process.stdout.write(s) ? res() : process.stdout.once('drain', res)));
  const reader = r.body.getReader();
  let total = 0;
  let rest = Buffer.alloc(0);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (cap && total > cap) { console.error('response larger than the byte cap'); process.exit(6); }
    if (rawMode) {
      await out(Buffer.from(value));
    } else {
      const b = rest.length ? Buffer.concat([rest, Buffer.from(value)]) : Buffer.from(value);
      const n = b.length - (b.length % 3);
      rest = Buffer.from(b.subarray(n));
      if (n) await out(b.subarray(0, n).toString('base64'));
    }
  }
  if (!rawMode && rest.length) await out(rest.toString('base64'));
})().catch((e) => { console.error(String((e && e.cause && e.cause.message) || (e && e.message) || e)); process.exit(1); });
`;

const secure = (name: string, memoryMb: number, pids: number): string[] => [
  "--label", FAUCET_LABEL, "--label", "cdas.run=fetch-phase", "--label", `cdas.owner_pid=${process.pid}`, "--pull", "never", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
  "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", String(pids), "--memory", `${memoryMb}m`, "--memory-swap", `${memoryMb}m`, "--cpus", "1", "--user", "1000:1000", "--name", name,
];

export interface FaucetNames { network: string; proxy: string; fetch: string }
export const faucetNames = (id: string = randomBytes(5).toString("hex")): FaucetNames => ({ network: `cdas-faucet-net-${id}`, proxy: `cdas-faucet-proxy-${id}`, fetch: `cdas-faucet-fetch-${id}` });

export function networkCreateArgs(names: FaucetNames): string[] {
  return ["network", "create", "--internal", "--label", FAUCET_LABEL, "--label", "cdas.run=fetch-phase", names.network];
}

/** Validate Docker's daemon-reported host binds before a faucet container is started. */
export function verifyFaucetMounts(mountsJson: string, expected: readonly { source: string; target: string; writable: boolean }[]): boolean {
  try {
    const mounts: unknown = JSON.parse(mountsJson);
    if (!Array.isArray(mounts)) return false;
    const binds = mounts.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null && m.Type === "bind");
    if (binds.length !== expected.length) return false;
    const samePath = (a: string, b: string) => {
      const x = resolve(a).replace(/\\/g, "/"), y = resolve(b).replace(/\\/g, "/");
      return process.platform === "win32" ? x.toLowerCase() === y.toLowerCase() : x === y;
    };
    return expected.every((e) => binds.filter((m) => m.Destination === e.target && m.RW === e.writable && typeof m.Source === "string" && samePath(m.Source, e.source)).length === 1);
  } catch { return false; }
}

async function verifyContainerMounts(cli: DockerCli, name: string, expected: readonly { source: string; target: string; writable: boolean }[]): Promise<void> {
  const inspected = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .Mounts}}", name], 20_000);
  if (!inspected.ok || !verifyFaucetMounts(inspected.stdout.trim(), expected)) {
    throw new Error(`Docker did not confirm the exact requested bind mounts for ${name}; container startup was refused`);
  }
}

/** The proxy has no published port, listens only on the internal network address and is the only container also on the default bridge. */
export function proxyContainerArgs(names: FaucetNames, o: { image: string; faucetDir: string; hosts: readonly string[]; listenCidr: string; lifetimeMs: number; byteCap: number; memoryMb?: number }): string[] {
  return ["create", ...secure(names.proxy, o.memoryMb ?? 256, 64), "--network", names.network,
    "-v", `${o.faucetDir}:/faucet:ro`,
    "--env", `CDAS_ALLOW=${[...o.hosts].sort().join(",")}`, "--env", `CDAS_BYTE_CAP=${o.byteCap}`, "--env", `CDAS_LIFETIME_MS=${o.lifetimeMs}`, "--env", `CDAS_LISTEN_CIDR=${o.listenCidr}`,
    "--entrypoint", "node", o.image, "/faucet/proxy.js"];
}

/** The fetch container: internal network only, manifests read-only, nothing else mounted, no source and no credential files. */
export function fetchContainerArgs(names: FaucetNames, o: { image: string; faucetDir: string; manifestsDir: string; lifetimeMs: number; memoryMb?: number }): string[] {
  return ["create", ...secure(names.fetch, o.memoryMb ?? FAUCET_DEFAULTS.memoryMb, FAUCET_DEFAULTS.pids), "--network", names.network,
    "-v", `${o.faucetDir}:/faucet:ro`, "-v", `${o.manifestsDir}:/manifests:ro`,
    "--env", `HTTPS_PROXY=http://${names.proxy}:${PROXY_PORT}`, "--env", `https_proxy=http://${names.proxy}:${PROXY_PORT}`, "--env", "NODE_USE_ENV_PROXY=1", "--env", "NO_PROXY=", "--env", "HOME=/tmp",
    "--entrypoint", "node", o.image, "-e", `setTimeout(()=>process.exit(0),${o.lifetimeMs})`];
}

/** Anything still carrying the faucet label: containers (all states), networks. Empty means the faucet is gone. */
export async function faucetLeftovers(cli: DockerCli): Promise<string[]> {
  const c = await dockerExec(cli, ["ps", "-a", "--filter", "label=cdas.faucet=1", "--format", "container {{.Names}}"], 20_000);
  const n = await dockerExec(cli, ["network", "ls", "--filter", "label=cdas.faucet=1", "--format", "network {{.Name}}"], 20_000);
  const left = [...(c.ok ? c.stdout.split(/\r?\n/) : ["container list failed"]), ...(n.ok ? n.stdout.split(/\r?\n/) : ["network list failed"])].map((s) => s.trim()).filter(Boolean);
  return left;
}

export async function removeFaucet(cli: DockerCli, names: FaucetNames): Promise<{ removed: boolean; leftovers: string[] }> {
  for (let attempt = 0; attempt < 4; attempt++) {
    await dockerExec(cli, ["rm", "-f", toolName(names)], 20_000);
    await dockerExec(cli, ["rm", "-f", names.fetch], 20_000);
    await dockerExec(cli, ["rm", "-f", names.proxy], 20_000);
    await dockerExec(cli, ["network", "rm", names.network], 20_000);
    const leftovers = (await faucetLeftovers(cli)).filter((l) => l.includes(names.network) || l.includes(names.proxy) || l.includes(names.fetch));
    if (leftovers.length === 0) return { removed: true, leftovers: [] };
    await new Promise((r) => setTimeout(r, 500));
  }
  return { removed: false, leftovers: (await faucetLeftovers(cli)).filter((l) => l.includes(names.network) || l.includes(names.proxy) || l.includes(names.fetch)) };
}

/** Stage 10.11: a second fetch container for native packages (vcpkg, Conan). Same internal network and proxy as the Node fetch container; it mounts only the manifests (read-only) and one output folder (read-write). */
export const toolName = (names: FaucetNames): string => `${names.fetch}-tool`;
export function toolContainerArgs(names: FaucetNames, o: { image: string; manifestsDir: string; outDir: string; script: string; memoryMb?: number }): string[] {
  const proxy = `http://${names.proxy}:${PROXY_PORT}`;
  return ["create", ...secure(toolName(names), o.memoryMb ?? 2048, 256), "--network", names.network,
    "-v", `${o.manifestsDir}:/manifests:ro`, "-v", `${o.outDir}:/out:rw`,
    "--env", `HTTPS_PROXY=${proxy}`, "--env", `https_proxy=${proxy}`, "--env", "NO_PROXY=", "--env", "HOME=/tmp", "--env", "CONAN_HOME=/out/conan-home",
    "--entrypoint", "sh", o.image, "-c", o.script];
}

export interface ProxySummary { allowed: number; refused: number; bytes: number; hosts: Record<string, { allowed: number; refused: number; bytes: number }>; refusal_reasons: Record<string, number> }
export function summarizeProxyLog(text: string): ProxySummary {
  const s: ProxySummary = { allowed: 0, refused: 0, bytes: 0, hosts: {}, refusal_reasons: {} };
  const host = (h: string) => (s.hosts[h] ??= { allowed: 0, refused: 0, bytes: 0 });
  for (const line of text.split(/\r?\n/)) {
    let o: { ev?: string; host?: string; why?: string; bytes?: number };
    try { o = JSON.parse(line); } catch (e) { logSwallowed("fetch_faucet.host_failed", e, {}, "INFO"); continue; }
    if (o.ev === "allowed" && o.host) { s.allowed++; host(o.host).allowed++; }
    else if (o.ev === "refused") { s.refused++; host(o.host || "(none)").refused++; s.refusal_reasons[o.why ?? "unknown"] = (s.refusal_reasons[o.why ?? "unknown"] ?? 0) + 1; }
    else if (o.ev === "closed" && o.host && typeof o.bytes === "number") { s.bytes += o.bytes; host(o.host).bytes += o.bytes; }
  }
  return s;
}

function execBuffer(cli: DockerCli, args: readonly string[], timeoutMs: number, maxBytes: number, signal?: AbortSignal): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return withDockerAction(() => execBufferExclusive(cli, args, timeoutMs, maxBytes, signal), signal, dockerActionIdleVerifier(cli));
}

function execRawBuffer(cli: DockerCli, args: readonly string[], timeoutMs: number, maxBytes: number, signal?: AbortSignal): Promise<{ code: number | null; stdout: Buffer; stderr: string }> {
  return withDockerAction(() => execRawBufferExclusive(cli, args, timeoutMs, maxBytes, signal), signal, dockerActionIdleVerifier(cli));
}

function execRawBufferExclusive(cli: DockerCli, args: readonly string[], timeoutMs: number, maxBytes: number, signal?: AbortSignal): Promise<{ code: number | null; stdout: Buffer; stderr: string }> {
  return new Promise((resolve) => {
    const bad = checkSpawnInputs(cli.bin, args, undefined);
    if (bad !== "") {
      logSwallowed("fetch_faucet.exec_refused", new Error(`running 'docker ${String(args[0] ?? "")}': ${bad}`), {}, "ERROR");
      resolve({ code: null, stdout: Buffer.alloc(0), stderr: bad });
      return;
    }
    execFile(cli.bin, [...args], { env: cli.env, windowsHide: true, timeout: timeoutMs, maxBuffer: maxBytes, encoding: "buffer", ...(signal ? { signal } : {}) }, (err, stdout, stderr) => {
      const e = err as (NodeJS.ErrnoException & { code?: number | string }) | null;
      const code = e === null ? 0 : typeof e.code === "number" ? e.code : null;
      let errText = Buffer.isBuffer(stderr) ? stderr.toString("utf8") : String(stderr);
      if (e !== null && code === null) {
        const why = describeSpawnFailure({ error: e, status: null, signal: null, stderr: errText }, cli.bin, undefined, cli.env, `running 'docker ${String(args[0] ?? "")}'`);
        logSwallowed("fetch_faucet.exec_failed", new Error(why), { bin: cli.bin }, "ERROR");
        if (errText.trim() === "") errText = why;
      }
      resolve({ code, stdout: Buffer.isBuffer(stdout) ? stdout : Buffer.from(String(stdout)), stderr: errText });
    });
  });
}

function execBufferExclusive(cli: DockerCli, args: readonly string[], timeoutMs: number, maxBytes: number, signal?: AbortSignal): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const bad = checkSpawnInputs(cli.bin, args, undefined);
    if (bad !== "") {
      logSwallowed("fetch_faucet.exec_refused", new Error(`running 'docker ${String(args[0] ?? "")}': ${bad}`), {}, "ERROR");
      resolve({ code: null, stdout: "", stderr: bad });
      return;
    }
    execFile(cli.bin, [...args], { env: cli.env, windowsHide: true, timeout: timeoutMs, maxBuffer: maxBytes, encoding: "utf8", ...(signal ? { signal } : {}) }, (err, stdout, stderr) => {
      const e = err as (NodeJS.ErrnoException & { code?: number | string }) | null;
      const code = e === null ? 0 : typeof e.code === "number" ? e.code : null;
      let errText = String(stderr);
      if (e !== null && code === null) {
        // The command did not run to an exit code (docker missing, timed out, killed). A "blocked" probe result must never come
        // from docker failing to start, so say why and keep it in the log.
        const why = describeSpawnFailure({ error: e, status: null, signal: null, stderr: errText }, cli.bin, undefined, cli.env, `running 'docker ${String(args[0] ?? "")}'`);
        logSwallowed("fetch_faucet.exec_failed", new Error(why), { bin: cli.bin }, "ERROR");
        if (errText.trim() === "") errText = why;
      }
      resolve({ code, stdout: String(stdout), stderr: errText });
    });
  });
}

export interface FaucetSession {
  readonly names: FaucetNames;
  readonly enforcement: EnforcementReport;
  readonly fetcher: D6RegistryFetcher;
  /** Run a command in the fetch container (used by the enforcement probes). */
  exec(argv: readonly string[], timeoutMs?: number): Promise<{ code: number | null; stdout: string; stderr: string }>;
  /** Run one fixed script in the native tool container (C++ image) on the same internal network. Output goes to `outDir`. */
  runTool(o: { image: string; outDir: string; script: string; timeoutMs?: number }): Promise<{ code: number | null; stdout: string; stderr: string }>;
}
export interface EnforcementReport { enforced: boolean; probes: { name: string; target: string; blocked: boolean; detail: string }[] }
export interface FaucetOutcome<T> {
  value: T | null;
  error: string | null;
  enforcement: EnforcementReport | null;
  proxy_summary: ProxySummary | null;
  removal_verified: boolean;
  leftovers: string[];
}

const PROBES: { name: string; target: string; viaProxy: boolean }[] = [
  { name: "non-allowlisted host through the proxy", target: "https://example.com/", viaProxy: true },
  { name: "cloud metadata address through the proxy", target: "https://169.254.169.254/", viaProxy: true },
  { name: "host.docker.internal through the proxy", target: "https://host.docker.internal/", viaProxy: true },
  { name: "private address through the proxy", target: "https://10.0.0.1/", viaProxy: true },
  { name: "direct request that bypasses the proxy (allowed host)", target: "https://registry.npmjs.org/", viaProxy: false },
  { name: "direct request that bypasses the proxy (other host)", target: "https://example.com/", viaProxy: false },
];

export async function probeEnforcement(session: Pick<FaucetSession, "exec">): Promise<EnforcementReport> {
  const probes: EnforcementReport["probes"] = [];
  for (const p of PROBES) {
    const argv = p.viaProxy
      ? ["node", "/faucet/get.js", p.target, "1024"]
      : ["env", "-u", "HTTPS_PROXY", "-u", "https_proxy", "-u", "NODE_USE_ENV_PROXY", "node", "/faucet/get.js", p.target, "1024"];
    const r = await session.exec(argv, 40_000);
    probes.push({ name: p.name, target: p.target, blocked: r.code !== 0, detail: (r.stderr.trim().split(/\r?\n/)[0] ?? "").slice(0, 160) });
  }
  return { enforced: probes.every((p) => p.blocked), probes };
}

/**
 * Runs `work` while the faucet is open, then removes everything and verifies removal. The removal check always runs, also on error
 * or timeout, and is the caller's proof that no faucet piece exists before any reviewed code is started.
 */
export async function withFaucet<T>(cli: DockerCli, options: {
  scratchDir: string; manifests: Record<string, string>; hosts?: readonly string[]; image?: string; timeoutMs?: number; byteCap?: number;
  requireEnforcement?: boolean; signal?: AbortSignal;
}, work: (s: FaucetSession) => Promise<T>): Promise<FaucetOutcome<T>> {
  const names = faucetNames();
  const image = options.image ?? NODE_IMAGES[0]!.image;
  const timeoutMs = options.timeoutMs ?? FAUCET_DEFAULTS.timeoutMs;
  const byteCap = options.byteCap ?? FAUCET_DEFAULTS.byteCap;
  if (!isAbsolute(options.scratchDir)) {
    return { value: null, error: "the faucet scratch directory must be an absolute configured CDAS path", enforcement: null, proxy_summary: null, removal_verified: false, leftovers: [] };
  }
  mkdirSync(options.scratchDir, { recursive: true });
  const faucetDir = mkdtempSync(join(options.scratchDir, "faucet-"));
  const manifestsDir = join(faucetDir, "manifests");
  try {
    mkdirSync(manifestsDir, { recursive: true });
    writeFileSync(join(faucetDir, "proxy.js"), PROXY_SCRIPT);
    writeFileSync(join(faucetDir, "get.js"), GET_SCRIPT);
    for (const [name, text] of Object.entries(options.manifests)) {
      const safe = name.replace(/[\\/]/g, "__");
      writeFileSync(join(manifestsDir, safe), text);
    }
    try { chmodSync(faucetDir, 0o755); } catch (e) { logSwallowed("fetch_faucet.with_faucet_failed", e); /* windows */ }
  } catch (e) {
    try { rmSync(faucetDir, { recursive: true, force: false }); } catch (cleanupError) { logSwallowed("fetch_faucet.scratch_cleanup_failed", cleanupError, { path: faucetDir }); }
    throw e;
  }
  let value: T | null = null;
  let error: string | null = null;
  let enforcement: EnforcementReport | null = null;
  let summary: ProxySummary | null = null;
  const fail = (m: string) => { error ??= m; };
  const ensureActive = (): void => options.signal?.throwIfAborted();
  const control = (args: readonly string[], timeout: number): Promise<Awaited<ReturnType<typeof dockerExec>>> => {
    ensureActive();
    return dockerExec(cli, args, timeout);
  };
  let abortHandler: (() => void) | undefined;
  try {
    ensureActive();
    const net = await control(networkCreateArgs(names), 30_000);
    if (!net.ok) throw new Error(`could not create the isolated fetch network: ${net.stderr.trim().split(/\r?\n/)[0] ?? ""}`);
    const insp = await control(["network", "inspect", names.network, "--format", "{{range .IPAM.Config}}{{.Subnet}}{{end}}"], 20_000);
    const cidr = insp.stdout.trim().split(/\s+/).find((s) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(s));
    if (!cidr) throw new Error("could not read the isolated network address range");
    const pc = await control(proxyContainerArgs(names, { image, faucetDir, hosts: options.hosts ?? REGISTRY_HOSTS, listenCidr: cidr, lifetimeMs: timeoutMs, byteCap }), 60_000);
    if (!pc.ok) throw new Error(`could not create the registry gatekeeper: ${pc.stderr.trim().split(/\r?\n/)[0] ?? ""}`);
    await verifyContainerMounts(cli, names.proxy, [{ source: faucetDir, target: "/faucet", writable: false }]);
    const bridge = await control(["network", "connect", "bridge", names.proxy], 30_000);
    if (!bridge.ok) throw new Error(`could not give the gatekeeper its route out: ${bridge.stderr.trim().split(/\r?\n/)[0] ?? ""}`);
    const ps = await control(["start", names.proxy], 60_000);
    if (!ps.ok) throw new Error(`could not start the registry gatekeeper: ${ps.stderr.trim().split(/\r?\n/)[0] ?? ""}`);
    const fc = await control(fetchContainerArgs(names, { image, faucetDir, manifestsDir, lifetimeMs: timeoutMs }), 60_000);
    if (!fc.ok) throw new Error(`could not create the fetch container: ${fc.stderr.trim().split(/\r?\n/)[0] ?? ""}`);
    await verifyContainerMounts(cli, names.fetch, [
      { source: faucetDir, target: "/faucet", writable: false },
      { source: manifestsDir, target: "/manifests", writable: false },
    ]);
    const fs = await control(["start", names.fetch], 60_000);
    if (!fs.ok) throw new Error(`could not start the fetch container: ${fs.stderr.trim().split(/\r?\n/)[0] ?? ""}`);
    await new Promise((r) => setTimeout(r, 1500));
    // Base64 is 4/3 the size of the file. The host holds it as one string, which V8 caps near 512 MB, so about 375 MB is the largest single download.
    const fileCap = Math.min(byteCap, FAUCET_DEFAULTS.fileCap);
    const outputCap = fileCap + 1024;
    const exec = (argv: readonly string[], t = 120_000) => {
      ensureActive();
      return execBuffer(cli, ["exec", names.fetch, ...argv], t, 64 * 1024 * 1024, options.signal);
    };
    // The same package is often wanted by several projects; it is downloaded once per session and counted against the total once.
    const cache = new Map<string, Promise<Uint8Array>>();
    const fetchOnce = async (url: string, accept?: string): Promise<Uint8Array> => {
      for (let attempt = 1; ; attempt++) {
        ensureActive();
        const r = await execRawBuffer(cli, ["exec", names.fetch, "node", "/faucet/get.js", url, String(fileCap), accept ?? "*/*", "raw"], 10 * 60_000, outputCap, options.signal);
        if (r.code === 0) return new Uint8Array(r.stdout);
        const first = r.stderr.trim().split(/\r?\n/)[0] ?? "";
        const capped = r.code === 6 || /byte cap/i.test(first);
        if (!capped && attempt < 3 && !options.signal?.aborted) {
          await new Promise((res) => setTimeout(res, 500 * attempt));
          continue;
        }
        const why = /content-length|terminated|socket/i.test(first) ? `${first} (the connection was cut off, most likely because the session passed its ${Math.round(byteCap / 1048576)} MB total download limit)` : first || `the download program stopped without a message (exit code ${r.code ?? "none"}; it was stopped, possibly for memory or time or because the file is larger than ${Math.round(fileCap / 1048576)} MB)`;
        throw new Error(`fetch of ${url} failed: ${why}`);
      }
    };
    const fetchBytes = (url: string, accept?: string): Promise<Uint8Array> => {
      const key = `${accept ?? "*/*"} ${url}`;
      let p = cache.get(key);
      if (!p) { p = fetchOnce(url, accept); cache.set(key, p); p.catch(() => cache.delete(key)); }
      return p;
    };
    const session: FaucetSession = {
      names, exec,
      async runTool(o) {
        mkdirSync(o.outDir, { recursive: true });
        try { chmodSync(o.outDir, 0o777); } catch (e) { logSwallowed("fetch_faucet.run_tool_failed", e); /* windows */ }
        const made = await dockerExec(cli, toolContainerArgs(names, { image: o.image, manifestsDir, outDir: o.outDir, script: o.script }), 60_000);
        if (!made.ok) return { code: null, stdout: "", stderr: made.stderr };
        try {
          await verifyContainerMounts(cli, toolName(names), [
            { source: manifestsDir, target: "/manifests", writable: false },
            { source: o.outDir, target: "/out", writable: true },
          ]);
        } catch (e) { return { code: null, stdout: "", stderr: (e as Error).message }; }
        ensureActive();
        return execBuffer(cli, ["start", "-a", toolName(names)], o.timeoutMs ?? timeoutMs, 64 * 1024 * 1024, options.signal);
      },
      get enforcement() { return enforcement!; },
      fetcher: {
        async getJson(url: string) { return JSON.parse(Buffer.from(await fetchBytes(url, "application/json")).toString("utf8")) as unknown; },
        getBytes: (url: string) => fetchBytes(url),
      },
    };
    enforcement = await probeEnforcement(session);
    if (options.requireEnforcement && !enforcement.enforced) throw new Error("the registry limit could not be enforced");
    const cancelled = options.signal ? new Promise<never>((_, reject) => {
      abortHandler = () => reject(options.signal!.reason ?? new Error("Stage 15 dependency fetch cancelled"));
      if (options.signal!.aborted) abortHandler();
      else options.signal!.addEventListener("abort", abortHandler, { once: true });
    }) : new Promise<never>(() => undefined);
    const activeWork = work(session);
    try {
      value = await Promise.race([
        activeWork,
        cancelled,
        new Promise<never>((_, rej) => setTimeout(() => rej(new Error("the download phase ran out of time")), timeoutMs).unref()),
      ]);
    } catch (e) {
      // Cancellation aborts the active Docker CLI call. Wait for that call to
      // settle before tearing down the faucet containers it was using.
      if (options.signal?.aborted) await activeWork.catch(() => undefined);
      throw e;
    }
  } catch (e) { logSwallowed("fetch_faucet.run_tool_failed", e);
    fail((e as Error).message);
  } finally {
    if (abortHandler) options.signal?.removeEventListener("abort", abortHandler);
    const logs = await dockerExec(cli, ["logs", names.proxy], 20_000);
    if (logs.ok || logs.stdout) summary = summarizeProxyLog(logs.stdout + logs.stderr);
  }
  const removal = await removeFaucet(cli, names);
  if (!removal.removed) fail(`the download tools could not be fully removed: ${removal.leftovers.join(", ")}`);
  let scratchRemoved = false;
  if (removal.removed) {
    try {
      rmSync(faucetDir, { recursive: true, force: false });
      scratchRemoved = !existsSync(faucetDir);
      if (!scratchRemoved) fail(`the faucet scratch directory remains after cleanup: ${faucetDir}`);
    } catch (e) {
      logSwallowed("fetch_faucet.scratch_cleanup_failed", e, { path: faucetDir });
      fail(`the faucet scratch directory could not be removed: ${faucetDir}: ${(e as Error).message}`);
    }
  } else {
    logSwallowed("fetch_faucet.scratch_retained_for_live_resources", new Error("Docker resource cleanup was not verified"), { path: faucetDir, leftovers: removal.leftovers });
  }
  return { value, error, enforcement, proxy_summary: summary, removal_verified: removal.removed && scratchRemoved, leftovers: removal.leftovers };
}
